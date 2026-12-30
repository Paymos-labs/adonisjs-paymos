import { inspect } from 'node:util'
import {
  canonicalizeQuery,
  encodePathSegment,
  PAYMOS_TIMESTAMP_HEADER,
  signRequest,
  validateRequestPath,
} from './crypto.js'
import {
  defineConfig,
  detectCredentialEnvironment,
  isPayoutKey,
  PAYMOS_MAX_RETRIES_LIMIT,
  type PaymosConfig,
  type ResolvedPaymosConfig,
} from './define_config.js'
import {
  maskApiKey,
  PaymosApiError,
  PaymosConfigurationError,
  PaymosError,
} from './errors.js'
import {
  PAYMOS_ACCEPTED_ASSETS,
  PAYMOS_DEPOSIT_ONLY_NETWORKS,
  PAYMOS_REFUND_MODES,
  type ConfirmPaymentInput,
  type CreateInvoiceInput,
  type CreatePaymentChannelInput,
  type CreateRefundInput,
  type CreateWithdrawalInput,
  type Invoice,
  type InvoiceListPage,
  type InvoiceProduct,
  type ListInvoicesParams,
  type ListPaymentChannelDepositsParams,
  type ListPaymentChannelsParams,
  type ListRefundsParams,
  type ListWithdrawalsParams,
  type PaymentChannel,
  type PaymentChannelDeposit,
  type PaymentChannelDepositFeedPage,
  type PaymentChannelListPage,
  type PaymosBalance,
  type PaymosCredentialScope,
  type PaymosRequestOptions,
  type PaymosServerTime,
  type PaymosWebhookEvent,
  type QueryParamsInput,
  type Refund,
  type RefundListPage,
  type RequestCallOptions,
  type Withdrawal,
  type WithdrawalListPage,
} from './types.js'
import {
  assertValidWebhookSignature,
  constructWebhookEvent,
  verifyWebhookSignature,
  type VerifiedWebhookSignatureDetails,
  type VerifyWebhookOptions,
} from './webhooks.js'

export const PAYMOS_USER_AGENT = 'paymos-adonisjs/1.0.1'
const PAYMOS_MAX_RETRY_DELAY_MS = 30_000

const ACCEPTED_ASSET_SET = new Set<string>(PAYMOS_ACCEPTED_ASSETS)
const DEPOSIT_ONLY_NETWORK_SET = new Set<string>(PAYMOS_DEPOSIT_ONLY_NETWORKS)
const REFUND_MODE_SET = new Set<string>(PAYMOS_REFUND_MODES)
const ALLOWED_REFUND_KEYS = new Set(['invoice_id', 'mode', 'external_order_id'])
const IDEMPOTENT_METHODS = new Set(['GET', 'HEAD', 'OPTIONS'])
const DECIMAL_AMOUNT_RE = /^(?:0|[1-9]\d{0,19})(?:\.\d{1,18})?$/

class PaymosResponseSizeError extends PaymosError {}

/**
 * Returns `true` when `currency` is one of Paymos's 5 accepted crypto assets
 * (4 stablecoins: `USDT`, `USDC`, `USD1`, `DAI`, plus 1 gold-backed asset: `XAUT`).
 */
export function isAcceptedPaymosAsset(currency: string): boolean {
  return ACCEPTED_ASSET_SET.has(currency.trim().toUpperCase())
}

function requireNonEmptyString(value: unknown, fieldName: string): string {
  if (typeof value !== 'string' || value.trim() === '') {
    throw new PaymosConfigurationError(`${fieldName} must be a non-empty string.`)
  }
  return value.trim()
}

function validateDecimalAmount(
  value: unknown,
  fieldName: string,
  options: { allowZero: boolean },
): string {
  const trimmed = requireNonEmptyString(value, fieldName)
  if (!DECIMAL_AMOUNT_RE.test(trimmed) || !Number.isFinite(Number(trimmed))) {
    throw new PaymosConfigurationError(
      `${fieldName} must be a decimal string with 1 to 20 integer digits and up to 18 fractional digits.`,
    )
  }
  if (!options.allowZero && !/[1-9]/.test(trimmed)) {
    throw new PaymosConfigurationError(`${fieldName} must be greater than zero.`)
  }
  return trimmed
}

function validateCancellationReason(reason: unknown): string {
  if (typeof reason !== 'string' || reason.trim().length === 0 || reason.length > 500) {
    throw new PaymosConfigurationError(
      'Cancellation reason must be a non-empty string of 1 to 500 UTF-16 code units.',
    )
  }
  return reason.trim()
}

function normalizeInvoiceProduct(product: InvoiceProduct): Record<string, unknown> {
  if (product === null || typeof product !== 'object' || Array.isArray(product)) {
    throw new PaymosConfigurationError('Each invoice product item must be an object.')
  }
  const title = requireNonEmptyString(product.title, 'products[].title')
  if (!Number.isSafeInteger(product.quantity) || product.quantity < 1) {
    throw new PaymosConfigurationError('products[].quantity must be a positive integer.')
  }
  const unitAmount = validateDecimalAmount(product.unit_amount, 'products[].unit_amount', {
    allowZero: true,
  })
  const normalized: Record<string, unknown> = {
    title,
    quantity: product.quantity,
    unit_amount: unitAmount,
  }
  if (typeof product.description === 'string') {
    normalized.description = product.description
  }
  return normalized
}

function shouldRetryStatus(method: string, status: number): boolean {
  if (status === 429) {
    return method === 'POST' || IDEMPOTENT_METHODS.has(method)
  }
  return status >= 500 && status <= 599 && IDEMPOTENT_METHODS.has(method)
}

function parseRetryAfterMs(headerValue: string | null, nowMs: number): number | null {
  if (!headerValue) {
    return null
  }
  const trimmed = headerValue.trim()
  if (/^\d+$/.test(trimmed)) {
    return Number(trimmed) * 1000
  }
  const parsedDate = Date.parse(trimmed)
  return Number.isNaN(parsedDate) ? null : Math.max(0, parsedDate - nowMs)
}

function createAbortError(signal?: AbortSignal): Error {
  const reason = signal?.reason
  if (reason instanceof Error) {
    return reason
  }
  const error = new Error('The operation was aborted.')
  error.name = 'AbortError'
  return error
}

function sleepWithSignal(
  ms: number,
  sleepFn: (ms: number) => Promise<void>,
  signal?: AbortSignal,
): Promise<void> {
  if (ms <= 0) {
    return Promise.resolve()
  }
  if (signal?.aborted) {
    return Promise.reject(createAbortError(signal))
  }
  if (sleepFn !== defaultSleep) {
    return sleepFn(ms)
  }
  return new Promise((resolve, reject) => {
    const onAbort = () => {
      clearTimeout(timer)
      reject(createAbortError(signal))
    }
    const timer = setTimeout(() => {
      signal?.removeEventListener('abort', onAbort)
      resolve()
    }, ms)
    signal?.addEventListener('abort', onAbort, { once: true })
  })
}

function defaultSleep(ms: number): Promise<void> {
  return ms <= 0
    ? Promise.resolve()
    : new Promise((resolve) => {
        setTimeout(resolve, ms)
      })
}

async function readBoundedResponseText(
  response: Response,
  maxResponseBytes: number,
): Promise<string> {
  const contentLengthHeader = response.headers.get('content-length')
  if (contentLengthHeader !== null) {
    const trimmed = contentLengthHeader.trim()
    if (/^\d+$/.test(trimmed)) {
      const declaredLength = Number(trimmed)
      if (Number.isFinite(declaredLength) && declaredLength > maxResponseBytes) {
        await response.body?.cancel().catch(() => undefined)
        throw new PaymosResponseSizeError(
          `Paymos API response exceeded maximum allowed size of ${maxResponseBytes} bytes.`,
        )
      }
    }
  }

  if (response.body) {
    const reader = response.body.getReader()
    const chunks: Uint8Array[] = []
    let totalBytes = 0

    try {
      while (true) {
        const { done, value } = await reader.read()
        if (done) {
          break
        }
        if (value) {
          totalBytes += value.byteLength
          if (totalBytes > maxResponseBytes) {
            await reader.cancel().catch(() => undefined)
            throw new PaymosResponseSizeError(
              `Paymos API response exceeded maximum allowed size of ${maxResponseBytes} bytes.`,
            )
          }
          chunks.push(value)
        }
      }
    } catch (error) {
      if (!(error instanceof PaymosResponseSizeError)) {
        await reader.cancel().catch(() => undefined)
      }
      throw error
    } finally {
      reader.releaseLock()
    }

    return Buffer.concat(chunks, totalBytes).toString('utf8')
  }

  const buffer = Buffer.from(await response.arrayBuffer())
  if (buffer.byteLength > maxResponseBytes) {
    throw new PaymosResponseSizeError(
      `Paymos API response exceeded maximum allowed size of ${maxResponseBytes} bytes.`,
    )
  }
  return buffer.toString('utf8')
}

function normalizeStatusFilter(
  status?: string | readonly string[],
): string | string[] | undefined {
  if (Array.isArray(status)) {
    const cleaned = status.map((s) => s.trim()).filter((s) => s !== '')
    return cleaned.length > 0 ? cleaned : undefined
  }
  if (typeof status === 'string' && status.trim() !== '') {
    return status.trim()
  }
  return undefined
}

/**
 * Official Paymos Merchant API client for AdonisJS v6.
 *
 * Supports dual Payment (`pk_*`) and Payout (`rk_*`) credential scopes over canonical
 * HMAC-SHA256 request signing, bounded response reading, per-attempt `AbortController`
 * timeouts with timer cleanup, strict path validation, and redacted logging via
 * `[util.inspect.custom]`.
 */
export class PaymosClient {
  readonly #apiKey: string
  readonly #apiSecret: string
  readonly #payoutApiKey: string | undefined
  readonly #payoutApiSecret: string | undefined
  readonly #webhookSecret: string | undefined
  readonly #timeoutMs: number
  readonly #maxResponseBytes: number
  readonly #maxRetries: number
  readonly #baseDelayMs: number
  readonly #fetchImpl: typeof globalThis.fetch
  readonly #clock: () => number
  readonly #sleep: (ms: number) => Promise<void>

  readonly baseUrl: string
  readonly webhookToleranceSeconds: number

  constructor(config: PaymosConfig | ResolvedPaymosConfig) {
    const resolved = defineConfig(config)

    this.#apiKey = resolved.apiKey
    this.#apiSecret = resolved.apiSecret
    this.#payoutApiKey = resolved.payoutApiKey
    this.#payoutApiSecret = resolved.payoutApiSecret
    this.#webhookSecret = resolved.webhookSecret
    this.#timeoutMs = resolved.timeoutMs
    this.#maxResponseBytes = resolved.maxResponseBytes
    this.#maxRetries = resolved.retry.maxRetries
    this.#baseDelayMs = resolved.retry.baseDelayMs

    const fetchImpl = resolved.fetch ?? globalThis.fetch
    if (typeof fetchImpl !== 'function') {
      throw new PaymosConfigurationError('A Fetch API implementation is required.')
    }
    this.#fetchImpl = fetchImpl
    this.#clock = resolved.clock ?? Date.now
    this.#sleep = resolved.sleep ?? defaultSleep

    this.baseUrl = resolved.baseUrl
    this.webhookToleranceSeconds = resolved.webhookToleranceSeconds
  }

  get hasPayoutCredentials(): boolean {
    return (
      (this.#payoutApiKey !== undefined && this.#payoutApiSecret !== undefined) ||
      isPayoutKey(this.#apiKey)
    )
  }

  get hasWebhookSecret(): boolean {
    return this.#webhookSecret !== undefined
  }

  /**
   * Safe environment indicator inferred from configured Paymos credentials
   * (`'live'` for `*_live_*`, `'test'` for `*_test_*`, or `null` when unprefixed).
   */
  get environment(): 'live' | 'test' | null {
    return (
      detectCredentialEnvironment(this.#apiKey) ??
      (this.#payoutApiKey ? detectCredentialEnvironment(this.#payoutApiKey) : null) ??
      (this.#webhookSecret ? detectCredentialEnvironment(this.#webhookSecret) : null)
    )
  }

  #resolveCredentials(scope: PaymosCredentialScope): { apiKey: string; apiSecret: string } {
    if (scope === 'payout') {
      if (this.#payoutApiKey !== undefined && this.#payoutApiSecret !== undefined) {
        return { apiKey: this.#payoutApiKey, apiSecret: this.#payoutApiSecret }
      }
      if (isPayoutKey(this.#apiKey)) {
        return { apiKey: this.#apiKey, apiSecret: this.#apiSecret }
      }
      throw new PaymosConfigurationError(
        'Payout API operations require payoutApiKey and payoutApiSecret (rk_* key) or a payout-only rk_* apiKey.',
      )
    }

    if (isPayoutKey(this.#apiKey)) {
      throw new PaymosConfigurationError(
        'Payment API operations require a Payment (pk_*) key in apiKey/apiSecret.',
      )
    }
    return { apiKey: this.#apiKey, apiSecret: this.#apiSecret }
  }

  /**
   * Executes a signed (or anonymous, when `anonymous: true`) HTTP request against the
   * Paymos Merchant API (`/v1/*`). Retries idempotent methods on transport/stream errors
   * and HTTP 5xx, and retries HTTP 429 on GET/HEAD/OPTIONS/POST with exponential backoff
   * and `Retry-After` support.
   */
  async request<T = Record<string, unknown>>(options: PaymosRequestOptions): Promise<T> {
    if (!options || typeof options !== 'object') {
      throw new PaymosConfigurationError('Request options are required.')
    }
    const validatedPath = validateRequestPath(options.path)

    const method = options.method.toUpperCase()
    if (!/^[A-Z]+$/.test(method)) {
      throw new PaymosConfigurationError('HTTP method must be an uppercase ASCII token.')
    }

    let queryString = ''
    if (options.query !== undefined) {
      if (typeof options.query === 'string') {
        if (options.query !== '' && options.query !== '?') {
          if (/[#\s\u0000-\u001f\u007f]/.test(options.query)) {
            throw new PaymosConfigurationError(
              'Request query must not contain "#", whitespace, or control characters.',
            )
          }
          queryString = options.query.startsWith('?') ? options.query : `?${options.query}`
        }
      } else {
        queryString = canonicalizeQuery(options.query)
      }
    }

    let bodyString = ''
    if (options.body !== undefined) {
      let serialized: string | undefined
      try {
        serialized = JSON.stringify(options.body)
      } catch (error) {
        throw new PaymosConfigurationError('Request body must be JSON-serializable.', {
          cause: error,
        })
      }
      if (typeof serialized !== 'string') {
        throw new PaymosConfigurationError('Request body must serialize to a JSON string.')
      }
      bodyString = serialized
    }

    const anonymous = options.anonymous === true
    const scope: PaymosCredentialScope = options.scope ?? 'payment'
    const credentials = anonymous ? null : this.#resolveCredentials(scope)

    const maxRetries = options.maxRetries === undefined ? this.#maxRetries : options.maxRetries
    if (
      typeof maxRetries !== 'number' ||
      !Number.isSafeInteger(maxRetries) ||
      maxRetries < 0 ||
      maxRetries > PAYMOS_MAX_RETRIES_LIMIT
    ) {
      throw new PaymosConfigurationError(
        `maxRetries must be an integer between 0 and ${PAYMOS_MAX_RETRIES_LIMIT}.`,
      )
    }

    const externalSignal = options.signal
    const url = `${this.baseUrl}${validatedPath}${queryString}`

    let attempt = 0

    while (true) {
      if (externalSignal?.aborted) {
        throw createAbortError(externalSignal)
      }

      const headers = new Headers({
        Accept: 'application/json',
        'User-Agent': PAYMOS_USER_AGENT,
      })

      if (credentials !== null) {
        const timestamp = Math.floor(this.#clock() / 1000)
        const signed = signRequest({
          apiKey: credentials.apiKey,
          apiSecret: credentials.apiSecret,
          timestamp,
          method,
          path: validatedPath,
          query: queryString,
          body: bodyString,
        })
        headers.set('Authorization', signed.authorization)
        headers.set(PAYMOS_TIMESTAMP_HEADER, signed.timestamp)
      }

      if (bodyString !== '') {
        headers.set('Content-Type', 'application/json')
      }

      const controller = new AbortController()
      const timeoutHandle = setTimeout(() => {
        controller.abort(new Error(`Paymos API request timed out after ${this.#timeoutMs}ms.`))
      }, this.#timeoutMs)
      timeoutHandle.unref?.()
      const onExternalAbort = () => controller.abort(externalSignal?.reason)
      externalSignal?.addEventListener('abort', onExternalAbort, { once: true })

      let retryDelayMs: number | undefined

      try {
        const init: RequestInit = {
          method,
          headers,
          redirect: 'manual',
          signal: controller.signal,
        }
        if (bodyString !== '') {
          init.body = bodyString
        }

        const response = await this.#fetchImpl(url, init)

        if (externalSignal?.aborted) {
          await response.body?.cancel().catch(() => undefined)
          throw createAbortError(externalSignal)
        }

        if (
          response.redirected ||
          response.type === 'opaqueredirect' ||
          (response.status >= 300 && response.status < 400)
        ) {
          await response.body?.cancel().catch(() => undefined)
          throw new PaymosError(
            `Paymos API redirect response (HTTP ${response.status}) was rejected and not followed.`,
          )
        }

        if (shouldRetryStatus(method, response.status) && attempt < maxRetries) {
          const retryAfter = parseRetryAfterMs(
            response.headers.get('retry-after'),
            this.#clock(),
          )
          await response.body?.cancel().catch(() => undefined)
          const backoff = this.#baseDelayMs * 2 ** attempt
          attempt += 1
          retryDelayMs = Math.min(Math.max(backoff, retryAfter ?? 0), PAYMOS_MAX_RETRY_DELAY_MS)
        } else {
          // Non-size stream read errors bubble directly into the outer catch so idempotent
          // methods (GET/HEAD/OPTIONS) can retry transparently; PaymosResponseSizeError is
          // a PaymosError and fails immediately without retry.
          const rawText = await readBoundedResponseText(response, this.#maxResponseBytes)

          if (!response.ok) {
            throw new PaymosApiError(response.status, rawText, response.headers)
          }

          if (rawText.trim() === '') {
            return {} as T
          }

          try {
            return JSON.parse(rawText) as T
          } catch (error) {
            throw new PaymosError('Paymos API returned invalid JSON.', { cause: error })
          }
        }
      } catch (error) {
        if (externalSignal?.aborted) {
          throw createAbortError(externalSignal)
        }
        if (error instanceof PaymosError) {
          throw error
        }
        if (attempt >= maxRetries || !IDEMPOTENT_METHODS.has(method)) {
          throw new PaymosError(
            `Paymos request failed: ${error instanceof Error ? error.message : String(error)}`,
            { cause: error },
          )
        }
        const backoff = this.#baseDelayMs * 2 ** attempt
        attempt += 1
        retryDelayMs = Math.min(backoff, PAYMOS_MAX_RETRY_DELAY_MS)
      } finally {
        clearTimeout(timeoutHandle)
        externalSignal?.removeEventListener('abort', onExternalAbort)
      }

      if (retryDelayMs !== undefined) {
        await sleepWithSignal(retryDelayMs, this.#sleep, externalSignal)
      }
    }
  }

  // ---------------------------------------------------------------------------
  // Payment API (pk_* scope) — Invoices
  // ---------------------------------------------------------------------------

  /**
   * Creates an invoice via `POST /v1/invoices`.
   * Automatically omits `network` when priced in fiat so the payer selects asset and network at checkout.
   */
  createInvoice(input: CreateInvoiceInput, options?: RequestCallOptions): Promise<Invoice> {
    if (!input || typeof input !== 'object') {
      throw new PaymosConfigurationError('createInvoice input is required.')
    }

    const projectId = requireNonEmptyString(input.project_id, 'project_id')
    const amount = validateDecimalAmount(input.amount, 'amount', { allowZero: false })
    const currency = requireNonEmptyString(input.currency, 'currency').toUpperCase()
    const externalOrderId = requireNonEmptyString(input.external_order_id, 'external_order_id')

    if (externalOrderId.length > 128) {
      throw new PaymosConfigurationError(
        'external_order_id must be 1 to 128 UTF-16 code units.',
      )
    }
    if (externalOrderId.startsWith('wgt_')) {
      throw new PaymosConfigurationError(
        'external_order_id cannot start with "wgt_" (reserved for Paymos widgets).',
      )
    }

    const payload: Record<string, unknown> = {
      project_id: projectId,
      amount,
      currency,
      external_order_id: externalOrderId,
    }

    // Fiat-priced invoices MUST omit `network`; only accepted crypto assets may lock a deposit network.
    if (
      isAcceptedPaymosAsset(currency) &&
      typeof input.network === 'string' &&
      input.network.trim() !== ''
    ) {
      payload.network = input.network.trim().toUpperCase()
    }

    if (input.customer_fee_percent !== undefined && input.customer_fee_percent !== null) {
      if (
        typeof input.customer_fee_percent !== 'number' ||
        !Number.isInteger(input.customer_fee_percent) ||
        input.customer_fee_percent < 0 ||
        input.customer_fee_percent > 100
      ) {
        throw new PaymosConfigurationError(
          'customer_fee_percent must be an integer between 0 and 100.',
        )
      }
      payload.customer_fee_percent = input.customer_fee_percent
    }

    if (typeof input.client_id === 'string' && input.client_id.trim() !== '') {
      payload.client_id = input.client_id.trim()
    }

    if (input.products !== undefined) {
      if (input.products === null) {
        payload.products = null
      } else if (Array.isArray(input.products)) {
        if (input.products.length < 1 || input.products.length > 50) {
          throw new PaymosConfigurationError('products must contain between 1 and 50 items.')
        }
        payload.products = input.products.map(normalizeInvoiceProduct)
      } else {
        throw new PaymosConfigurationError(
          'products must be an array of 1 to 50 items, null, or undefined.',
        )
      }
    }

    return this.request<Invoice>({
      method: 'POST',
      path: '/v1/invoices',
      body: payload,
      scope: 'payment',
      signal: options?.signal,
    })
  }

  /**
   * Fetches an invoice by ID via `GET /v1/invoices/{id}`.
   */
  getInvoice(invoiceId: string, options?: RequestCallOptions): Promise<Invoice> {
    return this.request<Invoice>({
      method: 'GET',
      path: `/v1/invoices/${encodePathSegment(invoiceId, 'invoice_id')}`,
      scope: 'payment',
      signal: options?.signal,
    })
  }

  /**
   * Lists invoices via `GET /v1/invoices` using canonical RFC 3986 sorted query parameters.
   */
  listInvoices(
    params: ListInvoicesParams = {},
    options?: RequestCallOptions,
  ): Promise<InvoiceListPage> {
    const query: QueryParamsInput = {
      project_id: params.project_id?.trim() || undefined,
      limit: params.limit,
      cursor: params.cursor?.trim() || undefined,
      status: normalizeStatusFilter(params.status),
      external_order_id: params.external_order_id?.trim() || undefined,
      created_from: params.created_from,
      created_to: params.created_to,
    }
    return this.request<InvoiceListPage>({
      method: 'GET',
      path: '/v1/invoices',
      query,
      scope: 'payment',
      signal: options?.signal,
    })
  }

  /**
   * Cancels an invoice via `POST /v1/invoices/{id}/cancel`.
   * Requires a non-empty `reason` of 1 to 500 UTF-16 code units.
   */
  cancelInvoice(
    invoiceId: string,
    reason: string,
    options?: RequestCallOptions,
  ): Promise<Invoice> {
    const validatedReason = validateCancellationReason(reason)
    return this.request<Invoice>({
      method: 'POST',
      path: `/v1/invoices/${encodePathSegment(invoiceId, 'invoice_id')}/cancel`,
      body: { reason: validatedReason },
      scope: 'payment',
      signal: options?.signal,
    })
  }

  /**
   * Confirms asset and network selection for a Host-to-Host invoice via
   * `POST /v1/invoices/{id}/confirm-payment`.
   */
  confirmPayment(
    invoiceId: string,
    input: ConfirmPaymentInput,
    options?: RequestCallOptions,
  ): Promise<Invoice> {
    if (!input || typeof input !== 'object') {
      throw new PaymosConfigurationError('confirmPayment input is required.')
    }
    const currency = requireNonEmptyString(input.currency, 'currency').toUpperCase()
    const network = requireNonEmptyString(input.network, 'network').toUpperCase()

    return this.request<Invoice>({
      method: 'POST',
      path: `/v1/invoices/${encodePathSegment(invoiceId, 'invoice_id')}/confirm-payment`,
      body: { currency, network },
      scope: 'payment',
      signal: options?.signal,
    })
  }

  // ---------------------------------------------------------------------------
  // Payment API (pk_* scope) — Payment Channels & Deposits
  // ---------------------------------------------------------------------------

  /**
   * Creates or idempotently retrieves a customer's permanent Payment Channel via
   * `POST /v1/payment-channels` (returns HTTP 201 on create, 200 on replay).
   */
  createPaymentChannel(
    input: CreatePaymentChannelInput,
    options?: RequestCallOptions,
  ): Promise<PaymentChannel> {
    if (!input || typeof input !== 'object') {
      throw new PaymosConfigurationError('createPaymentChannel input is required.')
    }
    const projectId = requireNonEmptyString(input.project_id, 'project_id')
    const externalId = requireNonEmptyString(input.external_id, 'external_id')

    return this.request<PaymentChannel>({
      method: 'POST',
      path: '/v1/payment-channels',
      body: {
        project_id: projectId,
        external_id: externalId,
      },
      scope: 'payment',
      signal: options?.signal,
    })
  }

  /**
   * Fetches a Payment Channel by ID via `GET /v1/payment-channels/{id}`.
   */
  getPaymentChannel(
    paymentChannelId: string,
    options?: RequestCallOptions,
  ): Promise<PaymentChannel> {
    return this.request<PaymentChannel>({
      method: 'GET',
      path: `/v1/payment-channels/${encodePathSegment(paymentChannelId, 'payment_channel_id')}`,
      scope: 'payment',
      signal: options?.signal,
    })
  }

  /**
   * Lists Payment Channels via `GET /v1/payment-channels`.
   */
  listPaymentChannels(
    params: ListPaymentChannelsParams = {},
    options?: RequestCallOptions,
  ): Promise<PaymentChannelListPage> {
    const query: QueryParamsInput = {
      project_id: params.project_id?.trim() || undefined,
      external_id: params.external_id?.trim() || undefined,
      status: normalizeStatusFilter(params.status),
      limit: params.limit,
      cursor: params.cursor?.trim() || undefined,
    }
    return this.request<PaymentChannelListPage>({
      method: 'GET',
      path: '/v1/payment-channels',
      query,
      scope: 'payment',
      signal: options?.signal,
    })
  }

  /**
   * Blocks a Payment Channel via `POST /v1/payment-channels/{id}/block` (empty body).
   */
  blockPaymentChannel(
    paymentChannelId: string,
    options?: RequestCallOptions,
  ): Promise<PaymentChannel> {
    return this.request<PaymentChannel>({
      method: 'POST',
      path: `/v1/payment-channels/${encodePathSegment(paymentChannelId, 'payment_channel_id')}/block`,
      scope: 'payment',
      signal: options?.signal,
    })
  }

  /**
   * Unblocks a Payment Channel via `POST /v1/payment-channels/{id}/unblock` (empty body).
   */
  unblockPaymentChannel(
    paymentChannelId: string,
    options?: RequestCallOptions,
  ): Promise<PaymentChannel> {
    return this.request<PaymentChannel>({
      method: 'POST',
      path: `/v1/payment-channels/${encodePathSegment(paymentChannelId, 'payment_channel_id')}/unblock`,
      scope: 'payment',
      signal: options?.signal,
    })
  }

  /**
   * Reads a cursor-paginated page of confirmed Payment Channel deposits via
   * `GET /v1/payment-channel-deposits`.
   */
  listPaymentChannelDeposits(
    params: ListPaymentChannelDepositsParams = {},
    options?: RequestCallOptions,
  ): Promise<PaymentChannelDepositFeedPage> {
    const query: QueryParamsInput = {
      limit: params.limit,
      cursor: params.cursor?.trim() || undefined,
      project_id: params.project_id?.trim() || undefined,
      payment_channel_id: params.payment_channel_id?.trim() || undefined,
      confirmed_from: params.confirmed_from,
    }
    return this.request<PaymentChannelDepositFeedPage>({
      method: 'GET',
      path: '/v1/payment-channel-deposits',
      query,
      scope: 'payment',
      signal: options?.signal,
    })
  }

  /**
   * Fetches a single Payment Channel deposit by ID via `GET /v1/payment-channel-deposits/{id}`.
   */
  getPaymentChannelDeposit(
    depositId: string,
    options?: RequestCallOptions,
  ): Promise<PaymentChannelDeposit> {
    return this.request<PaymentChannelDeposit>({
      method: 'GET',
      path: `/v1/payment-channel-deposits/${encodePathSegment(depositId, 'deposit_id')}`,
      scope: 'payment',
      signal: options?.signal,
    })
  }

  // ---------------------------------------------------------------------------
  // Payment API (pk_* scope) — Refunds
  // ---------------------------------------------------------------------------

  /**
   * Creates a server-calculated invoice refund via `POST /v1/refunds`.
   * Requires `invoice_id`, `mode` (`"full"` or `"overpayment"`), and `external_order_id`
   * (1 to 200 UTF-16 code units). Amount, currency, network, and recipient address are
   * always calculated by Paymos from the original invoice deposit.
   */
  createRefund(input: CreateRefundInput, options?: RequestCallOptions): Promise<Refund> {
    if (!input || typeof input !== 'object' || Array.isArray(input)) {
      throw new PaymosConfigurationError('createRefund input is required.')
    }

    for (const key of Object.keys(input)) {
      if (!ALLOWED_REFUND_KEYS.has(key)) {
        throw new PaymosConfigurationError(
          `createRefund does not accept field "${key}". Paymos refunds are server-calculated and sent to the original deposit sender.`,
        )
      }
    }

    const invoiceId = requireNonEmptyString(input.invoice_id, 'invoice_id')
    const mode = typeof input.mode === 'string' ? input.mode.trim() : ''
    if (!REFUND_MODE_SET.has(mode)) {
      throw new PaymosConfigurationError('Refund mode must be "full" or "overpayment".')
    }
    if (
      typeof input.external_order_id !== 'string' ||
      input.external_order_id.trim().length === 0 ||
      input.external_order_id.length > 200
    ) {
      throw new PaymosConfigurationError(
        'Refund external_order_id must be a non-empty string of 1 to 200 UTF-16 code units.',
      )
    }

    return this.request<Refund>({
      method: 'POST',
      path: '/v1/refunds',
      body: {
        invoice_id: invoiceId,
        mode,
        external_order_id: input.external_order_id.trim(),
      },
      scope: 'payment',
      signal: options?.signal,
    })
  }

  /**
   * Fetches a refund by withdrawal ID via `GET /v1/refunds/{id}`.
   */
  getRefund(refundId: string, options?: RequestCallOptions): Promise<Refund> {
    return this.request<Refund>({
      method: 'GET',
      path: `/v1/refunds/${encodePathSegment(refundId, 'refund_id')}`,
      scope: 'payment',
      signal: options?.signal,
    })
  }

  /**
   * Lists refunds via `GET /v1/refunds`.
   */
  listRefunds(
    params: ListRefundsParams = {},
    options?: RequestCallOptions,
  ): Promise<RefundListPage> {
    const query: QueryParamsInput = {
      invoice_id: params.invoice_id?.trim() || undefined,
      status: normalizeStatusFilter(params.status),
      created_from: params.created_from?.trim() || undefined,
      created_to: params.created_to?.trim() || undefined,
      cursor: params.cursor?.trim() || undefined,
      limit: params.limit,
    }
    return this.request<RefundListPage>({
      method: 'GET',
      path: '/v1/refunds',
      query,
      scope: 'payment',
      signal: options?.signal,
    })
  }

  // ---------------------------------------------------------------------------
  // Payout API (rk_* scope) — Balances & Withdrawals
  // ---------------------------------------------------------------------------

  /**
   * Fetches unified available merchant balances per asset via `GET /v1/balances`.
   * Requires a Payout (`rk_*`) API key.
   */
  getBalances(options?: RequestCallOptions): Promise<PaymosBalance[]> {
    return this.request<PaymosBalance[]>({
      method: 'GET',
      path: '/v1/balances',
      scope: 'payout',
      signal: options?.signal,
    })
  }

  /**
   * Initiates a single-recipient withdrawal via `POST /v1/withdrawals`, idempotent via
   * `external_order_id`. Requires a Payout (`rk_*`) API key.
   * Rejects deposit-only networks (`NEAR`, `SUI`).
   */
  createWithdrawal(
    input: CreateWithdrawalInput,
    options?: RequestCallOptions,
  ): Promise<Withdrawal> {
    if (!input || typeof input !== 'object') {
      throw new PaymosConfigurationError('createWithdrawal input is required.')
    }

    const destinationAddress = requireNonEmptyString(
      input.destination_address,
      'destination_address',
    )
    const network = requireNonEmptyString(input.network, 'network').toUpperCase()
    if (DEPOSIT_ONLY_NETWORK_SET.has(network)) {
      throw new PaymosConfigurationError(
        `Network "${network}" is deposit-only on Paymos and does not support withdrawals.`,
      )
    }
    const currency = requireNonEmptyString(input.currency, 'currency').toUpperCase()
    const amount = validateDecimalAmount(input.amount, 'amount', { allowZero: false })
    if (
      typeof input.external_order_id !== 'string' ||
      input.external_order_id.trim().length === 0 ||
      input.external_order_id.length > 200
    ) {
      throw new PaymosConfigurationError(
        'external_order_id must be 1 to 200 UTF-16 code units.',
      )
    }
    const externalOrderId = input.external_order_id.trim()

    return this.request<Withdrawal>({
      method: 'POST',
      path: '/v1/withdrawals',
      body: {
        destination_address: destinationAddress,
        network,
        currency,
        amount,
        external_order_id: externalOrderId,
      },
      scope: 'payout',
      signal: options?.signal,
    })
  }

  /**
   * Fetches a withdrawal by ID via `GET /v1/withdrawals/{id}`.
   * Requires a Payout (`rk_*`) API key.
   */
  getWithdrawal(withdrawalId: string, options?: RequestCallOptions): Promise<Withdrawal> {
    return this.request<Withdrawal>({
      method: 'GET',
      path: `/v1/withdrawals/${encodePathSegment(withdrawalId, 'withdrawal_id')}`,
      scope: 'payout',
      signal: options?.signal,
    })
  }

  /**
   * Lists withdrawals via `GET /v1/withdrawals`.
   * Requires a Payout (`rk_*`) API key.
   */
  listWithdrawals(
    params: ListWithdrawalsParams = {},
    options?: RequestCallOptions,
  ): Promise<WithdrawalListPage> {
    const query: QueryParamsInput = {
      limit: params.limit,
      cursor: params.cursor?.trim() || undefined,
      status: normalizeStatusFilter(params.status),
      external_order_id: params.external_order_id?.trim() || undefined,
      created_from: params.created_from,
      created_to: params.created_to,
    }
    return this.request<WithdrawalListPage>({
      method: 'GET',
      path: '/v1/withdrawals',
      query,
      scope: 'payout',
      signal: options?.signal,
    })
  }

  /**
   * Cancels a withdrawal via `POST /v1/withdrawals/{id}/cancel`.
   * Requires a Payout (`rk_*`) API key and a non-empty `reason` (1 to 500 UTF-16 code units).
   */
  cancelWithdrawal(
    withdrawalId: string,
    reason: string,
    options?: RequestCallOptions,
  ): Promise<Withdrawal> {
    const validatedReason = validateCancellationReason(reason)
    return this.request<Withdrawal>({
      method: 'POST',
      path: `/v1/withdrawals/${encodePathSegment(withdrawalId, 'withdrawal_id')}/cancel`,
      body: { reason: validatedReason },
      scope: 'payout',
      signal: options?.signal,
    })
  }

  // ---------------------------------------------------------------------------
  // System & Configured Webhook Helpers
  // ---------------------------------------------------------------------------

  /**
   * Fetches Paymos server time via `GET /v1/time` (public unauthenticated endpoint).
   */
  getTime(options?: RequestCallOptions): Promise<PaymosServerTime> {
    return this.request<PaymosServerTime>({
      method: 'GET',
      path: '/v1/time',
      anonymous: true,
      signal: options?.signal,
    })
  }

  /**
   * Verifies a Paymos `X-Webhook-Signature` header using this client's configured
   * `webhookSecret` and `webhookToleranceSeconds`. Fails closed (`false`) when unset.
   */
  verifyWebhook(
    rawBody: string | Buffer | Uint8Array,
    signatureHeader: string | string[] | null | undefined,
    options: VerifyWebhookOptions = {},
  ): boolean {
    return verifyWebhookSignature(rawBody, signatureHeader, this.#webhookSecret, {
      toleranceSeconds: options.toleranceSeconds ?? this.webhookToleranceSeconds,
      nowSeconds: options.nowSeconds,
    })
  }

  /**
   * Verifies a Paymos `X-Webhook-Signature` header using this client's configured
   * `webhookSecret` and throws `PaymosWebhookSignatureError` on any failure.
   */
  assertWebhookSignature(
    rawBody: string | Buffer | Uint8Array,
    signatureHeader: string | string[] | null | undefined,
    options: VerifyWebhookOptions = {},
  ): VerifiedWebhookSignatureDetails {
    return assertValidWebhookSignature(rawBody, signatureHeader, this.#webhookSecret, {
      toleranceSeconds: options.toleranceSeconds ?? this.webhookToleranceSeconds,
      nowSeconds: options.nowSeconds,
    })
  }

  /**
   * Verifies the signature and parses the verified webhook JSON object payload using
   * this client's configured `webhookSecret` and `webhookToleranceSeconds`.
   */
  constructWebhookEvent<TData = Record<string, unknown>>(
    rawBody: string | Buffer | Uint8Array,
    signatureHeader: string | string[] | null | undefined,
    options: VerifyWebhookOptions = {},
  ): PaymosWebhookEvent<TData> {
    return constructWebhookEvent<TData>(rawBody, signatureHeader, this.#webhookSecret, {
      toleranceSeconds: options.toleranceSeconds ?? this.webhookToleranceSeconds,
      nowSeconds: options.nowSeconds,
    })
  }

  toJSON(): Record<string, unknown> {
    return {
      baseUrl: this.baseUrl,
      apiKey: maskApiKey(this.#apiKey),
      apiSecret: '[REDACTED]',
      payoutApiKey: this.#payoutApiKey ? maskApiKey(this.#payoutApiKey) : undefined,
      payoutApiSecret: this.#payoutApiSecret ? '[REDACTED]' : undefined,
      hasWebhookSecret: this.hasWebhookSecret,
      timeoutMs: this.#timeoutMs,
      maxResponseBytes: this.#maxResponseBytes,
      webhookToleranceSeconds: this.webhookToleranceSeconds,
    }
  }

  [inspect.custom](): string {
    return `PaymosClient ${inspect(this.toJSON(), { depth: 4, compact: true })}`
  }
}
