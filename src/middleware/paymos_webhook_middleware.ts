import type { HttpContext } from '@adonisjs/core/http'
import type { NextFn } from '@adonisjs/core/types/http'
import type { PaymosClient } from '../client.js'
import { detectCredentialEnvironment } from '../define_config.js'
import {
  PaymosConfigurationError,
  PaymosWebhookSignatureError,
  type PaymosWebhookErrorCode,
} from '../errors.js'
import type { PaymosWebhookEvent } from '../types.js'
import {
  assertValidWebhookSignature,
  DEFAULT_WEBHOOK_TOLERANCE_SECONDS,
  parseWebhookPayload,
  parseWebhookSignatureHeader,
  PAYMOS_WEBHOOK_SIGNATURE_HEADER,
} from '../webhooks.js'

export const DEFAULT_WEBHOOK_MAX_BODY_BYTES = 1_048_576 // 1 MiB
export const MIN_WEBHOOK_MAX_BODY_BYTES = 256
export const MAX_WEBHOOK_MAX_BODY_BYTES = 10_485_760 // 10 MiB

export const PAYMOS_PROBLEM_CONTENT_TYPE = 'application/problem+json; charset=utf-8'
export const PAYMOS_PROBLEM_TYPE_BASE = 'https://paymos.io/docs/errors/codes'

export type PaymosWebhookMiddlewareErrorCode =
  | PaymosWebhookErrorCode
  | 'missing_signature'
  | 'missing_raw_body'
  | 'payload_too_large'
  | 'invalid_payload'
  | 'environment_mismatch'

export type PaymosWebhookPublicErrorCode =
  | 'invalid_signature'
  | 'missing_signature'
  | 'invalid_header'
  | 'timestamp_out_of_range'
  | 'missing_raw_body'
  | 'payload_too_large'
  | 'invalid_payload'
  | 'environment_mismatch'
  | 'internal_error'

export interface PaymosWebhookMiddlewareErrorContext {
  readonly status: 400 | 401 | 403 | 413
  readonly code: PaymosWebhookMiddlewareErrorCode
  readonly message: string
}

export interface PaymosWebhookProblemDetails {
  readonly type: string
  readonly title: string
  readonly status: 400 | 401 | 403 | 413 | 500
  readonly detail: string
  readonly code: PaymosWebhookPublicErrorCode
}

export interface PaymosWebhookMiddlewareOptions {
  /**
   * Optional webhook signing secret (`whsec_*`).
   * If omitted, resolves the `paymos` singleton from `ctx.containerResolver` (`config/paymos.ts`).
   * If explicitly set to `""` or `undefined`, fails closed with HTTP `401`.
   */
  webhookSecret?: string
  /** Optional Paymos API key (`pk_live_*`/`pk_test_*`/`rk_live_*`/`rk_test_*`) for environment parity checks. */
  apiKey?: string
  /** Optional explicit Paymos environment (`'production'`/`'live'` or `'sandbox'`/`'test'`). */
  environment?: string
  /** Replay-window tolerance in seconds (`0..86400`). Defaults to config value or `300`. */
  toleranceSeconds?: number
  /**
   * Maximum allowed webhook raw body size in bytes (`256..10_485_760`).
   * Defaults to `1_048_576` (1 MiB). Oversized bodies are rejected with HTTP `413`
   * before HMAC verification and JSON parsing.
   */
  maxBodyBytes?: number
  /** Header name carrying the Paymos signature. Defaults to `X-Webhook-Signature`. */
  signatureHeader?: string
  /** Optional clock (or Unix timestamp in seconds) for deterministic verification. */
  nowSeconds?: number | ((ctx: HttpContext) => number)
  /**
   * Optional custom error responder. Defaults to an RFC 9457 `application/problem+json`
   * Problem Details response (`{ type, title, status, detail, code }`).
   */
  onError?: (
    error: PaymosWebhookMiddlewareErrorContext,
    ctx: HttpContext,
  ) => unknown | Promise<unknown>
}

declare module '@adonisjs/core/http' {
  interface HttpContext {
    paymosWebhookEvent?: PaymosWebhookEvent
    paymosWebhookRawBody?: string
  }

  interface Request {
    paymosWebhookEvent?: PaymosWebhookEvent
    paymosWebhookRawBody?: string
  }
}

const HTTP_TITLES: Record<400 | 401 | 403 | 413 | 500, string> = {
  400: 'Bad Request',
  401: 'Unauthorized',
  403: 'Forbidden',
  413: 'Payload Too Large',
  500: 'Internal Server Error',
}

type PaymosEnvironment = 'live' | 'test'

function parseExplicitEnvironment(
  rawValue: unknown,
): { present: boolean; value: PaymosEnvironment | null } {
  if (rawValue === undefined || rawValue === null) {
    return { present: false, value: null }
  }
  if (typeof rawValue !== 'string') {
    return { present: true, value: null }
  }
  const normalized = rawValue.trim().toLowerCase()
  if (normalized === '') {
    return { present: false, value: null }
  }
  if (normalized === 'live' || normalized === 'production' || normalized === 'prod') {
    return { present: true, value: 'live' }
  }
  if (normalized === 'test' || normalized === 'sandbox') {
    return { present: true, value: 'test' }
  }
  return { present: true, value: null }
}

function resolveWebhookEnvironment(sources: {
  environment?: unknown
  apiKey?: unknown
  clientEnvironment?: PaymosEnvironment | null
  webhookSecret?: unknown
}): { ok: true; expectedEnvironment: PaymosEnvironment | null } | { ok: false; message: string } {
  const parsedEnv = parseExplicitEnvironment(sources.environment)
  if (parsedEnv.present && parsedEnv.value === null) {
    return {
      ok: false,
      message: 'Configured Paymos environment must be "production"/"live" or "sandbox"/"test".',
    }
  }

  const detected = new Set<PaymosEnvironment>()
  if (parsedEnv.value !== null) {
    detected.add(parsedEnv.value)
  }
  const apiKeyEnv =
    typeof sources.apiKey === 'string' ? detectCredentialEnvironment(sources.apiKey.trim()) : null
  if (apiKeyEnv !== null) {
    detected.add(apiKeyEnv)
  }
  if (sources.clientEnvironment === 'live' || sources.clientEnvironment === 'test') {
    detected.add(sources.clientEnvironment)
  }
  const secretEnv =
    typeof sources.webhookSecret === 'string'
      ? detectCredentialEnvironment(sources.webhookSecret.trim())
      : null
  if (secretEnv !== null) {
    detected.add(secretEnv)
  }

  if (detected.has('live') && detected.has('test')) {
    return {
      ok: false,
      message:
        'Webhook secret prefix conflicts with the configured Paymos API key or environment.',
    }
  }

  const expectedEnvironment =
    parsedEnv.value ?? apiKeyEnv ?? sources.clientEnvironment ?? secretEnv ?? null
  return { ok: true, expectedEnvironment }
}

interface PublicWebhookProblem {
  readonly code: PaymosWebhookPublicErrorCode
  readonly detail: string
}

const DEFAULT_SIGNATURE_PROBLEM: PublicWebhookProblem = {
  code: 'invalid_signature',
  detail: 'Webhook signature verification failed.',
}

const PUBLIC_SIGNATURE_ERROR_MESSAGES: Record<PaymosWebhookErrorCode, string> = {
  missing_secret: 'Webhook signing secret is not configured.',
  invalid_options: 'Webhook verification configuration is invalid.',
  invalid_body: 'Webhook request body is invalid.',
  invalid_header: 'Webhook signature header is missing or malformed.',
  timestamp_out_of_range: 'Webhook timestamp is outside the allowed replay window.',
  signature_mismatch: 'Webhook signature verification failed.',
}

function mapErrorToPublicProblem(
  error: PaymosWebhookMiddlewareErrorContext,
): PublicWebhookProblem {
  switch (error.code) {
    case 'missing_signature':
      return {
        code: 'missing_signature',
        detail: 'Webhook signature header is missing.',
      }
    case 'invalid_header':
      return {
        code: 'invalid_header',
        detail: 'Webhook signature header is missing or malformed.',
      }
    case 'timestamp_out_of_range':
      return {
        code: 'timestamp_out_of_range',
        detail: 'Webhook timestamp is outside the allowed replay window.',
      }
    case 'missing_raw_body':
      return {
        code: 'missing_raw_body',
        detail: 'Raw webhook request body is required for signature verification.',
      }
    case 'payload_too_large':
      return {
        code: 'payload_too_large',
        detail: 'Webhook request body exceeds the maximum allowed size.',
      }
    case 'invalid_payload':
      return {
        code: 'invalid_payload',
        detail: 'Webhook payload must be a valid JSON object.',
      }
    case 'environment_mismatch':
      return {
        code: 'environment_mismatch',
        detail:
          'Webhook secret or event environment does not match the configured Paymos environment.',
      }
    case 'missing_secret':
    case 'invalid_options':
    case 'invalid_body':
    case 'signature_mismatch':
      return DEFAULT_SIGNATURE_PROBLEM
    default: {
      const _exhaustive: never = error.code
      void _exhaustive
      return DEFAULT_SIGNATURE_PROBLEM
    }
  }
}

function validateMaxBodyBytes(value: unknown): number {
  if (
    typeof value !== 'number' ||
    !Number.isSafeInteger(value) ||
    value < MIN_WEBHOOK_MAX_BODY_BYTES ||
    value > MAX_WEBHOOK_MAX_BODY_BYTES
  ) {
    throw new PaymosConfigurationError(
      `maxBodyBytes must be an integer between ${MIN_WEBHOOK_MAX_BODY_BYTES} and ${MAX_WEBHOOK_MAX_BODY_BYTES}.`,
    )
  }
  return value
}

function sendErrorResponse(
  ctx: HttpContext,
  error: PaymosWebhookMiddlewareErrorContext,
  onError?: PaymosWebhookMiddlewareOptions['onError'],
): unknown | Promise<unknown> {
  if (onError) {
    return onError(error, ctx)
  }

  const { code: publicCode, detail: publicDetail } = mapErrorToPublicProblem(error)
  const payload: PaymosWebhookProblemDetails = {
    type: `${PAYMOS_PROBLEM_TYPE_BASE}#${publicCode}`,
    title: HTTP_TITLES[error.status],
    status: error.status,
    detail: publicDetail,
    code: publicCode,
  }

  const response = ctx.response.status(error.status)
  const headerTarget =
    typeof response.header === 'function'
      ? response
      : typeof ctx.response.header === 'function'
        ? ctx.response
        : null

  if (headerTarget) {
    headerTarget.header('content-type', PAYMOS_PROBLEM_CONTENT_TYPE)
    headerTarget.header('x-content-type-options', 'nosniff')
    headerTarget.header('cache-control', 'no-store')
  } else if (typeof response.type === 'function') {
    response.type('application/problem+json', 'utf-8')
  } else if (typeof ctx.response.type === 'function') {
    ctx.response.type('application/problem+json', 'utf-8')
  }

  if (typeof response.json === 'function') {
    return response.json(payload)
  }
  return response.send(payload)
}

function readSignatureHeader(
  ctx: HttpContext,
  headerName: string,
): { present: boolean; value: string | string[] | undefined } {
  const lower = headerName.toLowerCase()
  if (typeof ctx.request.headers === 'function') {
    const allHeaders = ctx.request.headers()
    if (allHeaders && typeof allHeaders === 'object' && Object.hasOwn(allHeaders, lower)) {
      const raw = allHeaders[lower]
      return { present: raw !== undefined, value: raw }
    }
  }
  const value = ctx.request.header(headerName)
  return { present: value !== undefined, value }
}

function hasExplicitSecretOption(options?: PaymosWebhookMiddlewareOptions): boolean {
  return Boolean(options && Object.hasOwn(options, 'webhookSecret'))
}

async function resolveContainerClient(ctx: HttpContext): Promise<PaymosClient | null> {
  const resolver = ctx.containerResolver
  if (!resolver || typeof resolver.make !== 'function') {
    return null
  }
  try {
    const resolved = await resolver.make('paymos')
    if (
      resolved &&
      typeof resolved === 'object' &&
      typeof (resolved as PaymosClient).assertWebhookSignature === 'function'
    ) {
      return resolved as PaymosClient
    }
    return null
  } catch {
    return null
  }
}

/**
 * AdonisJS v6 route middleware for fail-closed Paymos webhook verification.
 *
 * Enforces `maxBodyBytes` (default `1 MiB`, HTTP `413` on oversized bodies) BEFORE
 * verifying `ctx.request.raw()` against `X-Webhook-Signature` (`t={ts},v1={hex}` with
 * dual-`v1` secret rotation, constant-time `timingSafeEqual`, and replay-window enforcement),
 * rejects non-object JSON payloads, and attaches the verified typed `PaymosWebhookEvent`
 * to both `ctx.paymosWebhookEvent` and `ctx.request.paymosWebhookEvent`.
 */
export class PaymosWebhookMiddleware {
  readonly #defaultOptions: PaymosWebhookMiddlewareOptions

  constructor(options: PaymosWebhookMiddlewareOptions = {}) {
    if (options.maxBodyBytes !== undefined) {
      validateMaxBodyBytes(options.maxBodyBytes)
    }
    const envCheck = resolveWebhookEnvironment({
      environment: options.environment,
      apiKey: options.apiKey,
      webhookSecret: options.webhookSecret,
    })
    if (!envCheck.ok) {
      throw new PaymosConfigurationError(envCheck.message)
    }
    this.#defaultOptions = options
  }

  async handle(
    ctx: HttpContext,
    next: NextFn,
    routeOptions: PaymosWebhookMiddlewareOptions | undefined = undefined,
  ): Promise<unknown> {
    const maxBodyBytes = validateMaxBodyBytes(
      routeOptions?.maxBodyBytes ??
        this.#defaultOptions.maxBodyBytes ??
        DEFAULT_WEBHOOK_MAX_BODY_BYTES,
    )

    const onError = routeOptions?.onError ?? this.#defaultOptions.onError
    const headerName =
      routeOptions?.signatureHeader?.trim() ||
      this.#defaultOptions.signatureHeader?.trim() ||
      PAYMOS_WEBHOOK_SIGNATURE_HEADER

    const explicitRouteSecret = hasExplicitSecretOption(routeOptions)
    const explicitDefaultSecret = hasExplicitSecretOption(this.#defaultOptions)

    let explicitSecret: string | undefined
    let containerClient: PaymosClient | null = null

    if (explicitRouteSecret) {
      explicitSecret = routeOptions?.webhookSecret
    } else if (explicitDefaultSecret) {
      explicitSecret = this.#defaultOptions.webhookSecret
    } else {
      containerClient = await resolveContainerClient(ctx)
    }

    if (explicitRouteSecret || explicitDefaultSecret) {
      if (typeof explicitSecret !== 'string' || explicitSecret.trim() === '') {
        return sendErrorResponse(
          ctx,
          {
            status: 401,
            code: 'missing_secret',
            message: PUBLIC_SIGNATURE_ERROR_MESSAGES.missing_secret,
          },
          onError,
        )
      }
    } else if (!containerClient || !containerClient.hasWebhookSecret) {
      return sendErrorResponse(
        ctx,
        {
          status: 401,
          code: 'missing_secret',
          message: PUBLIC_SIGNATURE_ERROR_MESSAGES.missing_secret,
        },
        onError,
      )
    }

    const headerLookup = readSignatureHeader(ctx, headerName)
    if (!headerLookup.present || headerLookup.value === '') {
      return sendErrorResponse(
        ctx,
        {
          status: 401,
          code: 'missing_signature',
          message: 'Webhook signature header is missing.',
        },
        onError,
      )
    }

    if (!parseWebhookSignatureHeader(headerLookup.value)) {
      return sendErrorResponse(
        ctx,
        {
          status: 401,
          code: 'invalid_header',
          message: PUBLIC_SIGNATURE_ERROR_MESSAGES.invalid_header,
        },
        onError,
      )
    }

    const rawBody: unknown = typeof ctx.request.raw === 'function' ? ctx.request.raw() : null
    if (
      (typeof rawBody !== 'string' && !Buffer.isBuffer(rawBody) && !(rawBody instanceof Uint8Array)) ||
      rawBody.length === 0
    ) {
      return sendErrorResponse(
        ctx,
        {
          status: 400,
          code: 'missing_raw_body',
          message: 'Raw webhook request body is required for signature verification.',
        },
        onError,
      )
    }

    const rawByteLength =
      typeof rawBody === 'string' ? Buffer.byteLength(rawBody, 'utf8') : rawBody.byteLength
    if (rawByteLength > maxBodyBytes) {
      return sendErrorResponse(
        ctx,
        {
          status: 413,
          code: 'payload_too_large',
          message: 'Webhook request body exceeds the maximum allowed size.',
        },
        onError,
      )
    }

    const rawNow = routeOptions?.nowSeconds ?? this.#defaultOptions.nowSeconds
    let nowSeconds: number | undefined
    if (typeof rawNow === 'function') {
      try {
        nowSeconds = rawNow(ctx)
      } catch {
        return sendErrorResponse(
          ctx,
          {
            status: 401,
            code: 'invalid_options',
            message: PUBLIC_SIGNATURE_ERROR_MESSAGES.invalid_options,
          },
          onError,
        )
      }
    } else {
      nowSeconds = rawNow
    }

    const toleranceSeconds =
      routeOptions?.toleranceSeconds ??
      this.#defaultOptions.toleranceSeconds ??
      containerClient?.webhookToleranceSeconds ??
      DEFAULT_WEBHOOK_TOLERANCE_SECONDS

    try {
      if (containerClient && !explicitRouteSecret && !explicitDefaultSecret) {
        containerClient.assertWebhookSignature(rawBody, headerLookup.value, {
          toleranceSeconds,
          nowSeconds,
        })
      } else {
        assertValidWebhookSignature(rawBody, headerLookup.value, explicitSecret, {
          toleranceSeconds,
          nowSeconds,
        })
      }
    } catch (error) {
      const code: PaymosWebhookErrorCode =
        error instanceof PaymosWebhookSignatureError &&
        Object.hasOwn(PUBLIC_SIGNATURE_ERROR_MESSAGES, error.code)
          ? error.code
          : 'signature_mismatch'
      return sendErrorResponse(
        ctx,
        {
          status: 401,
          code,
          message: PUBLIC_SIGNATURE_ERROR_MESSAGES[code],
        },
        onError,
      )
    }

    let event: PaymosWebhookEvent
    try {
      event = parseWebhookPayload(rawBody)
    } catch {
      return sendErrorResponse(
        ctx,
        {
          status: 400,
          code: 'invalid_payload',
          message: 'Webhook payload must be a valid JSON object.',
        },
        onError,
      )
    }

    if (containerClient === null) {
      containerClient = await resolveContainerClient(ctx)
    }

    const envResolution = resolveWebhookEnvironment({
      environment: routeOptions?.environment ?? this.#defaultOptions.environment,
      apiKey: routeOptions?.apiKey ?? this.#defaultOptions.apiKey,
      clientEnvironment: containerClient?.environment ?? null,
      webhookSecret: explicitRouteSecret || explicitDefaultSecret ? explicitSecret : undefined,
    })
    if (!envResolution.ok) {
      return sendErrorResponse(
        ctx,
        {
          status: 403,
          code: 'environment_mismatch',
          message:
            'Webhook secret or event environment does not match the configured Paymos environment.',
        },
        onError,
      )
    }

    if (envResolution.expectedEnvironment !== null) {
      const eventData =
        event.data !== null && typeof event.data === 'object' && !Array.isArray(event.data)
          ? (event.data as Record<string, unknown>)
          : null
      const expectedIsTest = envResolution.expectedEnvironment === 'test'
      if (
        !eventData ||
        !Object.prototype.hasOwnProperty.call(eventData, 'is_test') ||
        typeof eventData.is_test !== 'boolean' ||
        eventData.is_test !== expectedIsTest
      ) {
        return sendErrorResponse(
          ctx,
          {
            status: 403,
            code: 'environment_mismatch',
            message:
              'Webhook secret or event environment does not match the configured Paymos environment.',
          },
          onError,
        )
      }
    }

    const rawBodyString =
      typeof rawBody === 'string' ? rawBody : Buffer.from(rawBody).toString('utf8')
    ctx.paymosWebhookEvent = event
    ctx.paymosWebhookRawBody = rawBodyString
    ctx.request.paymosWebhookEvent = event
    ctx.request.paymosWebhookRawBody = rawBodyString

    return next()
  }
}

export default PaymosWebhookMiddleware
