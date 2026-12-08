import { inspect } from 'node:util'
import type { PaymosProblemDetails, PaymosProblemError } from './types.js'

const MAX_STORED_RESPONSE_BODY_CHARS = 2_048
const MAX_ERROR_TEXT_CHARS = 1_024

const SENSITIVE_HEADER_NAMES = new Set([
  'authorization',
  'proxy-authorization',
  'cookie',
  'set-cookie',
  ['x', 'api', 'key'].join('-'),
  ['x', 'api', 'secret'].join('-'),
  'x-paymos-secret',
  'x-webhook-signature',
])

/**
 * Redacts Paymos API keys, secrets, webhook secrets, and auth headers from free-form text
 * so credentials never leak into exception messages, logs, or stack traces.
 */
export function redactSensitiveText(input: string): string {
  if (typeof input !== 'string' || input.length === 0) {
    return ''
  }

  return input
    .replace(/HMAC-SHA256\s+[^\s,;'"}\]]+/gi, 'HMAC-SHA256 [REDACTED]')
    .replace(/Bearer\s+[^\s,;'"}\]]+/gi, 'Bearer [REDACTED]')
    .replace(/\b(?:pk|rk|sk)_(?:live|test)_[A-Za-z0-9_+/=-]+/gi, '[REDACTED]')
    .replace(/\bwhsec_[A-Za-z0-9_+/=-]+/gi, '[REDACTED]')
    .replace(
      /("(?:api_?secret|payout_?api_?secret|webhook_?secret|secret|authorization)"\s*:\s*)"[^"]*"/gi,
      '$1"[REDACTED]"',
    )
    .replace(
      /(\b(?:api_?secret|payout_?api_?secret|webhook_?secret)\s*=\s*)[^\s&;,]+/gi,
      '$1[REDACTED]',
    )
}

/**
 * Masks an API key down to its scope/environment prefix (e.g. `pk_test_***`).
 */
export function maskApiKey(apiKey: string): string {
  if (typeof apiKey !== 'string' || apiKey.length === 0) {
    return '[REDACTED]'
  }
  const scopedPrefix = /^(?:pk|rk)_(?:live|test)_/i.exec(apiKey)
  if (scopedPrefix) {
    return `${scopedPrefix[0]}***`
  }
  if (apiKey.length <= 6) {
    return '***'
  }
  return `${apiKey.slice(0, 4)}***`
}

/**
 * Returns a sanitized copy of HTTP response headers with sensitive headers redacted.
 */
export function sanitizeHeaders(headers: Headers): Headers {
  const sanitized = new Headers()
  headers.forEach((value, key) => {
    if (SENSITIVE_HEADER_NAMES.has(key.toLowerCase())) {
      sanitized.set(key, '[REDACTED]')
    } else {
      sanitized.set(key, redactSensitiveText(value))
    }
  })
  return sanitized
}

function truncateAndRedactBody(rawBody: string, maxChars = MAX_STORED_RESPONSE_BODY_CHARS): string {
  const redacted = redactSensitiveText(rawBody)
  if (redacted.length <= maxChars) {
    return redacted
  }
  return `${redacted.slice(0, maxChars)}...[truncated]`
}

function boundErrorText(text: string, maxChars = MAX_ERROR_TEXT_CHARS): string {
  return truncateAndRedactBody(text, maxChars)
}

export function parseProblemDetails(rawBody: string): PaymosProblemDetails | null {
  if (!rawBody || rawBody.trim() === '') {
    return null
  }

  let parsed: unknown
  try {
    parsed = JSON.parse(rawBody)
  } catch {
    return null
  }

  if (parsed === null || typeof parsed !== 'object' || Array.isArray(parsed)) {
    return null
  }

  const obj = parsed as Record<string, unknown>
  const problem: PaymosProblemDetails = {}
  if (typeof obj.type === 'string') problem.type = boundErrorText(obj.type)
  if (typeof obj.title === 'string') problem.title = boundErrorText(obj.title)
  if (typeof obj.status === 'number' && Number.isInteger(obj.status)) {
    problem.status = obj.status
  }
  if (typeof obj.detail === 'string') problem.detail = boundErrorText(obj.detail)
  if (typeof obj.code === 'string') problem.code = boundErrorText(obj.code, 256)
  if (typeof obj.field === 'string' || obj.field === null) {
    problem.field = typeof obj.field === 'string' ? boundErrorText(obj.field, 256) : null
  }
  if (typeof obj.trace_id === 'string') problem.trace_id = boundErrorText(obj.trace_id, 256)

  if (Array.isArray(obj.errors)) {
    problem.errors = obj.errors
      .filter(
        (item): item is Record<string, unknown> =>
          item !== null && typeof item === 'object' && !Array.isArray(item),
      )
      .slice(0, 50)
      .map((item) => {
        const entry: PaymosProblemError = {
          code: typeof item.code === 'string' ? boundErrorText(item.code, 256) : '',
          message: typeof item.message === 'string' ? boundErrorText(item.message) : '',
        }
        if (typeof item.field === 'string') {
          entry.field = boundErrorText(item.field, 256)
        } else if (item.field === null) {
          entry.field = null
        }
        return entry
      })
      .filter((entry) => entry.code !== '' || entry.message !== '')
  }

  return problem
}

export class PaymosError extends Error {
  constructor(message: string, options?: ErrorOptions) {
    super(redactSensitiveText(message), options)
    this.name = new.target.name
  }
}

export class PaymosConfigurationError extends PaymosError {}

export type PaymosWebhookErrorCode =
  | 'missing_secret'
  | 'invalid_options'
  | 'invalid_body'
  | 'invalid_header'
  | 'timestamp_out_of_range'
  | 'signature_mismatch'

export class PaymosWebhookSignatureError extends PaymosError {
  readonly code: PaymosWebhookErrorCode

  constructor(code: PaymosWebhookErrorCode, message: string) {
    super(message)
    this.code = code
  }
}

export class PaymosWebhookPayloadError extends PaymosError {}

export class PaymosApiError extends PaymosError {
  readonly status: number
  readonly code: string | undefined
  readonly title: string | undefined
  readonly detail: string
  readonly field: string | null | undefined
  readonly errors: readonly PaymosProblemError[]
  readonly traceId: string | undefined
  readonly problem: PaymosProblemDetails | null
  readonly headers: Headers
  readonly responseBody: string

  constructor(status: number, rawBody: string, headers: Headers = new Headers()) {
    const problem = parseProblemDetails(rawBody)
    const redactedBody = truncateAndRedactBody(rawBody)
    const validationSummary =
      problem?.errors && problem.errors.length > 0
        ? problem.errors
            .map((item) => (item.field ? `${item.field}: ${item.message}` : item.message))
            .join('; ')
        : ''
    const detail = boundErrorText(
      problem?.detail ||
        problem?.title ||
        problem?.code ||
        `Paymos API returned HTTP ${status}.`,
    )
    const fullMessage = boundErrorText(
      validationSummary
        ? `Paymos API ${status}: ${detail} (${validationSummary})`
        : `Paymos API ${status}: ${detail}`,
    )

    super(fullMessage)
    this.status = status
    this.problem = problem
    this.code = problem?.code
    this.title = problem?.title
    this.detail = detail
    this.field = problem?.field
    this.errors = Object.freeze([...(problem?.errors ?? [])])
    this.traceId = problem?.trace_id
    this.headers = sanitizeHeaders(headers)
    this.responseBody = redactedBody
  }

  get retryAfterSeconds(): number | null {
    const raw = this.headers.get('retry-after')
    if (!raw) {
      return null
    }
    const trimmed = raw.trim()
    if (/^\d+$/.test(trimmed)) {
      return Number(trimmed)
    }
    const parsedDate = Date.parse(trimmed)
    return Number.isNaN(parsedDate)
      ? null
      : Math.max(0, Math.ceil((parsedDate - Date.now()) / 1000))
  }

  toJSON(): Record<string, unknown> {
    return {
      name: this.name,
      status: this.status,
      code: this.code,
      title: this.title,
      detail: this.detail,
      field: this.field,
      errors: this.errors,
      traceId: this.traceId,
      retryAfterSeconds: this.retryAfterSeconds,
    }
  }

  [inspect.custom](): string {
    return `${this.name} ${inspect(this.toJSON(), { depth: 4, compact: true })}`
  }
}
