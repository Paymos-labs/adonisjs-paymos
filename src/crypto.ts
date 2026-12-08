import { createHash, createHmac } from 'node:crypto'
import { PaymosConfigurationError } from './errors.js'
import type { QueryParamsInput } from './types.js'

export const PAYMOS_TIMESTAMP_HEADER = 'X-Request-Timestamp'

const CONTROL_CHARS_RE = /[\u0000-\u001f\u007f]/
const INVALID_API_KEY_RE = /[\u0000-\u001f\u007f\s:]/
const ENCODED_DANGEROUS_SEGMENT_RE = /%(?:2f|5c|2e|00|0a|0d|3f|23)/i
const DOT_PATH_SEGMENT_RE = /(?:^|\/)\.\.?(?:\/|$)/
const MAX_PERCENT_DECODE_PASSES = 10

export interface SignRequestInput {
  apiKey: string
  apiSecret: string
  timestamp: string | number
  method: string
  path: string
  query?: string | QueryParamsInput
  body?: string | Uint8Array
}

export interface SignedRequestResult {
  readonly timestamp: string
  readonly bodyHash: string
  readonly stringToSign: string
  readonly signature: string
  readonly authorization: string
  readonly headers: {
    readonly Authorization: string
    readonly [PAYMOS_TIMESTAMP_HEADER]: string
  }
}

/**
 * RFC 3986 percent-encoding (also encodes `!`, `'`, `(`, `)`, `*`).
 */
export function rfc3986Encode(value: string): string {
  return encodeURIComponent(value).replace(
    /[!'()*]/g,
    (character) => `%${character.charCodeAt(0).toString(16).toUpperCase()}`,
  )
}

/**
 * Strictly validates a single Paymos resource ID path segment against path traversal,
 * slash/backslash injection, percent-encoded traversal (`%2f`, `%5c`, `%2e`), query/fragment
 * injection (`?`, `#`), and NUL/CRLF control characters.
 */
export function validatePathSegment(value: unknown, fieldName = 'id'): string {
  if (typeof value !== 'string' || value.length === 0) {
    throw new PaymosConfigurationError(`${fieldName} must be a non-empty string.`)
  }
  if (value !== value.trim()) {
    throw new PaymosConfigurationError(
      `${fieldName} must not have leading or trailing whitespace.`,
    )
  }
  let current = value
  let stabilized = false
  for (let pass = 0; pass < MAX_PERCENT_DECODE_PASSES; pass += 1) {
    if (
      CONTROL_CHARS_RE.test(current) ||
      /[\/\\?#\s]/.test(current) ||
      current === '.' ||
      current.includes('..') ||
      ENCODED_DANGEROUS_SEGMENT_RE.test(current)
    ) {
      throw new PaymosConfigurationError(
        `${fieldName} contains forbidden path segment characters.`,
      )
    }

    let decoded: string
    try {
      decoded = decodeURIComponent(current)
    } catch {
      throw new PaymosConfigurationError(`${fieldName} contains invalid percent-encoding.`)
    }

    if (decoded === current) {
      stabilized = true
      break
    }
    current = decoded
  }

  if (
    !stabilized ||
    CONTROL_CHARS_RE.test(current) ||
    /[\/\\?#\s]/.test(current) ||
    current === '.' ||
    current.includes('..') ||
    ENCODED_DANGEROUS_SEGMENT_RE.test(current)
  ) {
    throw new PaymosConfigurationError(
      `${fieldName} decodes to forbidden path segment characters.`,
    )
  }

  return value
}

/**
 * Strictly validates a full API request path (e.g. `/v1/invoices`).
 * Rejects non-root paths, protocol-relative `//`, dot segments (`/.` or `/..`),
 * backslashes, `?`, `#`, whitespace, control characters, and encoded traversal/control sequences
 * across arbitrary percent-encoding depth.
 */
export function validateRequestPath(path: unknown): string {
  if (
    typeof path !== 'string' ||
    !path.startsWith('/') ||
    path.startsWith('//') ||
    CONTROL_CHARS_RE.test(path) ||
    /[?#\\\s]/.test(path) ||
    DOT_PATH_SEGMENT_RE.test(path) ||
    path.includes('..') ||
    ENCODED_DANGEROUS_SEGMENT_RE.test(path)
  ) {
    throw new PaymosConfigurationError(
      'Request path must start with a single "/" and must not contain dot segments, "..", "\\", "?", "#", whitespace, control characters, or encoded traversal sequences.',
    )
  }

  let current = path
  let stabilized = false
  for (let pass = 0; pass < MAX_PERCENT_DECODE_PASSES; pass += 1) {
    if (
      CONTROL_CHARS_RE.test(current) ||
      /[?#\\\s]/.test(current) ||
      DOT_PATH_SEGMENT_RE.test(current) ||
      current.includes('..') ||
      ENCODED_DANGEROUS_SEGMENT_RE.test(current)
    ) {
      throw new PaymosConfigurationError(
        'Request path contains forbidden or encoded traversal characters.',
      )
    }

    let decoded: string
    try {
      decoded = decodeURIComponent(current)
    } catch {
      throw new PaymosConfigurationError('Request path contains invalid percent-encoding.')
    }

    if (decoded === current) {
      stabilized = true
      break
    }
    current = decoded
  }

  if (
    !stabilized ||
    CONTROL_CHARS_RE.test(current) ||
    /[?#\\\s]/.test(current) ||
    DOT_PATH_SEGMENT_RE.test(current) ||
    current.includes('..') ||
    ENCODED_DANGEROUS_SEGMENT_RE.test(current)
  ) {
    throw new PaymosConfigurationError(
      'Request path decodes to forbidden traversal or control characters.',
    )
  }

  return path
}

/**
 * Validates and RFC 3986-encodes a single URI path segment.
 */
export function encodePathSegment(value: string, fieldName = 'id'): string {
  return rfc3986Encode(validatePathSegment(value, fieldName))
}

function codePointCompare(a: string, b: string): number {
  return a < b ? -1 : a > b ? 1 : 0
}

/**
 * Builds a canonical Paymos query string using RFC 3986 percent-encoding,
 * code-point sorted keys, code-point sorted repeated values, and a leading `?` when non-empty.
 */
export function canonicalizeQuery(params: QueryParamsInput): string {
  const parts: string[] = []

  if (params instanceof URLSearchParams) {
    const grouped = new Map<string, string[]>()
    for (const [key, value] of params.entries()) {
      const existing = grouped.get(key)
      if (existing) {
        existing.push(value)
      } else {
        grouped.set(key, [value])
      }
    }

    for (const key of [...grouped.keys()].sort(codePointCompare)) {
      const values = [...grouped.get(key)!].sort(codePointCompare)
      for (const value of values) {
        if (value === '') {
          throw new TypeError(`Paymos query filter "${key}" cannot be empty.`)
        }
        parts.push(`${rfc3986Encode(key)}=${rfc3986Encode(value)}`)
      }
    }

    return parts.length === 0 ? '' : `?${parts.join('&')}`
  }

  for (const key of Object.keys(params).sort(codePointCompare)) {
    const raw = params[key]
    if (raw === undefined || raw === null) {
      continue
    }

    const values = Array.isArray(raw)
      ? [...raw].map(String).sort(codePointCompare)
      : [String(raw)]

    if (values.length === 0) {
      throw new TypeError(`Paymos query filter "${key}" cannot be an empty array.`)
    }

    for (const value of values) {
      if (value === '') {
        throw new TypeError(`Paymos query filter "${key}" cannot be empty.`)
      }
      parts.push(`${rfc3986Encode(key)}=${rfc3986Encode(value)}`)
    }
  }

  return parts.length === 0 ? '' : `?${parts.join('&')}`
}

/**
 * Computes lowercase hex SHA-256 of the exact request body bytes.
 * Returns `""` for an empty body (never `sha256("") = e3b0c442...`).
 */
export function computeBodyHash(body?: string | Uint8Array): string {
  if (body === undefined) {
    return ''
  }
  if (typeof body === 'string') {
    if (body.length === 0) {
      return ''
    }
    return createHash('sha256').update(body, 'utf8').digest('hex')
  }
  if (body.byteLength === 0) {
    return ''
  }
  return createHash('sha256').update(body).digest('hex')
}

function normalizeTimestamp(timestamp: string | number): string {
  if (typeof timestamp === 'number') {
    if (!Number.isSafeInteger(timestamp) || timestamp < 0) {
      throw new TypeError('Request timestamp must be a non-negative safe integer Unix timestamp.')
    }
    return String(timestamp)
  }
  if (typeof timestamp === 'string') {
    if (!/^(?:0|[1-9]\d*)$/.test(timestamp)) {
      throw new TypeError('Request timestamp must be a canonical non-negative integer string.')
    }
    const parsed = Number(timestamp)
    if (!Number.isSafeInteger(parsed) || parsed < 0) {
      throw new TypeError('Request timestamp must be a safe integer Unix timestamp.')
    }
    return timestamp
  }
  throw new TypeError('Request timestamp must be a non-negative safe integer or integer string.')
}

function normalizeQueryForSigning(query?: string | QueryParamsInput): string {
  if (query === undefined || query === '' || query === '?') {
    return ''
  }
  if (typeof query === 'string') {
    if (CONTROL_CHARS_RE.test(query) || /[#\s]/.test(query)) {
      throw new TypeError('Request query must not contain "#", whitespace, or control characters.')
    }
    return query.startsWith('?') ? query : `?${query}`
  }
  return canonicalizeQuery(query)
}

/**
 * Builds the canonical Paymos string-to-sign:
 * `"{timestamp}\n{UPPER_METHOD}\n{path}\n{query_with_optional_?_prefix}\n{sha256_hex_or_empty}"`.
 */
export function buildStringToSign(
  timestamp: string | number,
  method: string,
  path: string,
  query?: string | QueryParamsInput,
  body?: string | Uint8Array,
): string {
  const normalizedTs = normalizeTimestamp(timestamp)
  const normalizedQuery = normalizeQueryForSigning(query)
  const bodyHash = computeBodyHash(body)
  return `${normalizedTs}\n${method.toUpperCase()}\n${path}\n${normalizedQuery}\n${bodyHash}`
}

/**
 * Signs a Paymos Merchant API request using canonical HMAC-SHA256:
 * `Authorization: HMAC-SHA256 {api_key}:{base64(HMAC-SHA256(api_secret, stringToSign))}`
 * paired with `X-Request-Timestamp: {unix_seconds}`.
 */
export function signRequest(input: SignRequestInput): SignedRequestResult {
  if (
    typeof input.apiKey !== 'string' ||
    input.apiKey.length === 0 ||
    INVALID_API_KEY_RE.test(input.apiKey)
  ) {
    throw new TypeError(
      'apiKey must be a non-empty string without whitespace, colons, or control characters.',
    )
  }
  if (
    typeof input.apiSecret !== 'string' ||
    input.apiSecret.trim() === '' ||
    CONTROL_CHARS_RE.test(input.apiSecret)
  ) {
    throw new TypeError('apiSecret must be a non-empty string without control characters.')
  }
  if (
    typeof input.method !== 'string' ||
    input.method.length === 0 ||
    CONTROL_CHARS_RE.test(input.method) ||
    !/^[A-Za-z]+$/.test(input.method)
  ) {
    throw new TypeError('HTTP method must be a non-empty ASCII token.')
  }
  validateRequestPath(input.path)

  const timestamp = normalizeTimestamp(input.timestamp)
  const upperMethod = input.method.toUpperCase()
  const query = normalizeQueryForSigning(input.query)
  const bodyHash = computeBodyHash(input.body)
  const stringToSign = `${timestamp}\n${upperMethod}\n${input.path}\n${query}\n${bodyHash}`
  const signature = createHmac('sha256', input.apiSecret)
    .update(stringToSign, 'utf8')
    .digest('base64')
  const authorization = `HMAC-SHA256 ${input.apiKey}:${signature}`

  return {
    timestamp,
    bodyHash,
    stringToSign,
    signature,
    authorization,
    headers: {
      Authorization: authorization,
      [PAYMOS_TIMESTAMP_HEADER]: timestamp,
    },
  }
}
