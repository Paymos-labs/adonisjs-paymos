import { createHmac, timingSafeEqual } from 'node:crypto'
import { PaymosWebhookPayloadError, PaymosWebhookSignatureError } from './errors.js'
import type { PaymosWebhookEvent } from './types.js'

export const PAYMOS_WEBHOOK_SIGNATURE_HEADER = 'X-Webhook-Signature'
export const DEFAULT_WEBHOOK_TOLERANCE_SECONDS = 300
export const MIN_WEBHOOK_TOLERANCE_SECONDS = 0
export const MAX_WEBHOOK_TOLERANCE_SECONDS = 86_400

const HEX_64_RE = /^[0-9a-fA-F]{64}$/
const CANONICAL_UINT_RE = /^(?:0|[1-9]\d*)$/
const strictUtf8Decoder = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true })

export interface VerifyWebhookOptions {
  /** Allowed clock skew / replay window in seconds (`0..86400`). Defaults to `300`. */
  toleranceSeconds?: number
  /** Current Unix timestamp in seconds. Defaults to `Math.floor(Date.now() / 1000)`. */
  nowSeconds?: number
}

export interface ParsedWebhookSignature {
  readonly timestamp: number
  readonly signatures: readonly string[]
}

export interface VerifiedWebhookSignatureDetails {
  readonly timestamp: number
  readonly matchedIndex: number
  readonly signatureCount: number
  readonly skewSeconds: number
}

export interface BuildWebhookSignatureHeaderInput {
  secret: string
  timestamp: number
  rawBody: string | Buffer | Uint8Array
  secondarySecret?: string
}

function toRawBuffer(rawBody: unknown): Buffer | null {
  if (Buffer.isBuffer(rawBody)) {
    return rawBody
  }
  if (rawBody instanceof Uint8Array) {
    return Buffer.from(rawBody.buffer, rawBody.byteOffset, rawBody.byteLength)
  }
  if (typeof rawBody === 'string') {
    return Buffer.from(rawBody, 'utf8')
  }
  return null
}

/**
 * Strictly parses a Paymos `X-Webhook-Signature` header (`t={unix},v1={64-hex}[,v1={64-hex}]`).
 * Fails closed (`null`) on empty/duplicate headers, malformed segments, duplicate or non-integer `t=`,
 * malformed `v1=` values, or missing `v1=`.
 */
export function parseWebhookSignatureHeader(
  header: string | string[] | null | undefined,
): ParsedWebhookSignature | null {
  if (typeof header !== 'string' || header.trim() === '') {
    return null
  }

  let timestamp: number | undefined
  let timestampCount = 0
  const signatures: string[] = []

  for (const rawPart of header.split(',')) {
    const part = rawPart.trim()
    if (part === '') {
      return null
    }

    const eqIndex = part.indexOf('=')
    if (eqIndex < 1) {
      return null
    }

    const key = part.slice(0, eqIndex).trim()
    const value = part.slice(eqIndex + 1).trim()
    if (key === '' || value === '') {
      return null
    }

    if (key === 't') {
      timestampCount += 1
      if (timestampCount > 1 || !CANONICAL_UINT_RE.test(value)) {
        return null
      }
      const parsed = Number(value)
      if (!Number.isSafeInteger(parsed) || parsed < 0) {
        return null
      }
      timestamp = parsed
    } else if (key === 'v1') {
      if (!HEX_64_RE.test(value)) {
        return null
      }
      signatures.push(value)
    }
  }

  if (timestamp === undefined || timestampCount !== 1 || signatures.length === 0) {
    return null
  }

  return { timestamp, signatures }
}

/**
 * Computes a lowercase hex HMAC-SHA256 Paymos webhook signature over `{timestamp}.{rawBody}`.
 */
export function signWebhookPayload(
  secret: string,
  timestamp: number,
  rawBody: string | Buffer | Uint8Array,
): string {
  if (typeof secret !== 'string' || secret.trim() === '') {
    throw new TypeError('Webhook secret must be a non-empty string.')
  }
  if (!Number.isSafeInteger(timestamp) || timestamp < 0) {
    throw new TypeError('Webhook timestamp must be a non-negative integer Unix timestamp.')
  }
  const bodyBuffer = toRawBuffer(rawBody)
  if (bodyBuffer === null) {
    throw new TypeError('Webhook rawBody must be a string, Buffer, or Uint8Array.')
  }

  return createHmac('sha256', secret)
    .update(`${timestamp}.`)
    .update(bodyBuffer)
    .digest('hex')
}

/**
 * Constructs a valid Paymos `X-Webhook-Signature` header (`t={ts},v1={hex}`),
 * optionally adding a second `v1=` signature to simulate 24h secret rotation.
 */
export function buildWebhookSignatureHeader(input: BuildWebhookSignatureHeaderInput): string {
  const primary = signWebhookPayload(input.secret, input.timestamp, input.rawBody)
  const parts = [`t=${input.timestamp}`, `v1=${primary}`]
  if (typeof input.secondarySecret === 'string' && input.secondarySecret.trim() !== '') {
    const secondary = signWebhookPayload(input.secondarySecret, input.timestamp, input.rawBody)
    parts.push(`v1=${secondary}`)
  }
  return parts.join(',')
}

/**
 * Verifies a Paymos `X-Webhook-Signature` header over the exact raw request body bytes.
 * Supports dual-`v1=` secret rotation, constant-time `timingSafeEqual`, and bounded replay
 * window enforcement (`0..86400`, default `300s`).
 *
 * Fails closed by throwing `PaymosWebhookSignatureError` on any invalid secret, options,
 * body, header, replay skew, or signature mismatch.
 */
export function assertValidWebhookSignature(
  rawBody: string | Buffer | Uint8Array,
  signatureHeader: string | string[] | null | undefined,
  secret: string | null | undefined,
  options: VerifyWebhookOptions = {},
): VerifiedWebhookSignatureDetails {
  if (typeof secret !== 'string' || secret.trim() === '') {
    throw new PaymosWebhookSignatureError(
      'missing_secret',
      'Webhook signing secret is not configured.',
    )
  }

  const toleranceSeconds =
    options.toleranceSeconds === undefined
      ? DEFAULT_WEBHOOK_TOLERANCE_SECONDS
      : options.toleranceSeconds

  if (
    typeof toleranceSeconds !== 'number' ||
    !Number.isSafeInteger(toleranceSeconds) ||
    toleranceSeconds < MIN_WEBHOOK_TOLERANCE_SECONDS ||
    toleranceSeconds > MAX_WEBHOOK_TOLERANCE_SECONDS
  ) {
    throw new PaymosWebhookSignatureError(
      'invalid_options',
      `Webhook toleranceSeconds must be an integer between ${MIN_WEBHOOK_TOLERANCE_SECONDS} and ${MAX_WEBHOOK_TOLERANCE_SECONDS}.`,
    )
  }

  const nowSeconds =
    options.nowSeconds === undefined ? Math.floor(Date.now() / 1000) : options.nowSeconds

  if (typeof nowSeconds !== 'number' || !Number.isSafeInteger(nowSeconds) || nowSeconds < 0) {
    throw new PaymosWebhookSignatureError(
      'invalid_options',
      'Webhook nowSeconds must be a non-negative integer Unix timestamp.',
    )
  }

  const bodyBuffer = toRawBuffer(rawBody)
  if (bodyBuffer === null) {
    throw new PaymosWebhookSignatureError(
      'invalid_body',
      'Webhook rawBody must be a string, Buffer, or Uint8Array.',
    )
  }

  const parsed = parseWebhookSignatureHeader(signatureHeader)
  if (!parsed) {
    throw new PaymosWebhookSignatureError(
      'invalid_header',
      `${PAYMOS_WEBHOOK_SIGNATURE_HEADER} header is missing or malformed.`,
    )
  }

  const skewSeconds = Math.abs(nowSeconds - parsed.timestamp)
  if (skewSeconds > toleranceSeconds) {
    throw new PaymosWebhookSignatureError(
      'timestamp_out_of_range',
      'Webhook timestamp is outside the allowed replay window.',
    )
  }

  const expected = createHmac('sha256', secret)
    .update(`${parsed.timestamp}.`)
    .update(bodyBuffer)
    .digest()

  let matchedIndex = -1
  for (let index = 0; index < parsed.signatures.length; index += 1) {
    const candidateHex = parsed.signatures[index]!
    if (!HEX_64_RE.test(candidateHex)) {
      continue
    }
    const candidate = Buffer.from(candidateHex, 'hex')
    if (candidate.length === expected.length && timingSafeEqual(candidate, expected)) {
      if (matchedIndex === -1) {
        matchedIndex = index
      }
    }
  }

  if (matchedIndex === -1) {
    throw new PaymosWebhookSignatureError(
      'signature_mismatch',
      'Webhook signature does not match payload.',
    )
  }

  return {
    timestamp: parsed.timestamp,
    matchedIndex,
    signatureCount: parsed.signatures.length,
    skewSeconds,
  }
}

/**
 * Verifies a Paymos `X-Webhook-Signature` header over raw request body bytes.
 * Always fails closed, returning `false` on empty/missing secret, malformed/duplicate `t=`,
 * invalid options, replay-window skew, or mismatched signatures.
 */
export function verifyWebhookSignature(
  rawBody: string | Buffer | Uint8Array,
  signatureHeader: string | string[] | null | undefined,
  secret: string | null | undefined,
  options: VerifyWebhookOptions = {},
): boolean {
  try {
    assertValidWebhookSignature(rawBody, signatureHeader, secret, options)
    return true
  } catch {
    return false
  }
}

/**
 * Strictly decodes and parses a raw webhook body into a plain JSON object.
 * Rejects empty bodies, invalid UTF-8, invalid JSON, `null`, arrays, and primitives.
 */
export function parseWebhookPayload<TData = Record<string, unknown>>(
  rawBody: string | Buffer | Uint8Array,
): PaymosWebhookEvent<TData> {
  const bodyBuffer = toRawBuffer(rawBody)
  if (bodyBuffer === null || bodyBuffer.byteLength === 0) {
    throw new PaymosWebhookPayloadError('Webhook payload cannot be empty.')
  }

  let text: string
  try {
    text = strictUtf8Decoder.decode(bodyBuffer)
  } catch (error) {
    throw new PaymosWebhookPayloadError('Webhook payload is not valid UTF-8.', { cause: error })
  }

  const jsonText = text.startsWith('\uFEFF') ? text.slice(1) : text
  let parsed: unknown
  try {
    parsed = JSON.parse(jsonText)
  } catch (error) {
    throw new PaymosWebhookPayloadError('Webhook payload is not valid JSON.', { cause: error })
  }

  if (parsed === null || typeof parsed !== 'object' || Array.isArray(parsed)) {
    throw new PaymosWebhookPayloadError(
      'Webhook payload must be a JSON object (arrays, null, and primitives are rejected).',
    )
  }

  return parsed as PaymosWebhookEvent<TData>
}

/**
 * Verifies `X-Webhook-Signature` over raw body bytes FIRST, then parses and validates
 * the JSON object payload.
 */
export function constructWebhookEvent<TData = Record<string, unknown>>(
  rawBody: string | Buffer | Uint8Array,
  signatureHeader: string | string[] | null | undefined,
  secret: string | null | undefined,
  options: VerifyWebhookOptions = {},
): PaymosWebhookEvent<TData> {
  assertValidWebhookSignature(rawBody, signatureHeader, secret, options)
  return parseWebhookPayload<TData>(rawBody)
}
