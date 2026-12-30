import { isIP } from 'node:net'
import { inspect } from 'node:util'
import { maskApiKey, PaymosConfigurationError } from './errors.js'
import type { PaymosRetryOptions } from './types.js'
import {
  DEFAULT_WEBHOOK_TOLERANCE_SECONDS,
  MAX_WEBHOOK_TOLERANCE_SECONDS,
  MIN_WEBHOOK_TOLERANCE_SECONDS,
} from './webhooks.js'

export const PAYMOS_DEFAULT_BASE_URL = 'https://api.paymos.io'
export const PAYMOS_DEFAULT_TIMEOUT_MS = 30_000
export const PAYMOS_MIN_TIMEOUT_MS = 100
export const PAYMOS_MAX_TIMEOUT_MS = 120_000
export const PAYMOS_DEFAULT_MAX_RESPONSE_BYTES = 2 * 1024 * 1024 // 2 MiB
export const PAYMOS_MIN_RESPONSE_BYTES = 256
export const PAYMOS_MAX_RESPONSE_BYTES = 10 * 1024 * 1024 // 10 MiB
export const PAYMOS_DEFAULT_MAX_RETRIES = 2
export const PAYMOS_MAX_RETRIES_LIMIT = 10
export const PAYMOS_DEFAULT_BASE_DELAY_MS = 150
export const PAYMOS_MAX_BASE_DELAY_MS = 10_000

const INVALID_API_KEY_RE = /[\u0000-\u001f\u007f\s:]/
const CONTROL_CHARS_RE = /[\u0000-\u001f\u007f]/
const kResolvedConfig = Symbol.for('@paymos/adonisjs.resolvedConfig')

export interface BaseUrlValidationOptions {
  /**
   * Allows `http://` strictly for local loopback targets (`localhost`, `127.0.0.1`, `[::1]`).
   * Defaults to `false`.
   */
  allowInsecureHttp?: boolean
}

export interface PaymosConfig {
  /**
   * Paymos Payment API key (`pk_test_*` for Sandbox or `pk_live_*` for Production),
   * or a Payout key (`rk_test_*` / `rk_live_*`) for payout-only services.
   */
  apiKey: string
  /** Paymos API secret paired with `apiKey` for canonical HMAC-SHA256 signing. */
  apiSecret: string
  /** Optional Paymos Payout API key (`rk_test_*` or `rk_live_*`) for balances and withdrawals. */
  payoutApiKey?: string
  /** Optional Paymos Payout API secret paired with `payoutApiKey`. */
  payoutApiSecret?: string
  /** Optional Paymos webhook signing secret (`whsec_*`) used by `PaymosWebhookMiddleware`. */
  webhookSecret?: string
  /**
   * Paymos API base URL. Defaults to `"https://api.paymos.io"` (shared by Sandbox and Production).
   * Must be a public root `https://` URL unless `allowInsecureHttp: true` is set for loopback testing.
   */
  baseUrl?: string
  /**
   * Allows `http://` ONLY for loopback hosts (`localhost`, `127.0.0.1`, `[::1]`) in local tests.
   * Defaults to `false`. Never permits private LAN or cloud metadata addresses.
   */
  allowInsecureHttp?: boolean
  /** Per-attempt HTTP request timeout in milliseconds (`100..120_000`). Defaults to `30_000`. */
  timeoutMs?: number
  /** Maximum response body size in bytes (`256..10_485_760`). Defaults to `2_097_152` (2 MiB). */
  maxResponseBytes?: number
  /** Retry configuration for idempotent requests and HTTP 429, or `false` to disable retries. */
  retry?: PaymosRetryOptions | false
  /** Default webhook replay-window tolerance in seconds (`0..86_400`). Defaults to `300`. */
  webhookToleranceSeconds?: number
  /** Custom Fetch implementation (defaults to `globalThis.fetch`). */
  fetch?: typeof globalThis.fetch
  /** Custom clock returning Unix milliseconds (defaults to `Date.now`). */
  clock?: () => number
  /** Custom sleep implementation for retry delays (useful in tests). */
  sleep?: (ms: number) => Promise<void>
}

export interface ResolvedPaymosRetryConfig {
  readonly maxRetries: number
  readonly baseDelayMs: number
}

export interface ResolvedPaymosConfig {
  readonly apiKey: string
  readonly apiSecret: string
  readonly payoutApiKey: string | undefined
  readonly payoutApiSecret: string | undefined
  readonly webhookSecret: string | undefined
  readonly baseUrl: string
  readonly allowInsecureHttp: boolean
  readonly timeoutMs: number
  readonly maxResponseBytes: number
  readonly retry: ResolvedPaymosRetryConfig
  readonly webhookToleranceSeconds: number
  readonly fetch?: typeof globalThis.fetch
  readonly clock?: () => number
  readonly sleep?: (ms: number) => Promise<void>
  readonly [kResolvedConfig]: true
  toJSON(): Record<string, unknown>
}

function isRestrictedIpv4Octets(a: number, b: number, c: number, d: number): boolean {
  if (a < 0 || a > 255 || b < 0 || b > 255 || c < 0 || c > 255 || d < 0 || d > 255) {
    return true
  }
  if (a === 0) return true // 0.0.0.0/8 unspecified / this network
  if (a === 10) return true // 10.0.0.0/8 private
  if (a === 100 && b >= 64 && b <= 127) return true // 100.64.0.0/10 CGNAT
  if (a === 127) return true // 127.0.0.0/8 loopback
  if (a === 169 && b === 254) return true // 169.254.0.0/16 link-local / cloud metadata
  if (a === 172 && b >= 16 && b <= 31) return true // 172.16.0.0/12 private
  if (a === 192 && b === 0 && c === 0) return true // 192.0.0.0/24 IETF protocol assignments
  if (a === 192 && b === 0 && c === 2) return true // 192.0.2.0/24 TEST-NET-1
  if (a === 192 && b === 88 && c === 99) return true // 192.88.99.0/24 6to4 relay anycast
  if (a === 192 && b === 168) return true // 192.168.0.0/16 private
  if (a === 198 && (b === 18 || b === 19)) return true // 198.18.0.0/15 benchmarking
  if (a === 198 && b === 51 && c === 100) return true // 198.51.100.0/24 TEST-NET-2
  if (a === 203 && b === 0 && c === 113) return true // 203.0.113.0/24 TEST-NET-3
  if (a >= 224) return true // 224.0.0.0/4 multicast + 240.0.0.0/4 reserved & broadcast
  return false
}

function isRestrictedIpv4(ip: string): boolean {
  const parts = ip.split('.')
  if (parts.length !== 4) {
    return true
  }
  const octets = parts.map((p) => (/^\d+$/.test(p) ? Number(p) : -1))
  return isRestrictedIpv4Octets(
    octets[0] ?? -1,
    octets[1] ?? -1,
    octets[2] ?? -1,
    octets[3] ?? -1,
  )
}

function parseIpv6Groups(ip: string): number[] | null {
  const lower = ip.toLowerCase()
  if (lower.includes('%')) {
    return null
  }

  let work = lower
  let ipv4Tail: number[] | null = null
  const lastColon = work.lastIndexOf(':')
  if (lastColon !== -1 && work.slice(lastColon + 1).includes('.')) {
    const v4Part = work.slice(lastColon + 1)
    const octets = v4Part.split('.')
    if (octets.length !== 4 || octets.some((o) => !/^\d+$/.test(o))) {
      return null
    }
    const nums = octets.map(Number)
    if (nums.some((n) => n < 0 || n > 255)) {
      return null
    }
    ipv4Tail = [((nums[0]! << 8) | nums[1]!) >>> 0, ((nums[2]! << 8) | nums[3]!) >>> 0]
    work = work.slice(0, lastColon)
    if (work === ':') {
      work = '::'
    } else if (work.endsWith(':')) {
      work += ':'
    }
  }

  const doubleColonParts = work.split('::')
  if (doubleColonParts.length > 2) {
    return null
  }

  const parseSide = (side: string): number[] | null => {
    if (side === '') return []
    const out: number[] = []
    for (const token of side.split(':')) {
      if (!/^[0-9a-f]{1,4}$/.test(token)) {
        return null
      }
      out.push(Number.parseInt(token, 16))
    }
    return out
  }

  const left = parseSide(doubleColonParts[0] ?? '')
  const right = doubleColonParts.length === 2 ? parseSide(doubleColonParts[1] ?? '') : null
  if (left === null || (doubleColonParts.length === 2 && right === null)) {
    return null
  }

  const targetLen = ipv4Tail ? 6 : 8
  let groups: number[]
  if (doubleColonParts.length === 2) {
    const missing = targetLen - left.length - (right?.length ?? 0)
    if (missing < 1) {
      return null
    }
    groups = [...left, ...new Array<number>(missing).fill(0), ...(right ?? [])]
  } else {
    if (left.length !== targetLen) {
      return null
    }
    groups = left
  }

  if (ipv4Tail) {
    groups.push(...ipv4Tail)
  }
  return groups.length === 8 ? groups : null
}

function isRestrictedIpv6(ip: string): boolean {
  const g = parseIpv6Groups(ip)
  if (g === null) {
    return true
  }
  const g0 = g[0]!
  const g1 = g[1]!

  // Only IANA Global Unicast 2000::/3 is permitted.
  if ((g0 & 0xe000) !== 0x2000) return true
  if (g0 === 0x2001 && (g1 & 0xfe00) === 0) return true // 2001::/23 Teredo, benchmarking, ORCHID
  if (g0 === 0x2001 && g1 === 0x0db8) return true // 2001:db8::/32 documentation
  if (g0 === 0x2002) return true // 2002::/16 6to4
  if (g0 === 0x3fff && (g1 & 0xf000) === 0) return true // 3fff::/20 documentation (RFC 9637)
  return false
}

function isCanonicalLoopbackHost(
  rawAuthorityHost: string,
  parsedBareHost: string,
  isBracketed: boolean,
): boolean {
  if (!isBracketed) {
    if (rawAuthorityHost.toLowerCase() === 'localhost' && parsedBareHost === 'localhost') {
      return true
    }
    if (rawAuthorityHost === '127.0.0.1' && parsedBareHost === '127.0.0.1') {
      return true
    }
    return false
  }
  return rawAuthorityHost === '::1' && parsedBareHost === '::1'
}

/**
 * Strict anti-SSRF validator for Paymos API `baseUrl`.
 *
 * By default (`allowInsecureHttp: false`), permits ONLY root `https://` public hosts
 * (no `http://`, no userinfo, no query/fragment, no non-root path, no non-canonical IPv4,
 * no localhost/single-label/private/link-local/metadata/reserved IPv4 or IPv6).
 *
 * When `allowInsecureHttp: true`, `http://` is permitted strictly for canonical loopback
 * hosts (`localhost`, `127.0.0.1`, `[::1]`) for local mock testing.
 */
export function isValidBaseUrl(
  value: string,
  options: BaseUrlValidationOptions = {},
): boolean {
  if (typeof value !== 'string' || value.length === 0) {
    return false
  }
  if (value !== value.trim()) {
    return false
  }
  if (/[\u0000-\u001f\u007f\s\\?#]/.test(value)) {
    return false
  }

  const allowInsecureHttp = options.allowInsecureHttp === true
  const schemeMatch = /^(https?):\/\//i.exec(value)
  if (!schemeMatch) {
    return false
  }
  const scheme = schemeMatch[1]!.toLowerCase()
  if (scheme === 'http' && !allowInsecureHttp) {
    return false
  }

  const afterScheme = value.slice(schemeMatch[0].length)
  const slashIndex = afterScheme.indexOf('/')
  const rawAuthority = slashIndex === -1 ? afterScheme : afterScheme.slice(0, slashIndex)
  const rawPath = slashIndex === -1 ? '' : afterScheme.slice(slashIndex)

  if (rawAuthority === '' || rawAuthority.includes('@')) {
    return false
  }
  if (rawPath !== '' && rawPath !== '/') {
    return false
  }

  let rawAuthorityHost: string
  let rawPort: string | undefined
  let isBracketed = false

  if (rawAuthority.startsWith('[')) {
    const bracketMatch = /^\[([^\[\]]+)\](?::(\d{1,5}))?$/.exec(rawAuthority)
    if (!bracketMatch) {
      return false
    }
    rawAuthorityHost = bracketMatch[1]!
    rawPort = bracketMatch[2]
    isBracketed = true
    if (rawAuthorityHost.includes('%') || isIP(rawAuthorityHost) !== 6) {
      return false
    }
  } else {
    if (rawAuthority.includes('[') || rawAuthority.includes(']')) {
      return false
    }
    const hostPortMatch = /^([^:\[\]]+)(?::(\d{1,5}))?$/.exec(rawAuthority)
    if (!hostPortMatch) {
      return false
    }
    rawAuthorityHost = hostPortMatch[1]!
    rawPort = hostPortMatch[2]
    if (
      rawAuthorityHost.startsWith('.') ||
      rawAuthorityHost.endsWith('.') ||
      rawAuthorityHost.includes('..')
    ) {
      return false
    }
  }

  if (rawPort !== undefined) {
    if (!/^[1-9]\d{0,4}$/.test(rawPort)) {
      return false
    }
    const portNum = Number(rawPort)
    if (!Number.isInteger(portNum) || portNum < 1 || portNum > 65535) {
      return false
    }
  }

  let parsed: URL
  try {
    parsed = new URL(value)
  } catch {
    return false
  }

  if (parsed.protocol !== `${scheme}:`) {
    return false
  }
  if (parsed.username !== '' || parsed.password !== '') {
    return false
  }
  if (parsed.search !== '' || parsed.hash !== '') {
    return false
  }
  if (parsed.pathname !== '/') {
    return false
  }

  const parsedHostLower = parsed.hostname.toLowerCase()
  if (parsedHostLower === '' || parsedHostLower.includes('%')) {
    return false
  }

  const parsedBareHost =
    parsedHostLower.startsWith('[') && parsedHostLower.endsWith(']')
      ? parsedHostLower.slice(1, -1)
      : parsedHostLower

  if (scheme === 'http') {
    return isCanonicalLoopbackHost(rawAuthorityHost, parsedBareHost, isBracketed)
  }

  if (allowInsecureHttp && isCanonicalLoopbackHost(rawAuthorityHost, parsedBareHost, isBracketed)) {
    return true
  }

  const ipVersion = isIP(parsedBareHost)
  if (ipVersion === 4) {
    if (isBracketed || rawAuthorityHost !== parsedBareHost) {
      return false
    }
    const octets = rawAuthorityHost.split('.')
    if (octets.length !== 4 || octets.some((o) => !/^(?:0|[1-9]\d{0,2})$/.test(o))) {
      return false
    }
    return !isRestrictedIpv4(parsedBareHost)
  }

  if (ipVersion === 6) {
    if (!isBracketed) {
      return false
    }
    return !isRestrictedIpv6(parsedBareHost)
  }

  if (isBracketed) {
    return false
  }

  const dnsHost = parsedBareHost
  if (
    dnsHost === '' ||
    dnsHost.length > 253 ||
    dnsHost.startsWith('.') ||
    dnsHost.endsWith('.') ||
    dnsHost.includes('..')
  ) {
    return false
  }

  const labels = dnsHost.split('.')
  if (labels.length < 2) {
    return false
  }
  for (const label of labels) {
    if (!/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(label)) {
      return false
    }
  }

  if (
    dnsHost === 'localhost' ||
    dnsHost.endsWith('.localhost') ||
    dnsHost.endsWith('.local') ||
    dnsHost.endsWith('.internal') ||
    dnsHost.endsWith('.home.arpa') ||
    dnsHost.endsWith('.localdomain') ||
    dnsHost.endsWith('.lan') ||
    dnsHost.endsWith('.arpa')
  ) {
    return false
  }

  const tld = labels[labels.length - 1]!
  if (!/^(?:[a-z]{2,63}|xn--[a-z0-9-]{1,59})$/.test(tld)) {
    return false
  }

  return true
}

export function normalizeBaseUrl(
  value: string,
  options: BaseUrlValidationOptions = {},
): string {
  if (!isValidBaseUrl(value, options)) {
    throw new PaymosConfigurationError(
      options.allowInsecureHttp
        ? 'Invalid baseUrl: must be a public root https:// URL or a canonical loopback http:// URL (localhost, 127.0.0.1, [::1]).'
        : 'Invalid baseUrl: must be a public root https:// URL (defaults to https://api.paymos.io).',
    )
  }
  return value.endsWith('/') ? value.slice(0, -1) : value
}

function validateApiKey(value: unknown, fieldName: string): string {
  if (typeof value !== 'string' || value.length === 0 || INVALID_API_KEY_RE.test(value)) {
    throw new PaymosConfigurationError(
      `${fieldName} must be a non-empty string without whitespace, colons, or control characters.`,
    )
  }
  return value
}

function validateSecret(value: unknown, fieldName: string): string {
  if (typeof value !== 'string' || value.trim().length === 0 || CONTROL_CHARS_RE.test(value)) {
    throw new PaymosConfigurationError(
      `${fieldName} must be a non-empty string without control characters.`,
    )
  }
  return value
}

export function isPaymentKey(apiKey: string): boolean {
  return /^pk_/i.test(apiKey)
}

export function isPayoutKey(apiKey: string): boolean {
  return /^rk_/i.test(apiKey)
}

export function detectCredentialEnvironment(value: string): 'live' | 'test' | null {
  if (/^(?:pk|rk|sk|whsec)_live_/i.test(value)) {
    return 'live'
  }
  if (/^(?:pk|rk|sk|whsec)_test_/i.test(value)) {
    return 'test'
  }
  return null
}

function assertConsistentCredentialEnvironments(values: readonly (string | undefined)[]): void {
  const environments = new Set<'live' | 'test'>()
  for (const value of values) {
    if (value === undefined) continue
    const detected = detectCredentialEnvironment(value)
    if (detected !== null) {
      environments.add(detected)
    }
  }
  if (environments.has('live') && environments.has('test')) {
    throw new PaymosConfigurationError(
      'All configured Paymos credentials (apiKey, apiSecret, payoutApiKey, payoutApiSecret, webhookSecret) must belong to the same environment (all Sandbox *_test_* or all Production *_live_*).',
    )
  }
}

export function isResolvedPaymosConfig(value: unknown): value is ResolvedPaymosConfig {
  return (
    value !== null &&
    typeof value === 'object' &&
    (value as Record<PropertyKey, unknown>)[kResolvedConfig] === true
  )
}

/**
 * Validates and normalizes `@paymos/adonisjs` configuration for `config/paymos.ts`.
 *
 * Enforces strict HTTPS anti-SSRF rules on `baseUrl` (with optional loopback-only
 * `allowInsecureHttp`), validates dual Payment (`pk_*`) and Payout (`rk_*`) credential
 * scopes, bounds `timeoutMs`, `maxResponseBytes`, and `webhookToleranceSeconds`,
 * and redacts secrets from `util.inspect()` and `JSON.stringify()`.
 */
export function defineConfig(config: PaymosConfig | ResolvedPaymosConfig): ResolvedPaymosConfig {
  if (isResolvedPaymosConfig(config)) {
    return config
  }

  if (!config || typeof config !== 'object' || Array.isArray(config)) {
    throw new PaymosConfigurationError('Paymos configuration object is required.')
  }

  const apiKey = validateApiKey(config.apiKey, 'apiKey')
  const apiSecret = validateSecret(config.apiSecret, 'apiSecret')

  const hasPayoutKey = config.payoutApiKey !== undefined && config.payoutApiKey !== ''
  const hasPayoutSecret = config.payoutApiSecret !== undefined && config.payoutApiSecret !== ''

  if (hasPayoutKey !== hasPayoutSecret) {
    throw new PaymosConfigurationError(
      'Both payoutApiKey and payoutApiSecret must be provided together.',
    )
  }

  let payoutApiKey: string | undefined
  let payoutApiSecret: string | undefined

  if (hasPayoutKey && hasPayoutSecret) {
    payoutApiKey = validateApiKey(config.payoutApiKey, 'payoutApiKey')
    payoutApiSecret = validateSecret(config.payoutApiSecret, 'payoutApiSecret')

    if (!isPayoutKey(payoutApiKey)) {
      throw new PaymosConfigurationError(
        'payoutApiKey must be a Paymos Payout (rk_*) key.',
      )
    }
    if (!isPaymentKey(apiKey)) {
      throw new PaymosConfigurationError(
        'apiKey must be a Paymos Payment (pk_*) key when payoutApiKey is also configured.',
      )
    }
  }

  let webhookSecret: string | undefined
  if (config.webhookSecret !== undefined && config.webhookSecret !== '') {
    webhookSecret = validateSecret(config.webhookSecret, 'webhookSecret')
  }

  assertConsistentCredentialEnvironments([
    apiKey,
    apiSecret,
    payoutApiKey,
    payoutApiSecret,
    webhookSecret,
  ])

  if (config.allowInsecureHttp !== undefined && typeof config.allowInsecureHttp !== 'boolean') {
    throw new PaymosConfigurationError('allowInsecureHttp must be a boolean.')
  }
  const allowInsecureHttp = config.allowInsecureHttp === true

  const rawBaseUrl =
    config.baseUrl === undefined || config.baseUrl === ''
      ? PAYMOS_DEFAULT_BASE_URL
      : config.baseUrl
  const baseUrl = normalizeBaseUrl(rawBaseUrl, { allowInsecureHttp })

  const timeoutMs = config.timeoutMs ?? PAYMOS_DEFAULT_TIMEOUT_MS
  if (
    typeof timeoutMs !== 'number' ||
    !Number.isSafeInteger(timeoutMs) ||
    timeoutMs < PAYMOS_MIN_TIMEOUT_MS ||
    timeoutMs > PAYMOS_MAX_TIMEOUT_MS
  ) {
    throw new PaymosConfigurationError(
      `timeoutMs must be an integer between ${PAYMOS_MIN_TIMEOUT_MS} and ${PAYMOS_MAX_TIMEOUT_MS}.`,
    )
  }

  const maxResponseBytes = config.maxResponseBytes ?? PAYMOS_DEFAULT_MAX_RESPONSE_BYTES
  if (
    typeof maxResponseBytes !== 'number' ||
    !Number.isSafeInteger(maxResponseBytes) ||
    maxResponseBytes < PAYMOS_MIN_RESPONSE_BYTES ||
    maxResponseBytes > PAYMOS_MAX_RESPONSE_BYTES
  ) {
    throw new PaymosConfigurationError(
      `maxResponseBytes must be an integer between ${PAYMOS_MIN_RESPONSE_BYTES} and ${PAYMOS_MAX_RESPONSE_BYTES}.`,
    )
  }

  const maxRetries =
    config.retry === false ? 0 : (config.retry?.maxRetries ?? PAYMOS_DEFAULT_MAX_RETRIES)
  const baseDelayMs =
    config.retry === false ? 0 : (config.retry?.baseDelayMs ?? PAYMOS_DEFAULT_BASE_DELAY_MS)

  if (
    typeof maxRetries !== 'number' ||
    !Number.isSafeInteger(maxRetries) ||
    maxRetries < 0 ||
    maxRetries > PAYMOS_MAX_RETRIES_LIMIT
  ) {
    throw new PaymosConfigurationError(
      `retry.maxRetries must be an integer between 0 and ${PAYMOS_MAX_RETRIES_LIMIT}.`,
    )
  }
  if (
    typeof baseDelayMs !== 'number' ||
    !Number.isSafeInteger(baseDelayMs) ||
    baseDelayMs < 0 ||
    baseDelayMs > PAYMOS_MAX_BASE_DELAY_MS
  ) {
    throw new PaymosConfigurationError(
      `retry.baseDelayMs must be an integer between 0 and ${PAYMOS_MAX_BASE_DELAY_MS}.`,
    )
  }

  const webhookToleranceSeconds =
    config.webhookToleranceSeconds ?? DEFAULT_WEBHOOK_TOLERANCE_SECONDS
  if (
    typeof webhookToleranceSeconds !== 'number' ||
    !Number.isSafeInteger(webhookToleranceSeconds) ||
    webhookToleranceSeconds < MIN_WEBHOOK_TOLERANCE_SECONDS ||
    webhookToleranceSeconds > MAX_WEBHOOK_TOLERANCE_SECONDS
  ) {
    throw new PaymosConfigurationError(
      `webhookToleranceSeconds must be an integer between ${MIN_WEBHOOK_TOLERANCE_SECONDS} and ${MAX_WEBHOOK_TOLERANCE_SECONDS}.`,
    )
  }

  if (config.fetch !== undefined && typeof config.fetch !== 'function') {
    throw new PaymosConfigurationError('fetch must be a function.')
  }
  if (config.clock !== undefined && typeof config.clock !== 'function') {
    throw new PaymosConfigurationError('clock must be a function.')
  }
  if (config.sleep !== undefined && typeof config.sleep !== 'function') {
    throw new PaymosConfigurationError('sleep must be a function.')
  }

  const retry = Object.freeze({ maxRetries, baseDelayMs })

  const toRedactedJson = (): Record<string, unknown> => ({
    apiKey: maskApiKey(apiKey),
    apiSecret: '[REDACTED]',
    payoutApiKey: payoutApiKey ? maskApiKey(payoutApiKey) : undefined,
    payoutApiSecret: payoutApiSecret ? '[REDACTED]' : undefined,
    webhookSecret: webhookSecret ? '[REDACTED]' : undefined,
    baseUrl,
    allowInsecureHttp,
    timeoutMs,
    maxResponseBytes,
    retry,
    webhookToleranceSeconds,
  })

  const resolved: Record<PropertyKey, unknown> = {
    baseUrl,
    allowInsecureHttp,
    timeoutMs,
    maxResponseBytes,
    retry,
    webhookToleranceSeconds,
    fetch: config.fetch,
    clock: config.clock,
    sleep: config.sleep,
    [kResolvedConfig]: true,
    toJSON: toRedactedJson,
    [inspect.custom]() {
      return `PaymosConfig ${inspect(toRedactedJson(), { depth: 4, compact: true })}`
    },
  }

  // Define credential properties as non-enumerable so Object.keys() / spread / loggers omit secrets.
  Object.defineProperties(resolved, {
    apiKey: { value: apiKey, enumerable: false, writable: false, configurable: false },
    apiSecret: { value: apiSecret, enumerable: false, writable: false, configurable: false },
    payoutApiKey: {
      value: payoutApiKey,
      enumerable: false,
      writable: false,
      configurable: false,
    },
    payoutApiSecret: {
      value: payoutApiSecret,
      enumerable: false,
      writable: false,
      configurable: false,
    },
    webhookSecret: {
      value: webhookSecret,
      enumerable: false,
      writable: false,
      configurable: false,
    },
  })

  return Object.freeze(resolved) as unknown as ResolvedPaymosConfig
}
