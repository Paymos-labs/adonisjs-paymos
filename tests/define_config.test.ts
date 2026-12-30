import { inspect } from 'node:util'
import { describe, expect, it } from 'vitest'
import {
  PAYMOS_DEFAULT_BASE_URL,
  PAYMOS_DEFAULT_MAX_RESPONSE_BYTES,
  PAYMOS_DEFAULT_TIMEOUT_MS,
  PaymosConfigurationError,
  defineConfig,
  isValidBaseUrl,
  maskApiKey,
  redactSensitiveText,
} from '../index.js'

describe('defineConfig & anti-SSRF validation', () => {
  it('normalizes defaults and is idempotent when called twice', () => {
    const config = defineConfig({
      apiKey: 'pk_test_primary123',
      apiSecret: 'sk_test_supersecret999',
      payoutApiKey: 'rk_test_payout456',
      payoutApiSecret: 'sk_test_payoutsecret888',
      webhookSecret: 'whsec_webhooksecret777',
    })

    expect(config.baseUrl).toBe(PAYMOS_DEFAULT_BASE_URL)
    expect(config.allowInsecureHttp).toBe(false)
    expect(config.timeoutMs).toBe(PAYMOS_DEFAULT_TIMEOUT_MS)
    expect(config.maxResponseBytes).toBe(PAYMOS_DEFAULT_MAX_RESPONSE_BYTES)
    expect(config.webhookToleranceSeconds).toBe(300)
    expect(config.retry).toEqual({ maxRetries: 2, baseDelayMs: 150 })
    expect(defineConfig(config)).toBe(config)
  })

  it('redacts secrets in util.inspect, JSON.stringify, and Object.keys', () => {
    const config = defineConfig({
      apiKey: 'pk_live_1234567890abcdef',
      apiSecret: 'sk_live_never_leak_this_secret',
      payoutApiKey: 'rk_live_9876543210fedcba',
      payoutApiSecret: 'sk_live_never_leak_payout_secret',
      webhookSecret: 'whsec_never_leak_webhook_secret',
    })

    const inspected = inspect(config)
    const serialized = JSON.stringify(config)
    const keys = Object.keys(config)

    for (const leaked of [
      '1234567890abcdef',
      'sk_live_never_leak_this_secret',
      '9876543210fedcba',
      'sk_live_never_leak_payout_secret',
      'whsec_never_leak_webhook_secret',
    ]) {
      expect(inspected).not.toContain(leaked)
      expect(serialized).not.toContain(leaked)
    }

    expect(inspected).toContain('pk_live_***')
    expect(inspected).toContain('rk_live_***')
    expect(inspected).toContain('[REDACTED]')
    expect(keys).not.toContain('apiSecret')
    expect(keys).not.toContain('payoutApiSecret')
    expect(keys).not.toContain('webhookSecret')

    // Case-insensitive redaction & masking for uppercase prefixes and base64-like tokens
    const uppercaseLeak =
      'Errors: SK_TEST_supersecret999 WHSEC_secret123+abc/def= PK_TEST_abc123456789'
    const redacted = redactSensitiveText(uppercaseLeak)
    expect(redacted).not.toContain('supersecret999')
    expect(redacted).not.toContain('secret123')
    expect(redacted).not.toContain('abc123456789')
    expect(redacted).toBe('Errors: [REDACTED] [REDACTED] [REDACTED]')
    expect(maskApiKey('PK_TEST_abc123456789')).toBe('PK_TEST_***')
    expect(maskApiKey('RK_LIVE_xyz987654321')).toBe('RK_LIVE_***')
  })

  it('enforces strict dual-scope key validation', () => {
    // Partial payout pair
    expect(() =>
      defineConfig({
        apiKey: 'pk_test_1',
        apiSecret: 'sk_test_1',
        payoutApiKey: 'rk_test_2',
      }),
    ).toThrow(PaymosConfigurationError)

    expect(() =>
      defineConfig({
        apiKey: 'pk_test_1',
        apiSecret: 'sk_test_1',
        payoutApiSecret: 'sk_test_2',
      }),
    ).toThrow(PaymosConfigurationError)

    // Swapped scopes
    expect(() =>
      defineConfig({
        apiKey: 'pk_test_1',
        apiSecret: 'sk_test_1',
        payoutApiKey: 'pk_test_2',
        payoutApiSecret: 'sk_test_2',
      }),
    ).toThrow(PaymosConfigurationError)

    expect(() =>
      defineConfig({
        apiKey: 'rk_test_1',
        apiSecret: 'sk_test_1',
        payoutApiKey: 'rk_test_2',
        payoutApiSecret: 'sk_test_2',
      }),
    ).toThrow(PaymosConfigurationError)

    // Mixed Sandbox & Production credentials
    expect(() =>
      defineConfig({
        apiKey: 'pk_test_1',
        apiSecret: 'sk_test_1',
        payoutApiKey: 'rk_live_2',
        payoutApiSecret: 'sk_live_2',
      }),
    ).toThrow(PaymosConfigurationError)

    expect(() =>
      defineConfig({
        apiKey: 'pk_live_1',
        apiSecret: 'sk_live_1',
        payoutApiKey: 'rk_test_2',
        payoutApiSecret: 'sk_test_2',
      }),
    ).toThrow(PaymosConfigurationError)

    // Case-insensitive scope & arbitrary non-rk / non-pk rejection
    expect(() =>
      defineConfig({
        apiKey: 'PK_TEST_1',
        apiSecret: 'sk_test_1',
        payoutApiKey: 'PK_TEST_2',
        payoutApiSecret: 'sk_test_2',
      }),
    ).toThrow(PaymosConfigurationError)

    expect(() =>
      defineConfig({
        apiKey: 'pk_test_1',
        apiSecret: 'sk_test_1',
        payoutApiKey: 'custom_payout_key',
        payoutApiSecret: 'sk_test_2',
      }),
    ).toThrow(PaymosConfigurationError)

    expect(() =>
      defineConfig({
        apiKey: 'custom_payment_key',
        apiSecret: 'sk_test_1',
        payoutApiKey: 'rk_test_2',
        payoutApiSecret: 'sk_test_2',
      }),
    ).toThrow(PaymosConfigurationError)

    // Key vs sk_* secret environment mismatch
    expect(() =>
      defineConfig({
        apiKey: 'pk_test_1',
        apiSecret: 'sk_live_1',
      }),
    ).toThrow(PaymosConfigurationError)

    expect(() =>
      defineConfig({
        apiKey: 'pk_test_1',
        apiSecret: 'sk_test_1',
        payoutApiKey: 'rk_test_2',
        payoutApiSecret: 'sk_live_2',
      }),
    ).toThrow(PaymosConfigurationError)

    // Cross-pair environment mismatch (unprefixed apiSecret & payoutApiKey, mismatched apiKey vs payoutApiSecret)
    expect(() =>
      defineConfig({
        apiKey: 'pk_test_1',
        apiSecret: 'unprefixed_secret_1',
        payoutApiKey: 'rk_unprefixed_2',
        payoutApiSecret: 'sk_live_2',
      }),
    ).toThrow(PaymosConfigurationError)

    // Case-insensitive matching prefixes are accepted
    expect(() =>
      defineConfig({
        apiKey: 'PK_TEST_1',
        apiSecret: 'SK_TEST_1',
        payoutApiKey: 'RK_TEST_2',
        payoutApiSecret: 'SK_TEST_2',
      }),
    ).not.toThrow()

    // R10-A5-02: webhookSecret prefix parity against apiKey/apiSecret/payoutApiKey
    expect(() =>
      defineConfig({
        apiKey: 'pk_live_1',
        apiSecret: 'sk_live_1',
        webhookSecret: 'whsec_test_wrong',
      }),
    ).toThrow(PaymosConfigurationError)

    expect(() =>
      defineConfig({
        apiKey: 'pk_test_1',
        apiSecret: 'sk_test_1',
        webhookSecret: 'whsec_live_wrong',
      }),
    ).toThrow(PaymosConfigurationError)

    expect(() =>
      defineConfig({
        apiKey: 'pk_live_1',
        apiSecret: 'sk_live_1',
        webhookSecret: 'whsec_live_ok',
      }),
    ).not.toThrow()

    expect(() =>
      defineConfig({
        apiKey: 'pk_live_1',
        apiSecret: 'sk_live_1',
        webhookSecret: 'whsec_generic_unprefixed',
      }),
    ).not.toThrow()
  })

  it('enforces strict HTTPS anti-SSRF baseUrl validation by default', () => {
    expect(isValidBaseUrl('https://api.paymos.io')).toBe(true)
    expect(isValidBaseUrl('https://api.paymos.io/')).toBe(true)
    expect(isValidBaseUrl('https://gateway.example.com:8443')).toBe(true)
    expect(isValidBaseUrl('https://1.1.1.1')).toBe(true)
    expect(isValidBaseUrl('https://[2606:4700:4700::1111]')).toBe(true)

    const forbiddenDefault = [
      'http://api.paymos.io',
      'http://127.0.0.1:8080',
      'http://localhost:3333',
      'https://localhost',
      'https://sub.localhost',
      'https://service.local',
      'https://metadata.internal',
      'https://127.0.0.1',
      'https://169.254.169.254',
      'https://10.0.0.1',
      'https://172.16.0.1',
      'https://192.168.1.1',
      'https://100.64.0.1',
      'https://0.0.0.0',
      'https://[::1]',
      'https://[::ffff:127.0.0.1]',
      'https://[fe80::1]',
      'https://[fc00::1]',
      'https://[2001:db8::1]',
      'https://0x7f000001',
      'https://2130706433',
      'https://127.1',
      'https://api.paymos.io/v1',
      'https://api.paymos.io?foo=bar',
      'https://api.paymos.io#frag',
      'https://user:pass@api.paymos.io',
      'https://redis',
      'https://api.paymos.io.',
      'https://api.paymos.io:0',
      'https://api.paymos.io:0443',
      ' https://api.paymos.io',
    ]

    for (const candidate of forbiddenDefault) {
      expect(isValidBaseUrl(candidate), `Expected rejected: ${candidate}`).toBe(false)
    }
  })

  it('permits loopback-only http:// when allowInsecureHttp is true and still blocks SSRF', () => {
    expect(isValidBaseUrl('http://127.0.0.1:8080', { allowInsecureHttp: true })).toBe(true)
    expect(isValidBaseUrl('http://localhost:3333', { allowInsecureHttp: true })).toBe(true)
    expect(isValidBaseUrl('http://[::1]:3333', { allowInsecureHttp: true })).toBe(true)
    expect(isValidBaseUrl('https://api.paymos.io', { allowInsecureHttp: true })).toBe(true)

    const stillForbidden = [
      'http://api.paymos.io',
      'http://example.com',
      'http://169.254.169.254',
      'http://10.0.0.1',
      'http://192.168.1.10',
      'http://0.0.0.0:3333',
      'http://127.1:3333',
      'http://0x7f000001:3333',
      'http://[::ffff:127.0.0.1]:3333',
      'http://127.0.0.1:3333/v1',
      'http://user@127.0.0.1:3333',
      'http://127.0.0.1:3333?x=1',
    ]

    for (const candidate of stillForbidden) {
      expect(
        isValidBaseUrl(candidate, { allowInsecureHttp: true }),
        `Expected rejected even with allowInsecureHttp: ${candidate}`,
      ).toBe(false)
    }
  })

  it('rejects out-of-range timeoutMs, maxResponseBytes, and webhookToleranceSeconds', () => {
    expect(() =>
      defineConfig({ apiKey: 'pk_test_1', apiSecret: 'sk_test_1', timeoutMs: 50 }),
    ).toThrow(PaymosConfigurationError)
    expect(() =>
      defineConfig({ apiKey: 'pk_test_1', apiSecret: 'sk_test_1', timeoutMs: 999_999 }),
    ).toThrow(PaymosConfigurationError)
    expect(() =>
      defineConfig({ apiKey: 'pk_test_1', apiSecret: 'sk_test_1', maxResponseBytes: 10 }),
    ).toThrow(PaymosConfigurationError)
    expect(() =>
      defineConfig({
        apiKey: 'pk_test_1',
        apiSecret: 'sk_test_1',
        webhookToleranceSeconds: -1,
      }),
    ).toThrow(PaymosConfigurationError)
    expect(() =>
      defineConfig({
        apiKey: 'pk_test_1',
        apiSecret: 'sk_test_1',
        webhookToleranceSeconds: 86_401,
      }),
    ).toThrow(PaymosConfigurationError)
  })
})
