import type { HttpContext } from '@adonisjs/core/http'
import { describe, expect, it, vi } from 'vitest'
import {
  DEFAULT_WEBHOOK_MAX_BODY_BYTES,
  PaymosClient,
  PaymosConfigurationError,
  PaymosWebhookMiddleware,
  buildWebhookSignatureHeader,
} from '../index.js'

const WEBHOOK_SECRET = 'whsec_adonis_middleware_test'
const ROTATED_OLD_SECRET = 'whsec_adonis_previous_secret'
const NOW = 1700000000
const SAMPLE_BODY = JSON.stringify({
  event_id: 'evt_adonis_1',
  event_type: 'invoice.paid',
  version: 1,
  occurred_at: NOW,
  data: { invoice_id: 'inv_1', status: 'paid' },
})

interface MockContextOptions {
  rawBody?: unknown
  body?: unknown
  headers?: Record<string, string | string[] | undefined>
  containerPaymos?: PaymosClient | null
}

function createMockHttpContext(opts: MockContextOptions = {}) {
  const normalizedHeaders: Record<string, string | string[] | undefined> = {}
  for (const [k, v] of Object.entries(opts.headers ?? {})) {
    normalizedHeaders[k.toLowerCase()] = v
  }

  let statusCode = 200
  let sentBody: unknown = undefined

  const response = {
    status(code: number) {
      statusCode = code
      return response
    },
    json(payload: unknown) {
      sentBody = payload
      return response
    },
    send(payload: unknown) {
      sentBody = payload
      return response
    },
  }

  const request: Record<string, unknown> = {
    raw: () => (opts.rawBody !== undefined ? opts.rawBody : null),
    body: () => opts.body ?? {},
    headers: () => normalizedHeaders,
    header(name: string) {
      const value = normalizedHeaders[name.toLowerCase()]
      return Array.isArray(value) ? value[0] : value
    },
  }

  const containerResolver =
    opts.containerPaymos !== undefined
      ? {
          make: async (binding: string) => {
            if (binding === 'paymos' && opts.containerPaymos) {
              return opts.containerPaymos
            }
            throw new Error(`Binding not found: ${binding}`)
          },
        }
      : undefined

  const ctx = {
    request,
    response,
    containerResolver,
  } as unknown as HttpContext

  return {
    ctx,
    getStatus: () => statusCode,
    getBody: () => sentBody as { error?: { code: string; message: string } },
  }
}

describe('PaymosWebhookMiddleware', () => {
  it('verifies valid single-v1 and dual-v1 rotated signatures and attaches event to ctx and request', async () => {
    const header = buildWebhookSignatureHeader({
      secret: ROTATED_OLD_SECRET,
      secondarySecret: WEBHOOK_SECRET,
      timestamp: NOW,
      rawBody: SAMPLE_BODY,
    })
    const { ctx, getStatus } = createMockHttpContext({
      rawBody: SAMPLE_BODY,
      headers: { 'x-webhook-signature': header },
    })

    const next = vi.fn().mockResolvedValue(undefined)
    const middleware = new PaymosWebhookMiddleware({
      webhookSecret: WEBHOOK_SECRET,
      nowSeconds: NOW,
    })

    await middleware.handle(ctx, next)

    expect(next).toHaveBeenCalledTimes(1)
    expect(getStatus()).toBe(200)
    expect(ctx.paymosWebhookEvent).toMatchObject({
      event_id: 'evt_adonis_1',
      event_type: 'invoice.paid',
      data: { invoice_id: 'inv_1', status: 'paid' },
    })
    expect(ctx.request.paymosWebhookEvent).toEqual(ctx.paymosWebhookEvent)
    expect(ctx.paymosWebhookRawBody).toBe(SAMPLE_BODY)
    expect(ctx.request.paymosWebhookRawBody).toBe(SAMPLE_BODY)
  })

  it('resolves webhookSecret and tolerance from container paymos singleton when options are omitted', async () => {
    const paymos = new PaymosClient({
      apiKey: 'pk_test_container',
      apiSecret: 'sk_test_container',
      webhookSecret: WEBHOOK_SECRET,
      webhookToleranceSeconds: 60,
    })
    const header = buildWebhookSignatureHeader({
      secret: WEBHOOK_SECRET,
      timestamp: NOW - 45,
      rawBody: SAMPLE_BODY,
    })
    const { ctx } = createMockHttpContext({
      rawBody: SAMPLE_BODY,
      headers: { 'x-webhook-signature': header },
      containerPaymos: paymos,
    })

    const next = vi.fn().mockResolvedValue(undefined)
    const middleware = new PaymosWebhookMiddleware()

    await middleware.handle(ctx, next, { nowSeconds: NOW })

    expect(next).toHaveBeenCalledTimes(1)
    expect(ctx.paymosWebhookEvent?.event_id).toBe('evt_adonis_1')

    // Exceeding container tolerance (60s) fails closed with 401
    const staleHeader = buildWebhookSignatureHeader({
      secret: WEBHOOK_SECRET,
      timestamp: NOW - 61,
      rawBody: SAMPLE_BODY,
    })
    const staleMock = createMockHttpContext({
      rawBody: SAMPLE_BODY,
      headers: { 'x-webhook-signature': staleHeader },
      containerPaymos: paymos,
    })
    const staleNext = vi.fn()
    await middleware.handle(staleMock.ctx, staleNext, { nowSeconds: NOW })
    expect(staleNext).not.toHaveBeenCalled()
    expect(staleMock.getStatus()).toBe(401)
    expect(staleMock.getBody().error?.code).toBe('timestamp_out_of_range')
  })

  it('fails closed with 401 when webhookSecret is unset or explicitly empty', async () => {
    const header = buildWebhookSignatureHeader({
      secret: WEBHOOK_SECRET,
      timestamp: NOW,
      rawBody: SAMPLE_BODY,
    })

    // Container client without webhookSecret
    const paymosNoWebhook = new PaymosClient({
      apiKey: 'pk_test_nosecret',
      apiSecret: 'sk_test_nosecret',
    })
    const mock1 = createMockHttpContext({
      rawBody: SAMPLE_BODY,
      headers: { 'x-webhook-signature': header },
      containerPaymos: paymosNoWebhook,
    })
    const next1 = vi.fn()
    await new PaymosWebhookMiddleware().handle(mock1.ctx, next1, { nowSeconds: NOW })
    expect(next1).not.toHaveBeenCalled()
    expect(mock1.getStatus()).toBe(401)
    expect(mock1.getBody().error?.code).toBe('missing_secret')

    // Explicit empty route override must NOT fall back to container secret
    const paymosWithSecret = new PaymosClient({
      apiKey: 'pk_test_withsecret',
      apiSecret: 'sk_test_withsecret',
      webhookSecret: WEBHOOK_SECRET,
    })
    const mock2 = createMockHttpContext({
      rawBody: SAMPLE_BODY,
      headers: { 'x-webhook-signature': header },
      containerPaymos: paymosWithSecret,
    })
    const next2 = vi.fn()
    await new PaymosWebhookMiddleware().handle(mock2.ctx, next2, {
      webhookSecret: '',
      nowSeconds: NOW,
    })
    expect(next2).not.toHaveBeenCalled()
    expect(mock2.getStatus()).toBe(401)
    expect(mock2.getBody().error?.code).toBe('missing_secret')
  })

  it('fails closed with 401 on missing, duplicate, malformed, expired, or tampered signatures without leaking secrets', async () => {
    const middleware = new PaymosWebhookMiddleware({
      webhookSecret: WEBHOOK_SECRET,
      toleranceSeconds: 300,
      nowSeconds: NOW,
    })

    // Missing header
    const missingMock = createMockHttpContext({ rawBody: SAMPLE_BODY, headers: {} })
    await middleware.handle(missingMock.ctx, vi.fn())
    expect(missingMock.getStatus()).toBe(401)
    expect(missingMock.getBody().error?.code).toBe('missing_signature')

    // Duplicate headers (array)
    const validHeader = buildWebhookSignatureHeader({
      secret: WEBHOOK_SECRET,
      timestamp: NOW,
      rawBody: SAMPLE_BODY,
    })
    const dupMock = createMockHttpContext({
      rawBody: SAMPLE_BODY,
      headers: { 'x-webhook-signature': [validHeader, validHeader] },
    })
    await middleware.handle(dupMock.ctx, vi.fn())
    expect(dupMock.getStatus()).toBe(401)
    expect(dupMock.getBody().error?.code).toBe('invalid_header')

    // Duplicate t=
    const dupTsMock = createMockHttpContext({
      rawBody: SAMPLE_BODY,
      headers: { 'x-webhook-signature': `t=${NOW},${validHeader}` },
    })
    await middleware.handle(dupTsMock.ctx, vi.fn())
    expect(dupTsMock.getStatus()).toBe(401)
    expect(dupTsMock.getBody().error?.code).toBe('invalid_header')

    // Tampered body (single extra space)
    const tamperedMock = createMockHttpContext({
      rawBody: `${SAMPLE_BODY} `,
      headers: { 'x-webhook-signature': validHeader },
    })
    const tamperedNext = vi.fn()
    await middleware.handle(tamperedMock.ctx, tamperedNext)
    expect(tamperedNext).not.toHaveBeenCalled()
    expect(tamperedMock.getStatus()).toBe(401)
    expect(tamperedMock.getBody().error?.code).toBe('signature_mismatch')
    expect(JSON.stringify(tamperedMock.getBody())).not.toContain(WEBHOOK_SECRET)
  })

  it('fails closed with 400 when raw body is missing or payload is invalid/non-object JSON', async () => {
    const middleware = new PaymosWebhookMiddleware({
      webhookSecret: WEBHOOK_SECRET,
      nowSeconds: NOW,
    })

    // Missing raw() even when parsed body() is populated — must NEVER fall back to JSON.stringify(body)
    const validHeader = buildWebhookSignatureHeader({
      secret: WEBHOOK_SECRET,
      timestamp: NOW,
      rawBody: SAMPLE_BODY,
    })
    const noRawMock = createMockHttpContext({
      rawBody: null,
      body: JSON.parse(SAMPLE_BODY),
      headers: { 'x-webhook-signature': validHeader },
    })
    const noRawNext = vi.fn()
    await middleware.handle(noRawMock.ctx, noRawNext)
    expect(noRawNext).not.toHaveBeenCalled()
    expect(noRawMock.getStatus()).toBe(400)
    expect(noRawMock.getBody().error?.code).toBe('missing_raw_body')

    // Validly signed non-object JSON payloads (arrays, null, primitives, invalid JSON)
    for (const badPayload of ['[1, 2, 3]', 'null', '"hello"', '42', 'true', '{broken-json']) {
      const signedHeader = buildWebhookSignatureHeader({
        secret: WEBHOOK_SECRET,
        timestamp: NOW,
        rawBody: badPayload,
      })
      const mock = createMockHttpContext({
        rawBody: badPayload,
        headers: { 'x-webhook-signature': signedHeader },
      })
      const next = vi.fn()
      await middleware.handle(mock.ctx, next)
      expect(next).not.toHaveBeenCalled()
      expect(mock.getStatus(), `Expected 400 for payload ${badPayload}`).toBe(400)
      expect(mock.getBody().error?.code).toBe('invalid_payload')
    }
  })

  it('supports custom onError responder', async () => {
    const customResponder = vi.fn()
    const middleware = new PaymosWebhookMiddleware({
      webhookSecret: WEBHOOK_SECRET,
      onError: customResponder,
    })
    const { ctx } = createMockHttpContext({ rawBody: SAMPLE_BODY, headers: {} })

    await middleware.handle(ctx, vi.fn())
    expect(customResponder).toHaveBeenCalledWith(
      expect.objectContaining({ status: 401, code: 'missing_signature' }),
      ctx,
    )
  })

  it('enforces maxBodyBytes (default 1 MiB) and rejects oversized bodies with 413 before HMAC and JSON parsing', async () => {
    expect(DEFAULT_WEBHOOK_MAX_BODY_BYTES).toBe(1_048_576)
    expect(PaymosWebhookMiddleware.prototype.handle.length).toBe(2)

    // Invalid maxBodyBytes throws PaymosConfigurationError in constructor and routeOptions
    for (const badLimit of [0, -1, 255, 10_485_761, Number.NaN, 512.5]) {
      expect(() => new PaymosWebhookMiddleware({ maxBodyBytes: badLimit })).toThrow(
        PaymosConfigurationError,
      )
    }

    const baseMiddleware = new PaymosWebhookMiddleware({
      webhookSecret: WEBHOOK_SECRET,
      nowSeconds: NOW,
    })
    const { ctx: badOptCtx } = createMockHttpContext({
      rawBody: SAMPLE_BODY,
      headers: {
        'x-webhook-signature': buildWebhookSignatureHeader({
          secret: WEBHOOK_SECRET,
          timestamp: NOW,
          rawBody: SAMPLE_BODY,
        }),
      },
    })
    await expect(
      baseMiddleware.handle(badOptCtx, vi.fn(), { maxBodyBytes: 100 }),
    ).rejects.toThrow(PaymosConfigurationError)

    // Oversized body with WRONG signature and invalid JSON MUST still return 413 (checked before HMAC & JSON parse)
    const oversizedBody = `{not-json-${'a'.repeat(400)}`
    const wrongSignature = `t=${NOW},v1=${'0'.repeat(64)}`
    const oversizedMock = createMockHttpContext({
      rawBody: oversizedBody,
      headers: { 'x-webhook-signature': wrongSignature },
    })
    const next1 = vi.fn()
    await new PaymosWebhookMiddleware({
      webhookSecret: WEBHOOK_SECRET,
      maxBodyBytes: 256,
      nowSeconds: NOW,
    }).handle(oversizedMock.ctx, next1)
    expect(next1).not.toHaveBeenCalled()
    expect(oversizedMock.getStatus()).toBe(413)
    expect(oversizedMock.getBody().error?.code).toBe('payload_too_large')

    // Multi-byte UTF-8 string whose char length < 256 but byteLength > 256 is rejected with 413
    const multibyteOversized = '€'.repeat(100) // 100 chars, 300 UTF-8 bytes
    const multibyteMock = createMockHttpContext({
      rawBody: multibyteOversized,
      headers: { 'x-webhook-signature': wrongSignature },
    })
    await new PaymosWebhookMiddleware({
      webhookSecret: WEBHOOK_SECRET,
      maxBodyBytes: 256,
      nowSeconds: NOW,
    }).handle(multibyteMock.ctx, vi.fn())
    expect(multibyteMock.getStatus()).toBe(413)
    expect(multibyteMock.getBody().error?.code).toBe('payload_too_large')
  })

  it('rejects validly signed invalid UTF-8 Buffer payloads with 400 invalid_payload', async () => {
    const invalidUtf8 = Buffer.from([0xff, 0xfe, 0xfd, 0x80])
    const validHeader = buildWebhookSignatureHeader({
      secret: WEBHOOK_SECRET,
      timestamp: NOW,
      rawBody: invalidUtf8,
    })
    const mock = createMockHttpContext({
      rawBody: invalidUtf8,
      headers: { 'x-webhook-signature': validHeader },
    })
    const next = vi.fn()
    await new PaymosWebhookMiddleware({
      webhookSecret: WEBHOOK_SECRET,
      nowSeconds: NOW,
    }).handle(mock.ctx, next)
    expect(next).not.toHaveBeenCalled()
    expect(mock.getStatus()).toBe(400)
    expect(mock.getBody().error?.code).toBe('invalid_payload')
  })
})
