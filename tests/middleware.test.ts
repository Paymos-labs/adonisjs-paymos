import { HttpContextFactory } from '@adonisjs/core/factories/http'
import type { HttpContext } from '@adonisjs/core/http'
import { describe, expect, it, vi } from 'vitest'
import {
  DEFAULT_WEBHOOK_MAX_BODY_BYTES,
  PAYMOS_PROBLEM_CONTENT_TYPE,
  PAYMOS_PROBLEM_TYPE_BASE,
  PaymosClient,
  PaymosConfigurationError,
  PaymosWebhookMiddleware,
  buildWebhookSignatureHeader,
  type PaymosWebhookProblemDetails,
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
  omitHeaderMethod?: boolean
  omitJsonMethod?: boolean
}

function createMockHttpContext(opts: MockContextOptions = {}) {
  const normalizedHeaders: Record<string, string | string[] | undefined> = {}
  for (const [k, v] of Object.entries(opts.headers ?? {})) {
    normalizedHeaders[k.toLowerCase()] = v
  }

  let statusCode = 200
  let sentBody: unknown = undefined
  const responseHeaders: Record<string, string> = {}

  const response: Record<string, unknown> = {
    status(code: number) {
      statusCode = code
      return response
    },
    type(mimeType: string, charset?: string) {
      responseHeaders['content-type'] = charset ? `${mimeType}; charset=${charset}` : mimeType
      return response
    },
    send(payload: unknown) {
      sentBody = payload
      return response
    },
  }

  if (!opts.omitHeaderMethod) {
    response.header = (key: string, value: string) => {
      responseHeaders[key.toLowerCase()] = value
      return response
    }
  }

  if (!opts.omitJsonMethod) {
    response.json = (payload: unknown) => {
      sentBody = payload
      return response
    }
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
    getHeaders: () => responseHeaders,
    getBody: () => sentBody as Record<string, unknown>,
  }
}

function expectProblemResponse(
  mock: ReturnType<typeof createMockHttpContext>,
  expected: {
    status: 400 | 401 | 403 | 413 | 500
    title: string
    code: PaymosWebhookProblemDetails['code']
    detail: string
  },
  label?: string,
) {
  expect(mock.getStatus(), label).toBe(expected.status)
  expect(mock.getHeaders()['content-type'], label).toBe(PAYMOS_PROBLEM_CONTENT_TYPE)
  expect(mock.getHeaders()['x-content-type-options'], label).toBe('nosniff')
  expect(mock.getHeaders()['cache-control'], label).toBe('no-store')

  const body = mock.getBody()
  expect(body, label).toBeDefined()
  expect('error' in body, label).toBe(false)
  expect(body, label).toEqual({
    type: `${PAYMOS_PROBLEM_TYPE_BASE}#${expected.code}`,
    title: expected.title,
    status: expected.status,
    detail: expected.detail,
    code: expected.code,
  })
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
    const containerBody = JSON.stringify({
      event_id: 'evt_adonis_1',
      event_type: 'invoice.paid',
      version: 1,
      occurred_at: NOW,
      data: { invoice_id: 'inv_1', status: 'paid', is_test: true },
    })
    const header = buildWebhookSignatureHeader({
      secret: WEBHOOK_SECRET,
      timestamp: NOW - 45,
      rawBody: containerBody,
    })
    const { ctx } = createMockHttpContext({
      rawBody: containerBody,
      headers: { 'x-webhook-signature': header },
      containerPaymos: paymos,
    })

    const next = vi.fn().mockResolvedValue(undefined)
    const middleware = new PaymosWebhookMiddleware()

    await middleware.handle(ctx, next, { nowSeconds: NOW })

    expect(next).toHaveBeenCalledTimes(1)
    expect(ctx.paymosWebhookEvent?.event_id).toBe('evt_adonis_1')

    // Exceeding container tolerance (60s) fails closed with 401 RFC 9457 ProblemDetails
    const staleHeader = buildWebhookSignatureHeader({
      secret: WEBHOOK_SECRET,
      timestamp: NOW - 61,
      rawBody: containerBody,
    })
    const staleMock = createMockHttpContext({
      rawBody: containerBody,
      headers: { 'x-webhook-signature': staleHeader },
      containerPaymos: paymos,
    })
    const staleNext = vi.fn()
    await middleware.handle(staleMock.ctx, staleNext, { nowSeconds: NOW })
    expect(staleNext).not.toHaveBeenCalled()
    expectProblemResponse(staleMock, {
      status: 401,
      title: 'Unauthorized',
      code: 'timestamp_out_of_range',
      detail: 'Webhook timestamp is outside the allowed replay window.',
    })
  })

  it('fails closed with 401 and masks missing_secret / invalid_options to invalid_signature in default RFC 9457 HTTP responses', async () => {
    const header = buildWebhookSignatureHeader({
      secret: WEBHOOK_SECRET,
      timestamp: NOW,
      rawBody: SAMPLE_BODY,
    })

    // Container client without webhookSecret -> masked in default ProblemDetails response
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
    expectProblemResponse(mock1, {
      status: 401,
      title: 'Unauthorized',
      code: 'invalid_signature',
      detail: 'Webhook signature verification failed.',
    })
    expect(JSON.stringify(mock1.getBody())).not.toContain('missing_secret')

    // Explicit empty route override must NOT fall back to container secret and still masks default HTTP response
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
    expectProblemResponse(mock2, {
      status: 401,
      title: 'Unauthorized',
      code: 'invalid_signature',
      detail: 'Webhook signature verification failed.',
    })
    expect(JSON.stringify(mock2.getBody())).not.toContain('missing_secret')
    expect(JSON.stringify(mock2.getBody())).not.toContain(WEBHOOK_SECRET)

    // Throwing nowSeconds callback -> invalid_options masked to invalid_signature with zero message leak
    const clockCanary = 'SENSITIVE_CLOCK_INTERNAL_STACK_CANARY_999'
    const mock3 = createMockHttpContext({
      rawBody: SAMPLE_BODY,
      headers: { 'x-webhook-signature': header },
    })
    const next3 = vi.fn()
    await new PaymosWebhookMiddleware({
      webhookSecret: WEBHOOK_SECRET,
      nowSeconds: () => {
        throw new Error(clockCanary)
      },
    }).handle(mock3.ctx, next3)
    expect(next3).not.toHaveBeenCalled()
    expectProblemResponse(mock3, {
      status: 401,
      title: 'Unauthorized',
      code: 'invalid_signature',
      detail: 'Webhook signature verification failed.',
    })
    expect(JSON.stringify(mock3.getBody())).not.toContain('invalid_options')
    expect(JSON.stringify(mock3.getBody())).not.toContain(clockCanary)

    // Out-of-range toleranceSeconds -> invalid_options masked to invalid_signature
    const mock4 = createMockHttpContext({
      rawBody: SAMPLE_BODY,
      headers: { 'x-webhook-signature': header },
    })
    await new PaymosWebhookMiddleware({
      webhookSecret: WEBHOOK_SECRET,
      toleranceSeconds: -5,
      nowSeconds: NOW,
    }).handle(mock4.ctx, vi.fn())
    expectProblemResponse(mock4, {
      status: 401,
      title: 'Unauthorized',
      code: 'invalid_signature',
      detail: 'Webhook signature verification failed.',
    })
    expect(JSON.stringify(mock4.getBody())).not.toContain('invalid_options')
  })

  it('fails closed with 401 RFC 9457 ProblemDetails on missing, duplicate, malformed, expired, or tampered signatures without leaking secrets', async () => {
    const middleware = new PaymosWebhookMiddleware({
      webhookSecret: WEBHOOK_SECRET,
      toleranceSeconds: 300,
      nowSeconds: NOW,
    })

    // Missing header
    const missingMock = createMockHttpContext({ rawBody: SAMPLE_BODY, headers: {} })
    await middleware.handle(missingMock.ctx, vi.fn())
    expectProblemResponse(missingMock, {
      status: 401,
      title: 'Unauthorized',
      code: 'missing_signature',
      detail: 'Webhook signature header is missing.',
    })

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
    expectProblemResponse(dupMock, {
      status: 401,
      title: 'Unauthorized',
      code: 'invalid_header',
      detail: 'Webhook signature header is missing or malformed.',
    })

    // Duplicate t=
    const dupTsMock = createMockHttpContext({
      rawBody: SAMPLE_BODY,
      headers: { 'x-webhook-signature': `t=${NOW},${validHeader}` },
    })
    await middleware.handle(dupTsMock.ctx, vi.fn())
    expectProblemResponse(dupTsMock, {
      status: 401,
      title: 'Unauthorized',
      code: 'invalid_header',
      detail: 'Webhook signature header is missing or malformed.',
    })

    // Tampered body (single extra space)
    const tamperedMock = createMockHttpContext({
      rawBody: `${SAMPLE_BODY} `,
      headers: { 'x-webhook-signature': validHeader },
    })
    const tamperedNext = vi.fn()
    await middleware.handle(tamperedMock.ctx, tamperedNext)
    expect(tamperedNext).not.toHaveBeenCalled()
    expectProblemResponse(tamperedMock, {
      status: 401,
      title: 'Unauthorized',
      code: 'invalid_signature',
      detail: 'Webhook signature verification failed.',
    })
    expect(JSON.stringify(tamperedMock.getBody())).not.toContain(WEBHOOK_SECRET)
    expect(JSON.stringify(tamperedMock.getBody())).not.toContain('signature_mismatch')
  })

  it('fails closed with 400 RFC 9457 ProblemDetails when raw body is missing or payload is invalid/non-object JSON', async () => {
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
    expectProblemResponse(noRawMock, {
      status: 400,
      title: 'Bad Request',
      code: 'missing_raw_body',
      detail: 'Raw webhook request body is required for signature verification.',
    })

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
      expectProblemResponse(
        mock,
        {
          status: 400,
          title: 'Bad Request',
          code: 'invalid_payload',
          detail: 'Webhook payload must be a valid JSON object.',
        },
        `Expected 400 ProblemDetails for payload ${badPayload}`,
      )
    }
  })

  it('supports custom onError responder with accurate internal codes and static safe messages', async () => {
    const customResponder = vi.fn()
    const middleware = new PaymosWebhookMiddleware({
      webhookSecret: WEBHOOK_SECRET,
      onError: customResponder,
    })
    const { ctx } = createMockHttpContext({ rawBody: SAMPLE_BODY, headers: {} })

    await middleware.handle(ctx, vi.fn())
    expect(customResponder).toHaveBeenCalledWith(
      {
        status: 401,
        code: 'missing_signature',
        message: 'Webhook signature header is missing.',
      },
      ctx,
    )

    // Custom onError still receives internal missing_secret code (for server-side alerting)
    const missingSecretResponder = vi.fn()
    const missingSecretMock = createMockHttpContext({
      rawBody: SAMPLE_BODY,
      headers: {
        'x-webhook-signature': buildWebhookSignatureHeader({
          secret: WEBHOOK_SECRET,
          timestamp: NOW,
          rawBody: SAMPLE_BODY,
        }),
      },
    })
    await new PaymosWebhookMiddleware({
      webhookSecret: '',
      onError: missingSecretResponder,
    }).handle(missingSecretMock.ctx, vi.fn())
    expect(missingSecretResponder).toHaveBeenCalledWith(
      {
        status: 401,
        code: 'missing_secret',
        message: 'Webhook signing secret is not configured.',
      },
      missingSecretMock.ctx,
    )

    // Custom onError receives static safe invalid_options without leaking thrown clock error message
    const invalidOptionsResponder = vi.fn()
    const canary = 'INTERNAL_CLOCK_SECRET_CANARY_XYZ'
    const invalidOptMock = createMockHttpContext({
      rawBody: SAMPLE_BODY,
      headers: {
        'x-webhook-signature': buildWebhookSignatureHeader({
          secret: WEBHOOK_SECRET,
          timestamp: NOW,
          rawBody: SAMPLE_BODY,
        }),
      },
    })
    await new PaymosWebhookMiddleware({
      webhookSecret: WEBHOOK_SECRET,
      nowSeconds: () => {
        throw new Error(canary)
      },
      onError: invalidOptionsResponder,
    }).handle(invalidOptMock.ctx, vi.fn())
    expect(invalidOptionsResponder).toHaveBeenCalledWith(
      {
        status: 401,
        code: 'invalid_options',
        message: 'Webhook verification configuration is invalid.',
      },
      invalidOptMock.ctx,
    )
    expect(JSON.stringify(invalidOptionsResponder.mock.calls[0]?.[0])).not.toContain(canary)
  })

  it('enforces maxBodyBytes (default 1 MiB) and rejects oversized bodies with 413 RFC 9457 ProblemDetails before HMAC and JSON parsing', async () => {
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
    expectProblemResponse(oversizedMock, {
      status: 413,
      title: 'Payload Too Large',
      code: 'payload_too_large',
      detail: 'Webhook request body exceeds the maximum allowed size.',
    })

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
    expectProblemResponse(multibyteMock, {
      status: 413,
      title: 'Payload Too Large',
      code: 'payload_too_large',
      detail: 'Webhook request body exceeds the maximum allowed size.',
    })
  })

  it('rejects validly signed invalid UTF-8 Buffer payloads with 400 invalid_payload ProblemDetails', async () => {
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
    expectProblemResponse(mock, {
      status: 400,
      title: 'Bad Request',
      code: 'invalid_payload',
      detail: 'Webhook payload must be a valid JSON object.',
    })
  })

  it('falls back cleanly to response.type() and response.send() on minimal response adapters', async () => {
    const mock = createMockHttpContext({
      rawBody: SAMPLE_BODY,
      headers: {},
      omitHeaderMethod: true,
      omitJsonMethod: true,
    })
    await new PaymosWebhookMiddleware({
      webhookSecret: WEBHOOK_SECRET,
      nowSeconds: NOW,
    }).handle(mock.ctx, vi.fn())

    expect(mock.getStatus()).toBe(401)
    expect(mock.getHeaders()['content-type']).toBe(PAYMOS_PROBLEM_CONTENT_TYPE)
    expect(mock.getBody()).toEqual({
      type: `${PAYMOS_PROBLEM_TYPE_BASE}#missing_signature`,
      title: 'Unauthorized',
      status: 401,
      detail: 'Webhook signature header is missing.',
      code: 'missing_signature',
    })
  })

  it('preserves application/problem+json and security headers on real @adonisjs/core HttpContext & Response', async () => {
    const ctx = new HttpContextFactory().create()
    const writeHeadSpy = vi.spyOn(ctx.response.response, 'writeHead')
    const middleware = new PaymosWebhookMiddleware({
      webhookSecret: WEBHOOK_SECRET,
      nowSeconds: NOW,
    })

    await middleware.handle(ctx, vi.fn())
    ctx.response.finish()

    expect(ctx.response.getStatus()).toBe(401)
    expect(ctx.response.getHeader('content-type')).toBe(PAYMOS_PROBLEM_CONTENT_TYPE)
    expect(ctx.response.getHeader('x-content-type-options')).toBe('nosniff')
    expect(ctx.response.getHeader('cache-control')).toBe('no-store')
    expect(writeHeadSpy).toHaveBeenCalledWith(
      401,
      expect.objectContaining({
        'content-type': PAYMOS_PROBLEM_CONTENT_TYPE,
        'x-content-type-options': 'nosniff',
        'cache-control': 'no-store',
      }),
    )
    expect(ctx.response.getBody()).toEqual({
      type: `${PAYMOS_PROBLEM_TYPE_BASE}#missing_signature`,
      title: 'Unauthorized',
      status: 401,
      detail: 'Webhook signature header is missing.',
      code: 'missing_signature',
    })
    expect('error' in (ctx.response.getBody() as Record<string, unknown>)).toBe(false)
  })

  it('enforces whsec_live_/whsec_test_ parity and strict boolean data.is_test before attaching event or calling next() (R10-A5-02)', async () => {
    // PaymosClient safe environment getter
    const liveClient = new PaymosClient({
      apiKey: 'pk_live_adonis_1',
      apiSecret: 'sk_live_adonis_1',
      webhookSecret: 'whsec_live_adonis_1',
    })
    const testClient = new PaymosClient({
      apiKey: 'pk_test_adonis_1',
      apiSecret: 'sk_test_adonis_1',
      webhookSecret: 'whsec_generic_adonis_1',
    })
    expect(liveClient.environment).toBe('live')
    expect(testClient.environment).toBe('test')

    // Constructor rejects static secret-vs-apiKey/environment mismatch
    expect(
      () =>
        new PaymosWebhookMiddleware({
          webhookSecret: 'whsec_test_1',
          apiKey: 'pk_live_1',
        }),
    ).toThrow(PaymosConfigurationError)
    expect(
      () =>
        new PaymosWebhookMiddleware({
          webhookSecret: 'whsec_live_1',
          environment: 'sandbox',
        }),
    ).toThrow(PaymosConfigurationError)

    // Route override whsec_test_* conflicts with container pk_live_* client -> HTTP 403 environment_mismatch before next()
    const validLiveBody = JSON.stringify({
      event_id: 'evt_adonis_live_1',
      event_type: 'invoice.paid',
      version: 1,
      occurred_at: NOW,
      data: { invoice_id: 'inv_1', is_test: false },
    })
    const routeMismatchMock = createMockHttpContext({
      rawBody: validLiveBody,
      headers: {
        'x-webhook-signature': buildWebhookSignatureHeader({
          secret: 'whsec_test_override',
          timestamp: NOW,
          rawBody: validLiveBody,
        }),
      },
      containerPaymos: liveClient,
    })
    const routeMismatchNext = vi.fn()
    await new PaymosWebhookMiddleware().handle(routeMismatchMock.ctx, routeMismatchNext, {
      webhookSecret: 'whsec_test_override',
      nowSeconds: NOW,
    })
    expect(routeMismatchNext).not.toHaveBeenCalled()
    expect(routeMismatchMock.ctx.paymosWebhookEvent).toBeUndefined()
    expectProblemResponse(routeMismatchMock, {
      status: 403,
      title: 'Forbidden',
      code: 'environment_mismatch',
      detail:
        'Webhook secret or event environment does not match the configured Paymos environment.',
    })

    // Live client rejects sandbox is_test: true, missing is_test, and non-boolean is_test -> HTTP 403
    for (const badData of [
      { invoice_id: 'inv_1', is_test: true },
      { invoice_id: 'inv_1' },
      { invoice_id: 'inv_1', is_test: 'false' },
      { invoice_id: 'inv_1', is_test: 0 },
      { invoice_id: 'inv_1', is_test: null },
    ]) {
      const badBody = JSON.stringify({
        event_id: 'evt_adonis_bad',
        event_type: 'invoice.paid',
        version: 1,
        occurred_at: NOW,
        data: badData,
      })
      const badMock = createMockHttpContext({
        rawBody: badBody,
        headers: {
          'x-webhook-signature': buildWebhookSignatureHeader({
            secret: 'whsec_live_adonis_1',
            timestamp: NOW,
            rawBody: badBody,
          }),
        },
        containerPaymos: liveClient,
      })
      const next = vi.fn()
      await new PaymosWebhookMiddleware().handle(badMock.ctx, next, { nowSeconds: NOW })
      expect(next).not.toHaveBeenCalled()
      expect(badMock.ctx.paymosWebhookEvent).toBeUndefined()
      expectProblemResponse(badMock, {
        status: 403,
        title: 'Forbidden',
        code: 'environment_mismatch',
        detail:
          'Webhook secret or event environment does not match the configured Paymos environment.',
      })
    }

    // Valid live event passes with liveClient; valid sandbox event passes with unprefixed secret + testClient
    const okLiveMock = createMockHttpContext({
      rawBody: validLiveBody,
      headers: {
        'x-webhook-signature': buildWebhookSignatureHeader({
          secret: 'whsec_live_adonis_1',
          timestamp: NOW,
          rawBody: validLiveBody,
        }),
      },
      containerPaymos: liveClient,
    })
    const okLiveNext = vi.fn().mockResolvedValue(undefined)
    await new PaymosWebhookMiddleware().handle(okLiveMock.ctx, okLiveNext, { nowSeconds: NOW })
    expect(okLiveNext).toHaveBeenCalledTimes(1)
    expect(okLiveMock.ctx.paymosWebhookEvent?.event_id).toBe('evt_adonis_live_1')

    const validSandboxBody = JSON.stringify({
      event_id: 'evt_adonis_sandbox_1',
      event_type: 'invoice.paid',
      version: 1,
      occurred_at: NOW,
      data: { invoice_id: 'inv_2', is_test: true },
    })
    const okSandboxMock = createMockHttpContext({
      rawBody: validSandboxBody,
      headers: {
        'x-webhook-signature': buildWebhookSignatureHeader({
          secret: 'whsec_generic_adonis_1',
          timestamp: NOW,
          rawBody: validSandboxBody,
        }),
      },
      containerPaymos: testClient,
    })
    const okSandboxNext = vi.fn().mockResolvedValue(undefined)
    await new PaymosWebhookMiddleware().handle(okSandboxMock.ctx, okSandboxNext, { nowSeconds: NOW })
    expect(okSandboxNext).toHaveBeenCalledTimes(1)
    expect(okSandboxMock.ctx.paymosWebhookEvent?.event_id).toBe('evt_adonis_sandbox_1')
  })
})
