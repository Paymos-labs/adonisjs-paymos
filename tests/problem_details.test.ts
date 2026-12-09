import type { HttpContext } from '@adonisjs/core/http'
import { afterEach, describe, expect, it, vi } from 'vitest'
import type { PaymosWebhookErrorCode } from '../src/errors.js'

const mockAssertValidWebhookSignature = vi.fn()
const mockParseWebhookPayload = vi.fn()

vi.mock('../src/webhooks.js', async (importOriginal) => {
  const actual = await importOriginal<typeof import('../src/webhooks.js')>()
  return {
    ...actual,
    assertValidWebhookSignature: (...args: unknown[]) =>
      mockAssertValidWebhookSignature(...args),
    parseWebhookPayload: (...args: unknown[]) => mockParseWebhookPayload(...args),
  }
})

import { PaymosWebhookPayloadError, PaymosWebhookSignatureError } from '../src/errors.js'
import {
  PAYMOS_PROBLEM_CONTENT_TYPE,
  PAYMOS_PROBLEM_TYPE_BASE,
  PaymosWebhookMiddleware,
} from '../src/middleware/paymos_webhook_middleware.js'

const WEBHOOK_SECRET = 'whsec_adonis_problem_details_test'
const VALID_HEADER =
  't=1700000000,v1=8f62822925c2d12af1b822edcc1e9392ce064c20d003cbbc11f131485348005b'
const VALID_RAW_BODY =
  '{"event_id":"evt_123","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"invoice_id":"inv_123"}}'

function createMockContext() {
  let statusCode = 200
  let sentBody: unknown = undefined
  const responseHeaders: Record<string, string> = {}

  const response = {
    status(code: number) {
      statusCode = code
      return response
    },
    header(key: string, value: string) {
      responseHeaders[key.toLowerCase()] = value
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

  const ctx = {
    request: {
      raw: () => VALID_RAW_BODY,
      headers: () => ({ 'x-webhook-signature': VALID_HEADER }),
      header: (name: string) =>
        name.toLowerCase() === 'x-webhook-signature' ? VALID_HEADER : undefined,
    },
    response,
  } as unknown as HttpContext

  return {
    ctx,
    getStatus: () => statusCode,
    getHeaders: () => responseHeaders,
    getBody: () => sentBody as Record<string, unknown>,
  }
}

describe('PaymosWebhookMiddleware RFC 9457 ProblemDetails leak prevention', () => {
  afterEach(() => {
    mockAssertValidWebhookSignature.mockReset()
    mockParseWebhookPayload.mockReset()
  })

  it('never leaks error.message from any PaymosWebhookSignatureError code or generic Error and masks internal config codes', async () => {
    const cases: Array<{
      label: string
      errorFactory: (canary: string) => Error
      expectedPublicCode: string
      expectedPublicDetail: string
      expectedOnErrorCode: string
      forbiddenSubstrings?: string[]
    }> = [
      {
        label: 'missing_secret (masked)',
        errorFactory: (canary) => new PaymosWebhookSignatureError('missing_secret', canary),
        expectedPublicCode: 'invalid_signature',
        expectedPublicDetail: 'Webhook signature verification failed.',
        expectedOnErrorCode: 'missing_secret',
        forbiddenSubstrings: ['missing_secret'],
      },
      {
        label: 'invalid_options (masked)',
        errorFactory: (canary) => new PaymosWebhookSignatureError('invalid_options', canary),
        expectedPublicCode: 'invalid_signature',
        expectedPublicDetail: 'Webhook signature verification failed.',
        expectedOnErrorCode: 'invalid_options',
        forbiddenSubstrings: ['invalid_options'],
      },
      {
        label: 'invalid_body (masked)',
        errorFactory: (canary) => new PaymosWebhookSignatureError('invalid_body', canary),
        expectedPublicCode: 'invalid_signature',
        expectedPublicDetail: 'Webhook signature verification failed.',
        expectedOnErrorCode: 'invalid_body',
        forbiddenSubstrings: ['invalid_body'],
      },
      {
        label: 'signature_mismatch (masked to invalid_signature)',
        errorFactory: (canary) => new PaymosWebhookSignatureError('signature_mismatch', canary),
        expectedPublicCode: 'invalid_signature',
        expectedPublicDetail: 'Webhook signature verification failed.',
        expectedOnErrorCode: 'signature_mismatch',
        forbiddenSubstrings: ['signature_mismatch'],
      },
      {
        label: 'invalid_header',
        errorFactory: (canary) => new PaymosWebhookSignatureError('invalid_header', canary),
        expectedPublicCode: 'invalid_header',
        expectedPublicDetail: 'Webhook signature header is missing or malformed.',
        expectedOnErrorCode: 'invalid_header',
      },
      {
        label: 'timestamp_out_of_range',
        errorFactory: (canary) =>
          new PaymosWebhookSignatureError('timestamp_out_of_range', canary),
        expectedPublicCode: 'timestamp_out_of_range',
        expectedPublicDetail: 'Webhook timestamp is outside the allowed replay window.',
        expectedOnErrorCode: 'timestamp_out_of_range',
      },
      {
        label: 'unexpected PaymosWebhookSignatureError unknown runtime code',
        errorFactory: (canary) =>
          new PaymosWebhookSignatureError(
            'internal_runtime_secret_code' as PaymosWebhookErrorCode,
            canary,
          ),
        expectedPublicCode: 'invalid_signature',
        expectedPublicDetail: 'Webhook signature verification failed.',
        expectedOnErrorCode: 'signature_mismatch',
        forbiddenSubstrings: ['internal_runtime_secret_code'],
      },
      {
        label: 'arbitrary non-Paymos Error',
        errorFactory: (canary) => new Error(canary),
        expectedPublicCode: 'invalid_signature',
        expectedPublicDetail: 'Webhook signature verification failed.',
        expectedOnErrorCode: 'signature_mismatch',
      },
    ]

    const defaultMiddleware = new PaymosWebhookMiddleware({
      webhookSecret: WEBHOOK_SECRET,
      nowSeconds: 1700000000,
    })

    for (let i = 0; i < cases.length; i += 1) {
      const testCase = cases[i]!
      const canary = `SENSITIVE_SIG_LEAK_CANARY_${i}_whsec_live_supersecret`

      // 1. Default RFC 9457 ProblemDetails response
      mockAssertValidWebhookSignature.mockImplementationOnce(() => {
        throw testCase.errorFactory(canary)
      })
      const mock = createMockContext()
      const next = vi.fn()
      await defaultMiddleware.handle(mock.ctx, next)

      expect(next, testCase.label).not.toHaveBeenCalled()
      expect(mock.getStatus(), testCase.label).toBe(401)
      expect(mock.getHeaders()['content-type'], testCase.label).toBe(PAYMOS_PROBLEM_CONTENT_TYPE)
      expect(mock.getHeaders()['x-content-type-options'], testCase.label).toBe('nosniff')
      expect(mock.getHeaders()['cache-control'], testCase.label).toBe('no-store')

      const body = mock.getBody()
      const serialized = JSON.stringify(body)
      expect(serialized, testCase.label).not.toContain(canary)
      expect(serialized, testCase.label).not.toContain(WEBHOOK_SECRET)
      for (const forbidden of testCase.forbiddenSubstrings ?? []) {
        expect(serialized, `${testCase.label} forbidden=${forbidden}`).not.toContain(forbidden)
      }
      expect('error' in body, testCase.label).toBe(false)
      expect(body, testCase.label).toEqual({
        type: `${PAYMOS_PROBLEM_TYPE_BASE}#${testCase.expectedPublicCode}`,
        title: 'Unauthorized',
        status: 401,
        detail: testCase.expectedPublicDetail,
        code: testCase.expectedPublicCode,
      })

      // 2. Custom onError callback also never receives raw exception canary
      mockAssertValidWebhookSignature.mockImplementationOnce(() => {
        throw testCase.errorFactory(canary)
      })
      const onError = vi.fn()
      const customMock = createMockContext()
      await new PaymosWebhookMiddleware({
        webhookSecret: WEBHOOK_SECRET,
        nowSeconds: 1700000000,
        onError,
      }).handle(customMock.ctx, vi.fn())

      expect(onError, testCase.label).toHaveBeenCalledTimes(1)
      const receivedErr = onError.mock.calls[0]?.[0] as Record<string, unknown>
      expect(receivedErr.status, testCase.label).toBe(401)
      expect(receivedErr.code, testCase.label).toBe(testCase.expectedOnErrorCode)
      expect(JSON.stringify(receivedErr), testCase.label).not.toContain(canary)
    }
  })

  it('never leaks error.message from PaymosWebhookPayloadError or generic parse Error', async () => {
    const defaultMiddleware = new PaymosWebhookMiddleware({
      webhookSecret: WEBHOOK_SECRET,
      nowSeconds: 1700000000,
    })

    const payloadErrors = [
      {
        label: 'PaymosWebhookPayloadError',
        canary: 'SENSITIVE_PAYLOAD_PARSER_LEAK_TOKEN_AAA',
        create: (msg: string) => new PaymosWebhookPayloadError(msg),
      },
      {
        label: 'generic SyntaxError / Error',
        canary: 'SENSITIVE_JSON_POSITION_LEAK_TOKEN_BBB',
        create: (msg: string) => new SyntaxError(msg),
      },
    ]

    for (const item of payloadErrors) {
      mockAssertValidWebhookSignature.mockReturnValueOnce({ timestamp: 1700000000 })
      mockParseWebhookPayload.mockImplementationOnce(() => {
        throw item.create(item.canary)
      })

      const mock = createMockContext()
      const next = vi.fn()
      await defaultMiddleware.handle(mock.ctx, next)

      expect(next, item.label).not.toHaveBeenCalled()
      expect(mock.getStatus(), item.label).toBe(400)
      expect(mock.getHeaders()['content-type'], item.label).toBe(PAYMOS_PROBLEM_CONTENT_TYPE)
      expect(mock.getHeaders()['x-content-type-options'], item.label).toBe('nosniff')
      expect(mock.getHeaders()['cache-control'], item.label).toBe('no-store')

      const body = mock.getBody()
      expect(JSON.stringify(body), item.label).not.toContain(item.canary)
      expect('error' in body, item.label).toBe(false)
      expect(body, item.label).toEqual({
        type: `${PAYMOS_PROBLEM_TYPE_BASE}#invalid_payload`,
        title: 'Bad Request',
        status: 400,
        detail: 'Webhook payload must be a valid JSON object.',
        code: 'invalid_payload',
      })
    }
  })
})
