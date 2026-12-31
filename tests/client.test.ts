import { createServer, type IncomingMessage, type ServerResponse } from 'node:http'
import type { AddressInfo } from 'node:net'
import { inspect } from 'node:util'
import { gzipSync } from 'node:zlib'
import { afterAll, beforeAll, describe, expect, it } from 'vitest'
import {
  PaymosApiError,
  PaymosClient,
  PaymosConfigurationError,
  PaymosError,
  signRequest,
} from '../index.js'

const PAYMENT_KEY = 'pk_test_adonis_payment'
const PAYMENT_SECRET = 'sk_test_adonis_payment_secret'
const PAYOUT_KEY = 'rk_test_adonis_payout'
const PAYOUT_SECRET = 'sk_test_adonis_payout_secret'
const WEBHOOK_SECRET = 'whsec_adonis_webhook_secret'

interface RecordedRequest {
  method: string
  url: string
  path: string
  query: string
  authorization: string
  timestamp: string
  userAgent: string
  body: string
}

let serverBaseUrl = ''
let server: ReturnType<typeof createServer>
let lastRequest: RecordedRequest | null = null
let transientCounter = 0

function verifyIncomingHmac(req: RecordedRequest): { ok: boolean; keyUsed: string } {
  const match = /^HMAC-SHA256 ([^:]+):(.+)$/.exec(req.authorization)
  if (!match) {
    return { ok: false, keyUsed: '' }
  }
  const [, apiKey, signature] = match
  const secret =
    apiKey === PAYMENT_KEY ? PAYMENT_SECRET : apiKey === PAYOUT_KEY ? PAYOUT_SECRET : null
  if (!secret || !apiKey) {
    return { ok: false, keyUsed: apiKey ?? '' }
  }
  const expected = signRequest({
    apiKey,
    apiSecret: secret,
    timestamp: req.timestamp,
    method: req.method,
    path: req.path,
    query: req.query,
    body: req.body,
  })
  return { ok: expected.signature === signature, keyUsed: apiKey }
}

function readStream(req: IncomingMessage): Promise<string> {
  return new Promise((resolve, reject) => {
    const chunks: Buffer[] = []
    req.on('data', (chunk: Buffer) => chunks.push(chunk))
    req.on('end', () => resolve(Buffer.concat(chunks).toString('utf8')))
    req.on('error', reject)
  })
}

function sendJson(res: ServerResponse, status: number, body: unknown, headers?: Record<string, string>) {
  res.writeHead(status, { 'content-type': 'application/json', ...headers })
  res.end(JSON.stringify(body))
}

beforeAll(async () => {
  server = createServer(async (req, res) => {
    const rawUrl = req.url ?? '/'
    const parsedUrl = new URL(rawUrl, 'http://127.0.0.1')
    const body = await readStream(req)

    const recorded: RecordedRequest = {
      method: req.method ?? 'GET',
      url: rawUrl,
      path: parsedUrl.pathname,
      query: parsedUrl.search,
      authorization: String(req.headers.authorization ?? ''),
      timestamp: String(req.headers['x-request-timestamp'] ?? ''),
      userAgent: String(req.headers['user-agent'] ?? ''),
      body,
    }
    lastRequest = recorded

    // Public unauthenticated endpoint
    if (recorded.method === 'GET' && recorded.path === '/v1/time') {
      return sendJson(res, 200, { server_time: 1700000000 })
    }

    const verified = verifyIncomingHmac(recorded)
    if (!verified.ok) {
      return sendJson(res, 401, {
        type: 'about:blank',
        title: 'Unauthorized',
        status: 401,
        detail: 'Invalid HMAC signature.',
        code: 'invalid_signature',
      })
    }

    // Special security / resilience test routes
    if (recorded.path === '/v1/test/slow') {
      setTimeout(() => {
        if (!res.writableEnded) {
          sendJson(res, 200, { ok: true })
        }
      }, 600)
      return
    }
    if (recorded.path === '/v1/test/oversized-header') {
      const payload = JSON.stringify({ data: 'x'.repeat(2_000) })
      res.writeHead(200, {
        'content-type': 'application/json',
        'content-length': String(Buffer.byteLength(payload)),
      })
      res.end(payload)
      return
    }
    if (recorded.path === '/v1/test/oversized-chunked') {
      res.writeHead(200, {
        'content-type': 'application/json',
        'transfer-encoding': 'chunked',
      })
      res.write('{"chunk":"')
      res.write('y'.repeat(1_500))
      res.end('"}')
      return
    }
    if (recorded.path === '/v1/test/oversized-gzip') {
      const uncompressed = JSON.stringify({ data: 'z'.repeat(4_000) })
      const compressed = gzipSync(Buffer.from(uncompressed, 'utf8'))
      res.writeHead(200, {
        'content-type': 'application/json',
        'content-encoding': 'gzip',
        'content-length': String(compressed.byteLength),
      })
      res.end(compressed)
      return
    }
    if (recorded.path === '/v1/test/midstream-reset') {
      transientCounter += 1
      if (transientCounter < 2) {
        res.writeHead(200, {
          'content-type': 'application/json',
          'content-length': '100',
        })
        res.write('{"partial":')
        res.destroy()
        return
      }
      return sendJson(res, 200, { recovered_midstream: true })
    }
    if (recorded.path === '/v1/test/huge-error-detail') {
      return sendJson(res, 400, {
        type: 'about:blank',
        title: 'T'.repeat(5_000),
        status: 400,
        detail: 'D'.repeat(5_000),
        code: 'validation_failed',
      })
    }
    if (recorded.path === '/v1/test/redirect') {
      res.writeHead(302, { location: 'https://evil.example/steal-headers' })
      res.end()
      return
    }
    if (recorded.path === '/v1/test/retry-503') {
      transientCounter += 1
      if (transientCounter < 2) {
        return sendJson(res, 503, { title: 'Unavailable', detail: 'Try again', code: 'unavailable' })
      }
      return sendJson(res, 200, { recovered: true })
    }
    if (recorded.path === '/v1/test/retry-429') {
      transientCounter += 1
      if (transientCounter < 2) {
        return sendJson(
          res,
          429,
          { title: 'Too Many Requests', detail: 'Rate limit exceeded', code: 'rate_limit' },
          { 'retry-after': '0' },
        )
      }
      return sendJson(res, 201, { invoice_id: 'inv_after_429' })
    }
    if (recorded.path === '/v1/test/secret-leak-error') {
      const apiKeyHeader = ['x', 'api', 'key'].join('-')
      return sendJson(
        res,
        400,
        {
          type: 'about:blank',
          title: 'Bad Request',
          status: 400,
          detail: `Echoed ${PAYMENT_SECRET} and ${WEBHOOK_SECRET} and Authorization: HMAC-SHA256 pk_test_x:sig123`,
          code: 'validation_failed',
        },
        {
          'set-cookie': 'session=supersecretcookie',
          'x-webhook-signature': 't=1700000000,v1=deadbeef',
          [apiKeyHeader]: 'leaked-header-token',
        },
      )
    }

    // Payment API routes (pk_*)
    if (recorded.method === 'POST' && recorded.path === '/v1/invoices') {
      const parsed = JSON.parse(body) as Record<string, unknown>
      return sendJson(res, 201, {
        invoice_id: 'inv_01JADONIS',
        project_id: parsed.project_id,
        status: 'awaiting_client',
        is_final: false,
        is_test: true,
        payment_url: 'https://pay.paymos.io/i/inv_01JADONIS',
        order: {
          external_id: parsed.external_order_id,
          amount: parsed.amount,
          currency: parsed.currency,
          ...(parsed.network ? { network: parsed.network } : {}),
          ...(Array.isArray(parsed.products) ? { products: parsed.products } : {}),
        },
        created_at: 1700000000,
        updated_at: 1700000000,
      })
    }

    if (recorded.method === 'GET' && recorded.path === '/v1/invoices/inv_01JADONIS') {
      return sendJson(res, 200, {
        invoice_id: 'inv_01JADONIS',
        project_id: 'prj_1',
        status: 'paid',
        is_final: true,
        is_test: true,
        payment_url: 'https://pay.paymos.io/i/inv_01JADONIS',
        order: { external_id: 'order-1', amount: '47.00', currency: 'USD' },
        created_at: 1700000000,
        updated_at: 1700000060,
      })
    }

    if (recorded.method === 'GET' && recorded.path === '/v1/invoices') {
      return sendJson(res, 200, { items: [], next_cursor: null })
    }

    if (recorded.method === 'POST' && recorded.path === '/v1/invoices/inv_01JADONIS/cancel') {
      const parsed = JSON.parse(body) as { reason: string }
      return sendJson(res, 200, {
        invoice_id: 'inv_01JADONIS',
        project_id: 'prj_1',
        status: 'cancelled',
        is_final: true,
        is_test: true,
        payment_url: 'https://pay.paymos.io/i/inv_01JADONIS',
        order: { external_id: 'order-1', amount: '47.00', currency: 'USD' },
        created_at: 1700000000,
        updated_at: 1700000100,
        cancel_reason: parsed.reason,
      })
    }

    if (
      recorded.method === 'POST' &&
      recorded.path === '/v1/invoices/inv_01JADONIS/confirm-payment'
    ) {
      return sendJson(res, 200, {
        invoice_id: 'inv_01JADONIS',
        project_id: 'prj_1',
        status: 'awaiting_payment',
        is_final: false,
        is_test: true,
        payment_url: 'https://pay.paymos.io/i/inv_01JADONIS',
        order: { external_id: 'order-1', amount: '47.00', currency: 'USD' },
        created_at: 1700000000,
        updated_at: 1700000010,
      })
    }

    if (recorded.method === 'POST' && recorded.path === '/v1/payment-channels') {
      const parsed = JSON.parse(body) as { project_id: string; external_id: string }
      return sendJson(res, 201, {
        id: 'pc_01JADONIS',
        project_id: parsed.project_id,
        external_id: parsed.external_id,
        status: 'active',
        is_accepting_payments: true,
        is_fully_provisioned: true,
        is_test: true,
        applied_fee_percent: 1.0,
        customer_fee_percent: 0,
        networks: [
          {
            network: 'TRC20',
            status: 'active',
            address: 'TW7pMBrHnhSbrtgpBsFbLXwPfCiKtxaHhq',
            tokens: [{ symbol: 'USDT', minimum_deposit: '1.00' }],
          },
        ],
        created_at: 1700000000,
        updated_at: 1700000000,
      })
    }

    if (recorded.method === 'GET' && recorded.path === '/v1/payment-channels/pc_01JADONIS') {
      return sendJson(res, 200, { id: 'pc_01JADONIS', status: 'active' })
    }

    if (recorded.method === 'GET' && recorded.path === '/v1/payment-channels') {
      return sendJson(res, 200, { items: [{ id: 'pc_01JADONIS' }], next_cursor: null })
    }

    if (recorded.method === 'POST' && recorded.path === '/v1/payment-channels/pc_01JADONIS/block') {
      return sendJson(res, 200, {
        id: 'pc_01JADONIS',
        status: 'blocked',
        is_accepting_payments: false,
      })
    }

    if (
      recorded.method === 'POST' &&
      recorded.path === '/v1/payment-channels/pc_01JADONIS/unblock'
    ) {
      return sendJson(res, 200, {
        id: 'pc_01JADONIS',
        status: 'active',
        is_accepting_payments: true,
      })
    }

    if (recorded.method === 'GET' && recorded.path === '/v1/payment-channel-deposits') {
      return sendJson(res, 200, {
        items: [{ id: 'pcd_1', status: 'confirmed', gross: '100.00', fee: '1.00', net: '99.00' }],
        next_cursor: 'cur_2',
      })
    }

    if (recorded.method === 'GET' && recorded.path === '/v1/payment-channel-deposits/pcd_1') {
      return sendJson(res, 200, { id: 'pcd_1', status: 'confirmed' })
    }

    if (recorded.method === 'POST' && recorded.path === '/v1/refunds') {
      const parsed = JSON.parse(body) as {
        invoice_id: string
        mode: string
        external_order_id: string
      }
      return sendJson(res, 201, {
        withdrawal_id: 'wdr_ref_1',
        invoice_id: parsed.invoice_id,
        project_id: 'prj_1',
        type: 'refund',
        mode: parsed.mode,
        external_order_id: parsed.external_order_id,
        status: 'created',
        is_final: false,
        is_test: true,
        amount: '47.00',
        currency: 'USDT',
        network: 'TRC20',
        destination_address: 'TSender123',
        first_sender: 'TSender123',
        created_at: 1700000000,
      })
    }

    if (recorded.method === 'GET' && recorded.path === '/v1/refunds/wdr_ref_1') {
      return sendJson(res, 200, { withdrawal_id: 'wdr_ref_1', type: 'refund' })
    }

    if (recorded.method === 'GET' && recorded.path === '/v1/refunds') {
      return sendJson(res, 200, { items: [], next_cursor: null })
    }

    // Payout API routes (rk_*)
    if (recorded.path === '/v1/balances' || recorded.path.startsWith('/v1/withdrawals')) {
      if (verified.keyUsed !== PAYOUT_KEY) {
        return sendJson(res, 403, {
          title: 'Forbidden',
          status: 403,
          detail: 'Payout (rk_) key required.',
          code: 'payout_key_required',
        })
      }
    }

    if (recorded.method === 'GET' && recorded.path === '/v1/balances') {
      return sendJson(res, 200, [
        { currency: 'USDT', available: '1250.50' },
        { currency: 'XAUT', available: '0.25' },
      ])
    }

    if (recorded.method === 'POST' && recorded.path === '/v1/withdrawals') {
      const parsed = JSON.parse(body) as Record<string, unknown>
      return sendJson(res, 201, {
        withdrawal_id: 'wdr_01JADONIS',
        external_order_id: parsed.external_order_id,
        status: 'created',
        is_final: false,
        is_test: true,
        amount: parsed.amount,
        currency: parsed.currency,
        network: parsed.network,
        destination_address: parsed.destination_address,
        created_at: 1700000000,
      })
    }

    if (recorded.method === 'GET' && recorded.path === '/v1/withdrawals/wdr_01JADONIS') {
      return sendJson(res, 200, {
        withdrawal_id: 'wdr_01JADONIS',
        status: 'completed',
        is_final: true,
      })
    }

    if (recorded.method === 'GET' && recorded.path === '/v1/withdrawals') {
      return sendJson(res, 200, { items: [], next_cursor: null })
    }

    if (recorded.method === 'POST' && recorded.path === '/v1/withdrawals/wdr_01JADONIS/cancel') {
      return sendJson(res, 200, {
        withdrawal_id: 'wdr_01JADONIS',
        status: 'cancelled',
        is_final: true,
      })
    }

    return sendJson(res, 404, { title: 'Not Found', status: 404, code: 'not_found' })
  })

  await new Promise<void>((resolve) => {
    server.listen(0, '127.0.0.1', () => {
      const addr = server.address() as AddressInfo
      serverBaseUrl = `http://127.0.0.1:${addr.port}`
      resolve()
    })
  })
})

afterAll(async () => {
  await new Promise<void>((resolve, reject) => {
    server.close((err) => (err ? reject(err) : resolve()))
  })
})

function createTestClient(overrides: Partial<ConstructorParameters<typeof PaymosClient>[0]> = {}) {
  return new PaymosClient({
    apiKey: PAYMENT_KEY,
    apiSecret: PAYMENT_SECRET,
    payoutApiKey: PAYOUT_KEY,
    payoutApiSecret: PAYOUT_SECRET,
    webhookSecret: WEBHOOK_SECRET,
    baseUrl: serverBaseUrl,
    allowInsecureHttp: true,
    retry: { maxRetries: 2, baseDelayMs: 5 },
    ...overrides,
  })
}

describe('PaymosClient against live mock HTTP server', () => {
  it('executes full Payment API invoice lifecycle and omits network when fiat-priced', async () => {
    const client = createTestClient()

    const fiatInvoice = await client.createInvoice({
      project_id: 'prj_1',
      amount: '47.00',
      currency: 'USD',
      external_order_id: 'order-fiat-1',
      network: 'TRC20', // Must be omitted on wire for fiat-priced invoice
      products: [
        {
          title: 'Studio Pro',
          description: null, // Must be omitted on wire
          quantity: 2,
          unit_amount: '23.50',
        },
      ],
    })

    expect(fiatInvoice.invoice_id).toBe('inv_01JADONIS')
    const sentBody = JSON.parse(lastRequest!.body) as Record<string, unknown>
    expect(sentBody).not.toHaveProperty('network')
    expect(sentBody.products).toEqual([{ title: 'Studio Pro', quantity: 2, unit_amount: '23.50' }])
    expect(lastRequest!.userAgent).toMatch(/^paymos-adonisjs\/\d+\.\d+\.\d+$/)

    // Crypto-priced invoice retains network (including gold-backed XAUT)
    await client.createInvoice({
      project_id: 'prj_1',
      amount: '0.10',
      currency: 'XAUT',
      network: 'ERC20',
      external_order_id: 'order-xaut-1',
    })
    expect(JSON.parse(lastRequest!.body)).toMatchObject({
      currency: 'XAUT',
      network: 'ERC20',
    })

    const fetched = await client.getInvoice('inv_01JADONIS')
    expect(fetched.status).toBe('paid')

    await client.listInvoices({
      project_id: 'prj/a',
      limit: 50,
      status: ['paid_over', 'paid'],
    })
    expect(lastRequest!.query).toBe('?limit=50&project_id=prj%2Fa&status=paid&status=paid_over')

    const confirmed = await client.confirmPayment('inv_01JADONIS', {
      currency: 'USDT',
      network: 'TRC20',
    })
    expect(confirmed.status).toBe('awaiting_payment')

    const cancelled = await client.cancelInvoice('inv_01JADONIS', 'Customer cancelled order')
    expect(cancelled.status).toBe('cancelled')

    // Validation guards on cancelInvoice
    expect(() => client.cancelInvoice('inv_01JADONIS', '   ')).toThrow(PaymosConfigurationError)
    expect(() => client.cancelInvoice('inv_01JADONIS', 'a'.repeat(501))).toThrow(
      PaymosConfigurationError,
    )
  })

  it('executes full Payment Channel & deposit feed lifecycle with empty-body POST signing', async () => {
    const client = createTestClient()

    const channel = await client.createPaymentChannel({
      project_id: 'prj_1',
      external_id: 'customer-42',
    })
    expect(channel.id).toBe('pc_01JADONIS')

    const fetched = await client.getPaymentChannel('pc_01JADONIS')
    expect(fetched.id).toBe('pc_01JADONIS')

    const list = await client.listPaymentChannels({
      project_id: 'prj_1',
      status: ['active', 'blocked'],
      limit: 25,
    })
    expect(list.items).toHaveLength(1)
    expect(lastRequest!.query).toBe('?limit=25&project_id=prj_1&status=active&status=blocked')

    const blocked = await client.blockPaymentChannel('pc_01JADONIS')
    expect(blocked.status).toBe('blocked')
    expect(lastRequest!.body).toBe('')

    const unblocked = await client.unblockPaymentChannel('pc_01JADONIS')
    expect(unblocked.status).toBe('active')
    expect(lastRequest!.body).toBe('')

    const deposits = await client.listPaymentChannelDeposits({
      project_id: 'prj_1',
      payment_channel_id: 'pc_01JADONIS',
      limit: 50,
    })
    expect(deposits.items).toHaveLength(1)
    expect(deposits.next_cursor).toBe('cur_2')

    const deposit = await client.getPaymentChannelDeposit('pcd_1')
    expect(deposit.id).toBe('pcd_1')
  })

  it('executes Refund API strictly with server-calculated fields only', async () => {
    const client = createTestClient()

    const refund = await client.createRefund({
      invoice_id: 'inv_01JADONIS',
      mode: 'overpayment',
      external_order_id: 'refund-order-1',
    })
    expect(refund.withdrawal_id).toBe('wdr_ref_1')
    expect(refund.mode).toBe('overpayment')
    expect(JSON.parse(lastRequest!.body)).toEqual({
      invoice_id: 'inv_01JADONIS',
      mode: 'overpayment',
      external_order_id: 'refund-order-1',
    })

    const fetched = await client.getRefund('wdr_ref_1')
    expect(fetched.withdrawal_id).toBe('wdr_ref_1')

    const page = await client.listRefunds({ invoice_id: 'inv_01JADONIS', limit: 20 })
    expect(page.items).toEqual([])

    expect(() =>
      client.createRefund({
        invoice_id: 'inv_01JADONIS',
        mode: 'partial' as 'full',
        external_order_id: 'refund-1',
      }),
    ).toThrow(PaymosConfigurationError)

    expect(() =>
      client.createRefund({
        invoice_id: 'inv_01JADONIS',
        mode: 'full',
        external_order_id: '',
      }),
    ).toThrow(PaymosConfigurationError)

    // Fail closed on all forbidden/extra fields so callers never trigger unintended full refunds
    for (const forbiddenField of [
      'amount',
      'currency',
      'network',
      'destination_address',
      'address',
      'parts',
      'unexpected_extra',
    ]) {
      expect(
        () =>
          client.createRefund({
            invoice_id: 'inv_01JADONIS',
            mode: 'full',
            external_order_id: 'refund-order-forbidden',
            [forbiddenField]: '10.00',
          } as Parameters<typeof client.createRefund>[0]),
        `createRefund should reject "${forbiddenField}"`,
      ).toThrow(PaymosConfigurationError)
    }
  })

  it('signs Payout API requests with rk_* key, rejects deposit-only NEAR/SUI, and enforces scope isolation', async () => {
    const client = createTestClient()

    const balances = await client.getBalances()
    expect(balances).toEqual([
      { currency: 'USDT', available: '1250.50' },
      { currency: 'XAUT', available: '0.25' },
    ])
    expect(lastRequest!.authorization).toMatch(/^HMAC-SHA256 rk_test_adonis_payout:/)

    const withdrawal = await client.createWithdrawal({
      destination_address: 'TW7pMBrHnhSbrtgpBsFbLXwPfCiKtxaHhq',
      network: 'TRC20',
      currency: 'USDT',
      amount: '50.00',
      external_order_id: 'w'.repeat(200),
    })
    expect(withdrawal.withdrawal_id).toBe('wdr_01JADONIS')
    expect(lastRequest!.authorization).toMatch(/^HMAC-SHA256 rk_test_adonis_payout:/)

    // Reject external_order_id > 200 characters on withdrawals
    expect(() =>
      client.createWithdrawal({
        destination_address: 'TW7pMBrHnhSbrtgpBsFbLXwPfCiKtxaHhq',
        network: 'TRC20',
        currency: 'USDT',
        amount: '50.00',
        external_order_id: 'w'.repeat(201),
      }),
    ).toThrow(PaymosConfigurationError)

    // Reject deposit-only networks locally before hitting wire
    expect(() =>
      client.createWithdrawal({
        destination_address: 'alice.near',
        network: 'NEAR',
        currency: 'USDT',
        amount: '10.00',
        external_order_id: 'payout-near',
      }),
    ).toThrow(/deposit-only/i)

    expect(() =>
      client.createWithdrawal({
        destination_address: '0x1234',
        network: 'SUI',
        currency: 'USDC',
        amount: '10.00',
        external_order_id: 'payout-sui',
      }),
    ).toThrow(/deposit-only/i)

    const fetched = await client.getWithdrawal('wdr_01JADONIS')
    expect(fetched.status).toBe('completed')

    const listed = await client.listWithdrawals({ limit: 10, status: 'completed' })
    expect(listed.items).toEqual([])

    const cancelled = await client.cancelWithdrawal('wdr_01JADONIS', 'Merchant requested stop')
    expect(cancelled.status).toBe('cancelled')

    // GET /v1/time is anonymous — must send NO Authorization or X-Request-Timestamp
    const time = await client.getTime()
    expect(time.server_time).toBe(1700000000)
    expect(lastRequest!.authorization).toBe('')
    expect(lastRequest!.timestamp).toBe('')

    // Payment-only client cannot call Payout endpoints
    const paymentOnly = createTestClient({
      payoutApiKey: undefined,
      payoutApiSecret: undefined,
    })
    expect(paymentOnly.hasPayoutCredentials).toBe(false)
    await expect(paymentOnly.getBalances()).rejects.toThrow(PaymosConfigurationError)

    // Non-rk_* custom primary key aligns hasPayoutCredentials=false with fail-closed payout check
    const unknownScope = new PaymosClient({
      apiKey: 'custom_unprefixed_key',
      apiSecret: 'custom_secret',
      baseUrl: serverBaseUrl,
      allowInsecureHttp: true,
      retry: false,
    })
    expect(unknownScope.hasPayoutCredentials).toBe(false)
    await expect(unknownScope.getBalances()).rejects.toThrow(PaymosConfigurationError)

    // Payout-only client can call getBalances but cannot call Payment endpoints
    const payoutOnly = new PaymosClient({
      apiKey: PAYOUT_KEY,
      apiSecret: PAYOUT_SECRET,
      baseUrl: serverBaseUrl,
      allowInsecureHttp: true,
      retry: false,
    })
    expect(payoutOnly.hasPayoutCredentials).toBe(true)
    const payoutBalances = await payoutOnly.getBalances()
    expect(payoutBalances).toHaveLength(2)
    await expect(payoutOnly.getInvoice('inv_01JADONIS')).rejects.toThrow(PaymosConfigurationError)
  })

  it('rejects path traversal, deeply nested percent-encoding, dot segments, invalid maxRetries, non-serializable bodies, and whitespace queries', async () => {
    const client = createTestClient()
    const badIds = [
      '',
      ' ',
      'inv_1/cancel',
      'inv_1\\cancel',
      '../balances',
      '..',
      '.',
      'inv_1%2fcancel',
      'inv_1%2Fcancel',
      'inv_1%5ccancel',
      'inv_1%2e%2e',
      'inv_1%252fcancel',
      'inv_1%252525252fcancel',
      `inv_1${'%25'.repeat(12)}2fcancel`,
      'inv_1?admin=1',
      'inv_1#frag',
      'inv_1\r\nX-Injected: true',
      'inv_1\0null',
    ]

    for (const badId of badIds) {
      expect(() => client.getInvoice(badId), `getInvoice(${JSON.stringify(badId)})`).toThrow(
        PaymosConfigurationError,
      )
      expect(
        () => client.getPaymentChannel(badId),
        `getPaymentChannel(${JSON.stringify(badId)})`,
      ).toThrow(PaymosConfigurationError)
      expect(() => client.getWithdrawal(badId), `getWithdrawal(${JSON.stringify(badId)})`).toThrow(
        PaymosConfigurationError,
      )
    }

    // Request-level path traversal & dot segments
    for (const badPath of [
      '/v1/./balances',
      '/v1/.',
      '/v1/invoices/%2e%2e/balances',
      '/v1/invoices/%252525252f/x',
      '//evil.example/v1/balances',
    ]) {
      await expect(
        client.request({ method: 'GET', path: badPath }),
        `request path ${badPath}`,
      ).rejects.toThrow(PaymosConfigurationError)
    }

    // Request-level maxRetries bounds validation
    for (const badRetries of [Number.NaN, Number.POSITIVE_INFINITY, -1, 1.5, 11]) {
      await expect(
        client.request({ method: 'GET', path: '/v1/invoices', maxRetries: badRetries }),
        `maxRetries ${badRetries}`,
      ).rejects.toThrow(PaymosConfigurationError)
    }

    // Non-serializable bodies and raw string query whitespace
    await expect(
      client.request({ method: 'POST', path: '/v1/invoices', body: { amount: 1n } }),
    ).rejects.toThrow(PaymosConfigurationError)

    await expect(
      client.request({ method: 'POST', path: '/v1/invoices', body: () => {} }),
    ).rejects.toThrow(PaymosConfigurationError)

    await expect(
      client.request({ method: 'GET', path: '/v1/invoices', query: '?limit=10 &foo=bar' }),
    ).rejects.toThrow(PaymosConfigurationError)
  })

  it('enforces bounded maxResponseBytes for Content-Length, chunked streams, and gzip-decompressed bodies', async () => {
    const client = createTestClient({ maxResponseBytes: 512, retry: false })

    await expect(
      client.request({ method: 'GET', path: '/v1/test/oversized-header' }),
    ).rejects.toThrow(/exceeded maximum allowed size/i)

    await expect(
      client.request({ method: 'GET', path: '/v1/test/oversized-chunked' }),
    ).rejects.toThrow(/exceeded maximum allowed size/i)

    await expect(
      client.request({ method: 'GET', path: '/v1/test/oversized-gzip' }),
    ).rejects.toThrow(/exceeded maximum allowed size/i)
  })

  it('aborts slow upstream requests, rejects 3xx and response.redirected redirects', async () => {
    const fastTimeoutClient = createTestClient({ timeoutMs: 120, retry: false })
    await expect(
      fastTimeoutClient.request({ method: 'GET', path: '/v1/test/slow' }),
    ).rejects.toThrow(PaymosError)

    const client = createTestClient({ retry: false })
    await expect(
      client.request({ method: 'GET', path: '/v1/test/redirect' }),
    ).rejects.toThrow(/redirect/i)

    // Reject response.redirected even when a custom fetch returns status 200
    const redirectedClient = createTestClient({
      retry: false,
      fetch: async () => {
        const res = new Response('{"ok":true}', { status: 200 })
        Object.defineProperty(res, 'redirected', { value: true })
        return res
      },
    })
    await expect(
      redirectedClient.request({ method: 'GET', path: '/v1/invoices' }),
    ).rejects.toThrow(/redirect/i)
  })

  it('retries GET on 503, GET on mid-stream disconnect, and POST on 429 per Paymos retry contract', async () => {
    const client = createTestClient({ retry: { maxRetries: 2, baseDelayMs: 5 } })

    transientCounter = 0
    const recovered = await client.request<{ recovered: boolean }>({
      method: 'GET',
      path: '/v1/test/retry-503',
    })
    expect(recovered.recovered).toBe(true)
    expect(transientCounter).toBe(2)

    transientCounter = 0
    const midstream = await client.request<{ recovered_midstream: boolean }>({
      method: 'GET',
      path: '/v1/test/midstream-reset',
    })
    expect(midstream.recovered_midstream).toBe(true)
    expect(transientCounter).toBe(2)

    transientCounter = 0
    const created = await client.request<{ invoice_id: string }>({
      method: 'POST',
      path: '/v1/test/retry-429',
      body: { amount: '10.00' },
    })
    expect(created.invoice_id).toBe('inv_after_429')
    expect(transientCounter).toBe(2)
  })

  it('redacts secrets and bounds oversized detail/title/message in PaymosClient and PaymosApiError', async () => {
    const client = createTestClient({ retry: false })

    const clientInspect = inspect(client)
    const clientJson = JSON.stringify(client)
    for (const secret of [PAYMENT_SECRET, PAYOUT_SECRET, WEBHOOK_SECRET]) {
      expect(clientInspect).not.toContain(secret)
      expect(clientJson).not.toContain(secret)
    }
    expect(clientInspect).toContain('pk_test_***')
    expect(clientInspect).toContain('rk_test_***')
    expect(Object.keys(client)).not.toContain('apiSecret')

    let caught: unknown
    try {
      await client.request({ method: 'GET', path: '/v1/test/secret-leak-error' })
    } catch (error) {
      caught = error
    }

    expect(caught).toBeInstanceOf(PaymosApiError)
    const apiError = caught as PaymosApiError
    const errorInspect = inspect(apiError)
    const errorJson = JSON.stringify(apiError)

    expect(apiError.message).not.toContain(PAYMENT_SECRET)
    expect(apiError.message).not.toContain(WEBHOOK_SECRET)
    expect(apiError.message).not.toContain('sig123')
    expect(apiError.detail).not.toContain(PAYMENT_SECRET)
    expect(apiError.responseBody).not.toContain(PAYMENT_SECRET)
    expect(apiError.headers.get('set-cookie')).toBe('[REDACTED]')
    expect(apiError.headers.get('x-webhook-signature')).toBe('[REDACTED]')
    expect(apiError.headers.get(['x', 'api', 'key'].join('-'))).toBe('[REDACTED]')
    expect(errorInspect).not.toContain(PAYMENT_SECRET)
    expect(errorJson).not.toContain(PAYMENT_SECRET)

    // Oversized RFC 7807 detail/title/message is strictly bounded
    let hugeCaught: unknown
    try {
      await client.request({ method: 'GET', path: '/v1/test/huge-error-detail' })
    } catch (error) {
      hugeCaught = error
    }
    expect(hugeCaught).toBeInstanceOf(PaymosApiError)
    const hugeError = hugeCaught as PaymosApiError
    expect(hugeError.detail.length).toBeLessThanOrEqual(1_040)
    expect(hugeError.title!.length).toBeLessThanOrEqual(1_040)
    expect(hugeError.message.length).toBeLessThanOrEqual(1_040)
  })
})
