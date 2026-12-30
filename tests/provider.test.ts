import { Config } from '@adonisjs/core/config'
import { Container } from '@adonisjs/core/container'
import type { HttpContext } from '@adonisjs/core/http'
import type { ApplicationService } from '@adonisjs/core/types'
import { describe, expect, it, vi } from 'vitest'
import {
  PaymosClient,
  PaymosWebhookMiddleware,
  buildWebhookSignatureHeader,
  defineConfig,
} from '../index.js'
import PaymosProvider from '../providers/paymos_provider.js'

describe('PaymosProvider IoC container integration', () => {
  it('registers singleton paymos and PaymosClient bindings using defineConfig', async () => {
    const container = new Container()
    const config = new Config({
      paymos: defineConfig({
        apiKey: 'pk_test_provider_key',
        apiSecret: 'sk_test_provider_secret',
        payoutApiKey: 'rk_test_provider_payout',
        payoutApiSecret: 'sk_test_provider_payout_secret',
        webhookSecret: 'whsec_provider_webhook',
        webhookToleranceSeconds: 180,
      }),
    })

    const fakeApp = { container, config } as unknown as ApplicationService
    const provider = new PaymosProvider(fakeApp)
    provider.register()

    const first = await container.make('paymos')
    const second = await container.make('paymos')
    const byClass = await container.make(PaymosClient)

    expect(first).toBeInstanceOf(PaymosClient)
    expect(first).toBe(second)
    expect(byClass).toBe(first)
    expect(first.baseUrl).toBe('https://api.paymos.io')
    expect(first.hasPayoutCredentials).toBe(true)
    expect(first.hasWebhookSecret).toBe(true)
    expect(first.webhookToleranceSeconds).toBe(180)
  })

  it('wires PaymosProvider seamlessly with PaymosWebhookMiddleware via containerResolver', async () => {
    const container = new Container()
    const webhookSecret = 'whsec_provider_e2e_secret'
    const config = new Config({
      paymos: defineConfig({
        apiKey: 'pk_test_provider_e2e',
        apiSecret: 'sk_test_provider_e2e',
        webhookSecret,
      }),
    })

    const provider = new PaymosProvider({ container, config } as unknown as ApplicationService)
    provider.register()

    const now = 1700000000
    const rawBody = JSON.stringify({
      event_id: 'evt_provider_1',
      event_type: 'invoice.paid',
      version: 1,
      occurred_at: now,
      data: { invoice_id: 'inv_provider_1', is_test: true },
    })
    const header = buildWebhookSignatureHeader({
      secret: webhookSecret,
      timestamp: now,
      rawBody,
    })

    const ctx = {
      request: {
        raw: () => rawBody,
        headers: () => ({ 'x-webhook-signature': header }),
        header: (k: string) => (k.toLowerCase() === 'x-webhook-signature' ? header : undefined),
      },
      response: {
        status: () => ({ json: vi.fn(), send: vi.fn() }),
      },
      containerResolver: container.createResolver(),
    } as unknown as HttpContext

    const next = vi.fn().mockResolvedValue(undefined)
    const middleware = new PaymosWebhookMiddleware()
    expect(middleware.handle.length).toBe(2)

    await middleware.handle(ctx, next, { nowSeconds: now })

    expect(next).toHaveBeenCalledTimes(1)
    expect(ctx.paymosWebhookEvent?.event_id).toBe('evt_provider_1')
  })

  it('invokes PaymosWebhookMiddleware via real @adonisjs/core ContainerResolver.call(mw, "handle", [ctx, next])', async () => {
    const container = new Container()
    const webhookSecret = 'whsec_container_call_secret'
    const config = new Config({
      paymos: defineConfig({
        apiKey: 'pk_test_container_call',
        apiSecret: 'sk_test_container_call',
        webhookSecret,
      }),
    })

    const provider = new PaymosProvider({ container, config } as unknown as ApplicationService)
    provider.register()

    const now = Math.floor(Date.now() / 1000)
    const rawBody = JSON.stringify({
      event_id: 'evt_resolver_call_1',
      event_type: 'invoice.paid',
      version: 1,
      occurred_at: now,
      data: { invoice_id: 'inv_resolver_1', is_test: true },
    })
    const header = buildWebhookSignatureHeader({
      secret: webhookSecret,
      timestamp: now,
      rawBody,
    })

    const resolver = container.createResolver()
    const ctx = {
      request: {
        raw: () => rawBody,
        headers: () => ({ 'x-webhook-signature': header }),
        header: (k: string) => (k.toLowerCase() === 'x-webhook-signature' ? header : undefined),
      },
      response: {
        status: () => ({ json: vi.fn(), send: vi.fn() }),
      },
      containerResolver: resolver,
    } as unknown as HttpContext

    const next = vi.fn().mockResolvedValue('handled')
    const mw = await resolver.make(PaymosWebhookMiddleware)
    expect(mw.handle.length).toBe(2)

    const result = await resolver.call(mw, 'handle', [ctx, next])
    expect(result).toBe('handled')
    expect(next).toHaveBeenCalledTimes(1)
    expect(ctx.paymosWebhookEvent?.event_id).toBe('evt_resolver_call_1')
  })
})
