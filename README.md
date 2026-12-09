# @paymos/adonisjs

Official **AdonisJS v6** package for **[Paymos](https://paymos.io)** — a custodial crypto payment gateway for merchants.

- **5 accepted crypto assets:** **4 stablecoins** (`USDT`, `USDC`, `USD1`, `DAI`) and **1 gold-backed asset** (`XAUT`).
- **13 mainnet deposit networks:** `TRC20`, `ERC20`, `BEP20`, `POLYGON`, `ARBITRUM`, `OPTIMISM`, `BASE`, `TON`, `AVAX`, `SOL`, `NEAR`, `PLASMA`, `SUI`.
- **11 mainnet withdrawal networks:** `TRC20`, `ERC20`, `BEP20`, `POLYGON`, `ARBITRUM`, `OPTIMISM`, `BASE`, `TON`, `AVAX`, `SOL`, `PLASMA` (`NEAR` and `SUI` are deposit-only).
- **Unified merchant balance per asset:** Maintained in the Paymos double-entry ledger with no reserves, no rolling reserves, and no forced asset conversion.
- **Transparent pricing:** Standard **1.0%** incoming processing fee (`0.3%` on request for eligible high-volume merchants) with configurable `0–100%` pass-through to the payer, and **0%** Paymos withdrawal commission (only the route's disclosed, subsidised network fee applies).
- **Single API origin:** `https://api.paymos.io` for both Sandbox (`pk_test_*` / `rk_test_*`) and Production (`pk_live_*` / `rk_live_*`).

## Highlights

- **Idiomatic AdonisJS v6 ESM Architecture:** Zero runtime dependencies (`@adonisjs/core@^6.0.0` optional peer dependency), clean subpath exports (`.`, `./paymos_provider`, `./middleware`, `./webhooks`, `./configure`), and full `ContainerBindings`, `HttpContext`, and `Request` TypeScript augmentation.
- **One-Command Setup (`node ace add`):** Automatically scaffolds `config/paymos.ts`, registers `@paymos/adonisjs/paymos_provider` in `adonisrc.ts`, and adds environment variables and validations to `.env`, `.env.example`, and `start/env.ts`.
- **Dual-Scope API Client (`PaymosClient`):** Cleanly separates Payment (`pk_*`) credentials for invoices, Payment Channels, and server-calculated refunds from optional Payout (`rk_*`) credentials for unified balances and withdrawals.
- **Hardened Security by Default:** Canonical HMAC-SHA256 signing (`Authorization: HMAC-SHA256 {api_key}:{signature}` + `X-Request-Timestamp`), strict HTTPS anti-SSRF `baseUrl` validation (with loopback-only `allowInsecureHttp` for local mock servers), strict path validation, bounded response reading (`2 MiB` default), per-attempt `AbortController` timeouts with timer cleanup, redirect refusal, and redacted `PaymosApiError` / `[util.inspect.custom]` so secrets never leak in logs or stack traces.
- **Fail-Closed Raw-Body Webhook Middleware (`PaymosWebhookMiddleware`):** Enforces a configurable raw body size cap (`maxBodyBytes`, default `1 MiB`, HTTP `413` on oversized payloads) before verifying `ctx.request.raw()` bytes against `X-Webhook-Signature: t={unix},v1={hex}` using `crypto.timingSafeEqual`, supports dual-`v1` secret rotation during 24-hour key rollovers, enforces a bounded replay window (`300s` default, max `86400s`), rejects non-object JSON payloads, and attaches the typed `PaymosWebhookEvent` to `ctx.paymosWebhookEvent` and `ctx.request.paymosWebhookEvent`.

## Requirements

- Node.js `>= 20.0.0`
- AdonisJS `^6.0.0` (optional peer dependency — required for `PaymosProvider`, `PaymosWebhookMiddleware`, and Ace `configure`; standalone `PaymosClient` and `@paymos/adonisjs/webhooks` have zero runtime dependencies)

## Installation

Install and configure in one step using Ace:

```bash
node ace add @paymos/adonisjs
```

Or install and configure manually:

```bash
npm install @paymos/adonisjs
node ace configure @paymos/adonisjs
```

## Configuration

`node ace configure @paymos/adonisjs` generates `config/paymos.ts`:

```ts
// config/paymos.ts
import env from '#start/env'
import { defineConfig } from '@paymos/adonisjs'

const paymosConfig = defineConfig({
  // Payment scope (pk_test_* for Sandbox, pk_live_* for Production)
  apiKey: env.get('PAYMOS_API_KEY'),
  apiSecret: env.get('PAYMOS_API_SECRET'),

  // Optional Payout scope (rk_test_* or rk_live_*) for GET /v1/balances and /v1/withdrawals
  payoutApiKey: env.get('PAYMOS_PAYOUT_API_KEY'),
  payoutApiSecret: env.get('PAYMOS_PAYOUT_API_SECRET'),

  // Optional webhook signing secret (whsec_*) for PaymosWebhookMiddleware
  webhookSecret: env.get('PAYMOS_WEBHOOK_SECRET'),

  // Single origin for both Sandbox and Production
  baseUrl: env.get('PAYMOS_BASE_URL', 'https://api.paymos.io'),
  timeoutMs: 30_000,
  webhookToleranceSeconds: 300,
})

export default paymosConfig
```

## Usage

### 1. Creating Invoices in an AdonisJS Controller

Resolve the `paymos` singleton from the IoC container (or inject `PaymosClient` directly via `@inject()`):

```ts
// app/controllers/checkout_controller.ts
import type { HttpContext } from '@adonisjs/core/http'
import app from '@adonisjs/core/services/app'
import { PaymosApiError } from '@paymos/adonisjs'

export default class CheckoutController {
  async store({ request, response, logger }: HttpContext) {
    const paymos = await app.container.make('paymos')
    const { orderId, amount, currency } = request.only(['orderId', 'amount', 'currency'])

    try {
      // Fiat-priced invoices (e.g. USD, EUR) automatically omit `network` on the wire
      // so the payer selects asset and network on hosted checkout.
      const invoice = await paymos.createInvoice({
        project_id: process.env.PAYMOS_PROJECT_ID!,
        amount: String(amount),
        currency: String(currency ?? 'USD'),
        external_order_id: String(orderId),
        products: [
          {
            title: 'Pro Plan',
            description: 'One-month access',
            quantity: 1,
            unit_amount: String(amount),
          },
        ],
      })

      return response.created({
        invoice_id: invoice.invoice_id,
        status: invoice.status,
        payment_url: invoice.payment_url,
      })
    } catch (error) {
      if (error instanceof PaymosApiError) {
        logger.error(
          { status: error.status, code: error.code, traceId: error.traceId },
          'Paymos invoice creation failed',
        )
        const isClientError = error.status >= 400 && error.status < 500
        const status = isClientError ? 400 : 502
        const code = isClientError ? 'invalid_request' : 'upstream_error'
        const title = isClientError ? 'Bad Request' : 'Bad Gateway'
        return response
          .status(status)
          .header('content-type', 'application/problem+json; charset=utf-8')
          .header('x-content-type-options', 'nosniff')
          .header('cache-control', 'no-store')
          .json({
            type: `https://paymos.io/docs/errors/codes#${code}`,
            title,
            status,
            detail: 'Unable to create Paymos invoice.',
            code,
          })
      }
      throw error
    }
  }
}
```

### 2. Verifying Webhooks with `PaymosWebhookMiddleware`

Register `PaymosWebhookMiddleware` as a named middleware in `start/kernel.ts`:

```ts
// start/kernel.ts
import router from '@adonisjs/core/services/router'

export const middleware = router.named({
  paymosWebhook: () => import('@paymos/adonisjs/middleware'),
})
```

> **Raw Body & CSRF Notes for AdonisJS v6:**
> - AdonisJS's default `@adonisjs/core/bodyparser_middleware` preserves the exact raw UTF-8 wire payload on `ctx.request.raw()` for `application/json` requests, which `PaymosWebhookMiddleware` reads directly (never falling back to `JSON.stringify(ctx.request.body())`).
> - If `@adonisjs/shield` CSRF protection is enabled in your application, exclude your Paymos webhook path in `config/shield.ts` (`csrf.exceptRoutes: ['/webhooks/paymos']`).

Mount the webhook route in `start/routes.ts`:

```ts
// start/routes.ts
import router from '@adonisjs/core/services/router'
import { middleware } from '#start/kernel'

const PaymosWebhooksController = () => import('#controllers/paymos_webhooks_controller')

router
  .post('/webhooks/paymos', [PaymosWebhooksController, 'handle'])
  .use(middleware.paymosWebhook())
```

Handle the verified, typed webhook event inside your controller:

```ts
// app/controllers/paymos_webhooks_controller.ts
import type { HttpContext } from '@adonisjs/core/http'

export default class PaymosWebhooksController {
  async handle({ paymosWebhookEvent, logger, response }: HttpContext) {
    const event = paymosWebhookEvent!

    logger.info(
      { eventId: event.event_id, eventType: event.event_type },
      'Verified Paymos webhook',
    )

    switch (event.event_type) {
      case 'invoice.paid':
      case 'invoice.paid_over':
        // Deduplicate by event.event_id and fulfill the order
        break
      case 'payment_channel.deposit.confirmed':
        // Credit customer balance idempotently by event.data.id (only on confirmed with is_final: true)
        break
      case 'withdrawal.completed':
        // Reconcile completed payout or invoice refund
        break
    }

    return response.ok({ received: true })
  }
}
```

#### Webhook Security Behavior

- Returns **`413 Payload Too Large`** if the raw body exceeds `maxBodyBytes` (default `1_048_576` bytes / 1 MiB, bounded `256..10_485_760`), checked before HMAC computation and JSON parsing.
- Returns **`401 Unauthorized`** if `webhookSecret` is unset/empty, `X-Webhook-Signature` is missing/duplicated/malformed, the timestamp exceeds `toleranceSeconds`, or no `v1=` signature matches the raw bytes.
- Returns **`400 Bad Request`** if `ctx.request.raw()` is missing/empty, invalid UTF-8, invalid JSON, or a non-object JSON value (`null`, arrays, or primitives).
- Default error responses use RFC 9457 `application/problem+json; charset=utf-8` (`{ type, title, status, detail, code }`) with `X-Content-Type-Options: nosniff` and `Cache-Control: no-store`, masking internal configuration errors (`missing_secret`, `invalid_options`) as `invalid_signature` and never leaking secrets, expected digests, raw exception messages, or internal stack traces.

### 3. Payment Channels, Refunds, Balances & Withdrawals

```ts
const paymos = await app.container.make('paymos')

// Permanent per-customer Payment Channel (idempotent: 201 on create, 200 on replay)
const channel = await paymos.createPaymentChannel({
  project_id: 'prj_01JEXAMPLE',
  external_id: 'customer-42',
})

// Poll the confirmed deposit feed and persist next_cursor
const deposits = await paymos.listPaymentChannelDeposits({
  payment_channel_id: channel.id,
  limit: 100,
})

// Server-calculated invoice refund (full or overpayment)
const refund = await paymos.createRefund({
  invoice_id: 'inv_74BPZFhr9qy9Uz2fbRkdJX',
  mode: 'overpayment',
  external_order_id: 'refund-order-1001',
})

// Payout API (uses configured payoutApiKey / payoutApiSecret rk_* scope)
const balances = await paymos.getBalances()
const withdrawal = await paymos.createWithdrawal({
  destination_address: 'TW7pMBrHnhSbrtgpBsFbLXwPfCiKtxaHhq',
  network: 'TRC20',
  currency: 'USDT',
  amount: '150.00',
  external_order_id: 'payout-2026-001',
})
```

### 4. Standalone Webhook Verification (`@paymos/adonisjs/webhooks`)

```ts
import { verifyWebhookSignature, constructWebhookEvent } from '@paymos/adonisjs/webhooks'

const isValid = verifyWebhookSignature(rawBody, signatureHeader, process.env.PAYMOS_WEBHOOK_SECRET, {
  toleranceSeconds: 300,
})

const event = constructWebhookEvent(rawBody, signatureHeader, process.env.PAYMOS_WEBHOOK_SECRET)
```

## API Reference

### Exports

| Subpath | Description |
|---|---|
| `@paymos/adonisjs` | `defineConfig`, `PaymosClient`, `PaymosProvider`, `PaymosWebhookMiddleware`, `configure`, `stubsRoot`, crypto/signing helpers, webhook helpers, errors, and TypeScript types |
| `@paymos/adonisjs/paymos_provider` | Default export `PaymosProvider` + `ContainerBindings` / `HttpContext` / `Request` module augmentation |
| `@paymos/adonisjs/middleware` | Default export `PaymosWebhookMiddleware` for `router.named(...)` |
| `@paymos/adonisjs/webhooks` | Standalone `verifyWebhookSignature`, `assertValidWebhookSignature`, `constructWebhookEvent`, `parseWebhookPayload`, `parseWebhookSignatureHeader`, `signWebhookPayload`, `buildWebhookSignatureHeader` |
| `@paymos/adonisjs/configure` | AdonisJS Ace `configure(command)` hook |

### `PaymosClient` Methods

- **Payment API (`pk_*` scope):**
  - `createInvoice(input)`, `getInvoice(id)`, `listInvoices(params?)`, `cancelInvoice(id, reason)`, `confirmPayment(id, input)`
  - `createPaymentChannel(input)`, `getPaymentChannel(id)`, `listPaymentChannels(params?)`, `blockPaymentChannel(id)`, `unblockPaymentChannel(id)`
  - `listPaymentChannelDeposits(params?)`, `getPaymentChannelDeposit(id)`
  - `createRefund(input)`, `getRefund(id)`, `listRefunds(params?)`
- **Payout API (`rk_*` scope):**
  - `getBalances()`
  - `createWithdrawal(input)`, `getWithdrawal(id)`, `listWithdrawals(params?)`, `cancelWithdrawal(id, reason)`
- **System & Webhook Utilities:**
  - `getTime()`, `verifyWebhook(rawBody, header, opts?)`, `assertWebhookSignature(rawBody, header, opts?)`, `constructWebhookEvent(rawBody, header, opts?)`, `request(options)`

## Documentation, Pricing & Video Walkthroughs

- **Website:** [paymos.io](https://paymos.io)
- **Overview Docs:** [paymos.io/docs/overview](https://paymos.io/docs/overview)
- **Server SDKs & API Docs:** [paymos.io/docs/server-sdks](https://paymos.io/docs/server-sdks)
- **Webhooks Docs:** [paymos.io/docs/webhooks](https://paymos.io/docs/webhooks)
- **Pricing:** [paymos.io/pricing](https://paymos.io/pricing)
- **YouTube Walkthroughs ([`@paymos_io`](https://www.youtube.com/@paymos_io)):**
  - [Paymos Product & Integration Walkthrough](https://www.youtube.com/watch?v=SU3B0VGn7ng)
  - [API Quickstart — Sandbox to Signed HMAC Webhooks](https://www.youtube.com/watch?v=aHQfHszuRBo)
  - [Invoices vs Payment Channels](https://www.youtube.com/watch?v=surOI3UMCUg)
  - [Team Roles, Whitelists & Mass Payouts](https://www.youtube.com/watch?v=WoKXBUZLeFI)
- **Source Repository:** [github.com/Paymos-labs/adonisjs-paymos](https://github.com/Paymos-labs/adonisjs-paymos)
- **Support:** [support@paymos.io](mailto:support@paymos.io)

## License

MIT — Copyright (c) 2026 Paymos Labs. See [LICENSE](LICENSE).
