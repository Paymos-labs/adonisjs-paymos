# Changelog

All notable changes to `@paymos/adonisjs` will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [1.0.0] - 2026-12-08

### Added

- Official AdonisJS v6 ESM package (`@paymos/adonisjs`) with zero runtime dependencies and optional `@adonisjs/core@^6.0.0` peer dependency.
- `defineConfig()` with strict HTTPS anti-SSRF validation (loopback-only `allowInsecureHttp`), dual Payment (`pk_*`) + Payout (`rk_*`) scope validation, bounded `timeoutMs`, `maxResponseBytes`, and `webhookToleranceSeconds`, plus redacted `util.inspect()` / `toJSON()`.
- `PaymosProvider` (`@paymos/adonisjs/paymos_provider`) binding singleton `'paymos'` and `PaymosClient` into the AdonisJS IoC container with full `ContainerBindings`, `HttpContext`, and `Request` TypeScript module augmentation.
- `configure()` (`@paymos/adonisjs/configure`) and `stubs/config/paymos.stub` for `node ace add @paymos/adonisjs` / `node ace configure @paymos/adonisjs`.
- Full canonical `PaymosClient` covering Invoices, Payment Channels, Payment Channel Deposits, Refunds, Balances, Withdrawals, and Server Time with HMAC-SHA256 signing, strict path validation, bounded streaming response reader, per-attempt `AbortController` timeouts with deterministic timer cleanup, redirect refusal, contract-compliant retries, and secret-redacted `PaymosApiError`.
- Fail-closed `PaymosWebhookMiddleware` (`@paymos/adonisjs/middleware`) and standalone webhook verification utilities (`@paymos/adonisjs/webhooks`) supporting configurable `maxBodyBytes` (default `1 MiB`) with HTTP `413` payload-size protection before HMAC verification and JSON parsing, dual-`v1` secret rotation, `crypto.timingSafeEqual`, bounded replay windows, raw-body `ctx.request.raw()` verification, and strict JSON object validation.
