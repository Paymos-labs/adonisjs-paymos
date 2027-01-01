# Changelog

All notable changes to `@paymos/adonisjs` will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [1.0.4] - 2027-01-01

- fix(plugins): enable npm OIDC trusted publishing across 28 npm packages [release:patch]
- ci(plugins): add npm OIDC publish workflows for 28 live npm packages

## [1.0.3] - 2026-12-31

- fix(ecosystem): fix lockfile-less CI workflows, dynamic SemVer assertions, and canonical contract SHA-256 across 25 Tier-2 mirrors

## [1.0.2] - 2026-12-30

- fix(plugins,sdks): harden webhook env parity, retry storms, SSRF, redirects & release scripts (Waves 3-10)

## [1.0.1] - 2026-12-09

### Security & Changed

- **RFC 9457 Problem Details for `PaymosWebhookMiddleware`**: Converted all default HTTP error responses to canonical RFC 9457 `ProblemDetails` (`Content-Type: application/problem+json; charset=utf-8`, `X-Content-Type-Options: nosniff`, `Cache-Control: no-store`) with `{ type, title, status, detail, code }` linking to `https://paymos.io/docs/errors/codes#<code>` and removed the legacy `{ error: { code, message } }` response envelope.
- **Zero exception-message or config-state leaks**: Replaced all dynamic error strings in default webhook HTTP responses with static allowlisted descriptions, masked internal configuration/verification failure codes (`missing_secret`, `invalid_options`, `invalid_body`, `signature_mismatch`) to generic `401 invalid_signature` (`"Webhook signature verification failed."`) in default HTTP responses while preserving accurate `PaymosWebhookMiddlewareErrorContext` codes for custom `onError` callbacks, and hardened unknown runtime error code handling.
- Updated `README.md` controller error-handling example to log upstream `PaymosApiError` details server-side and return RFC 9457 `application/problem+json` with a static safe `detail`.
- Updated `PAYMOS_USER_AGENT` to `paymos-adonisjs/1.0.1`.

## [1.0.0] - 2026-12-08

### Added

- Official AdonisJS v6 ESM package (`@paymos/adonisjs`) with zero runtime dependencies and optional `@adonisjs/core@^6.0.0` peer dependency.
- `defineConfig()` with strict HTTPS anti-SSRF validation (loopback-only `allowInsecureHttp`), dual Payment (`pk_*`) + Payout (`rk_*`) scope validation, bounded `timeoutMs`, `maxResponseBytes`, and `webhookToleranceSeconds`, plus redacted `util.inspect()` / `toJSON()`.
- `PaymosProvider` (`@paymos/adonisjs/paymos_provider`) binding singleton `'paymos'` and `PaymosClient` into the AdonisJS IoC container with full `ContainerBindings`, `HttpContext`, and `Request` TypeScript module augmentation.
- `configure()` (`@paymos/adonisjs/configure`) and `stubs/config/paymos.stub` for `node ace add @paymos/adonisjs` / `node ace configure @paymos/adonisjs`.
- Full canonical `PaymosClient` covering Invoices, Payment Channels, Payment Channel Deposits, Refunds, Balances, Withdrawals, and Server Time with HMAC-SHA256 signing, strict path validation, bounded streaming response reader, per-attempt `AbortController` timeouts with deterministic timer cleanup, redirect refusal, contract-compliant retries, and secret-redacted `PaymosApiError`.
- Fail-closed `PaymosWebhookMiddleware` (`@paymos/adonisjs/middleware`) and standalone webhook verification utilities (`@paymos/adonisjs/webhooks`) supporting configurable `maxBodyBytes` (default `1 MiB`) with HTTP `413` payload-size protection before HMAC verification and JSON parsing, dual-`v1` secret rotation, `crypto.timingSafeEqual`, bounded replay windows, raw-body `ctx.request.raw()` verification, and strict JSON object validation.
