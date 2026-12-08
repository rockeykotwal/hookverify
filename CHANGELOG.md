# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses
[Semantic Versioning](https://semver.org/).

## [Unreleased]

## [0.1.1] - 2026-12-08

First release on npm, as `@rockeykotwal/hookverify`. Version 0.1.0 was tagged, but npm rejected the unscoped name `hookverify` as too similar to an existing package, so it was never installable.

### Added

- `verify(provider, options)` and `isValid(provider, options)` for Node.js, with a typed `WebhookVerificationError` and stable error codes.
- Built-in providers: GitHub, Razorpay, Shopify, Stripe (including secret rotation), Slack and Standard Webhooks.
- Custom schemes for any HMAC-SHA256/SHA-512 provider: header, prefix, payload template, hex or base64, optional timestamp and ID headers.
- Replay protection (`toleranceSeconds`, default 300) for providers that sign a timestamp; `UNSUPPORTED_OPTION` for those that don't.
- Case-insensitive headers; accepts Node's `req.headers` or a Fetch API `Headers` object.
- Rust crate with the same features (`hookverify::verify`).
- CI on Linux, macOS and Windows; tag-triggered release workflow with prebuilt binaries for 8 targets.
- Benchmarks (criterion, tinybench) and a Fastify load test, with results in the README.
