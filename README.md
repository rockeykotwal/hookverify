# hookverify

[![npm](https://img.shields.io/npm/v/@rockeykotwal/hookverify)](https://www.npmjs.com/package/@rockeykotwal/hookverify)
[![CI](https://github.com/rockeykotwal/hookverify/actions/workflows/ci.yml/badge.svg)](https://github.com/rockeykotwal/hookverify/actions/workflows/ci.yml)
[![Smoke test: 8 platforms](https://github.com/rockeykotwal/hookverify/actions/workflows/smoke.yml/badge.svg)](https://github.com/rockeykotwal/hookverify/actions/workflows/smoke.yml)
[![Node.js](https://img.shields.io/node/v/@rockeykotwal/hookverify)](https://www.npmjs.com/package/@rockeykotwal/hookverify)
[![License: MIT](https://img.shields.io/github/license/rockeykotwal/hookverify)](LICENSE)

Webhook signature verification for Node.js with one API for every provider, powered by Rust.

```js
const { verify } = require('@rockeykotwal/hookverify')

verify('stripe', { rawBody, headers: req.headers, secret: process.env.STRIPE_WEBHOOK_SECRET })
```

- **One API** for Stripe, GitHub, Razorpay, Shopify, Slack and Standard Webhooks (Svix, Clerk, Resend and others)
- **Any other HMAC provider** through a custom scheme, with no new code
- **Correct by default:** constant-time comparison, raw-body checks, replay protection, secret rotation, case-insensitive headers
- **Typed errors** with stable codes (`BAD_SIGNATURE`, `TIMESTAMP_EXPIRED`, …)
- **No Rust needed:** prebuilt binaries for Linux (glibc and musl), macOS and Windows, x64 and arm64

> Early release (0.x): the API may change before 1.0.

## Who should use hookverify

- **Apps that receive webhooks from more than one provider.** For example, payments from Stripe or Razorpay, orders from Shopify and alerts from Slack or GitHub: one call and one set of error codes instead of a different SDK method or hand-written check for each.
- **Teams that write verification by hand.** Webhook checks are easy to get subtly wrong. hookverify handles the mistakes listed below, with tests behind each one.
- **Platforms where users connect their own webhooks.** Integration tools, webhook relays, internal API gateways and no-code platforms can't know every provider in advance. A custom scheme describes any HMAC-based provider as configuration.
- **Teams that don't want a full SDK just to check a signature.**
- **Rust services** (axum, actix and others): the same core is a plain Rust crate.

### When something else is a better fit

- **You only use one provider and already depend on its SDK:** its built-in check (such as Stripe's `constructEvent`) works fine.
- **You run on Cloudflare Workers or Vercel Edge:** native addons can't load there. See [Runtime support](#runtime-support).
- **The provider uses public-key signatures** (Discord, PayPal): see [Limitations](#limitations).
- **You need raw speed:** hookverify isn't faster than Node's built-in `crypto`. See [Performance](#performance).

## Before and after

A correct hand-written Stripe check, with secret rotation, constant-time comparison and replay protection:

```js
const crypto = require('node:crypto')

function verifyStripe(rawBody, header, secret, toleranceSeconds = 300) {
  if (typeof header !== 'string') throw new Error('Missing Stripe-Signature header')

  let timestamp
  const signatures = []
  for (const part of header.split(',')) {
    const [key, value] = part.trim().split('=')
    if (key === 't') timestamp = value
    else if (key === 'v1') signatures.push(value)
  }
  if (!timestamp || signatures.length === 0) throw new Error('Malformed Stripe-Signature header')

  const expected = crypto.createHmac('sha256', secret).update(`${timestamp}.`).update(rawBody).digest()

  // Stripe sends several v1 signatures while you rotate secrets
  const matches = signatures.some((signature) => {
    const received = Buffer.from(signature, 'hex')
    return received.length === expected.length && crypto.timingSafeEqual(received, expected)
  })
  if (!matches) throw new Error('Signature does not match')

  // Replay protection, in both directions
  const age = Math.abs(Math.floor(Date.now() / 1000) - Number(timestamp))
  if (!(age <= toleranceSeconds)) throw new Error('Timestamp outside the tolerance')
}
```

Then a different version for GitHub (`sha256=` prefix, no timestamp), Shopify (base64), Slack (`v0:{ts}:{body}`, timestamp in a separate header), Standard Webhooks (`whsec_` base64 key, space-separated signatures)…

With hookverify, every provider is the same line, with typed errors:

```js
verify('stripe', { rawBody, headers: req.headers, secret })
```

## Why hookverify

### Secure defaults that hand-written code often misses

| Common mistake | What hookverify does |
| --- | --- |
| Comparing signatures with `===`, which can leak through timing | Always compares in constant time |
| Verifying `JSON.stringify(req.body)` instead of the bytes received | Requires the raw body; a parsed object throws a `TypeError` that explains why |
| Accepting old webhooks again (replay attacks) | Checks the signed timestamp (default window 300 s), in the past and the future |
| Believing you have replay protection on a provider that has none | `toleranceSeconds` on GitHub, Razorpay or Shopify throws `UNSUPPORTED_OPTION` instead of being silently ignored |
| Failing during secret rotation, when Stripe sends two signatures | Accepts the webhook if any `v1` signature matches |
| Looking up `Stripe-Signature` when Node gives `stripe-signature` | Header names are case-insensitive; Node's `req.headers` and Fetch API `Headers` both work |
| Huge or odd timestamps causing overflow bugs | Overflow-safe time maths, with tests at the extremes |

### Any provider, as configuration

GitHub, Razorpay, Shopify and Slack aren't separate code paths: each is a few lines of configuration of the same scheme engine that custom providers use. A test rebuilds Slack as a custom scheme and gets the same result as the built-in preset. Any provider that signs with HMAC-SHA256 or SHA-512 works today, with no new release needed.

### Errors you can act on

Every failure has a stable `code` (`BAD_SIGNATURE`, `TIMESTAMP_EXPIRED`, …) and a readable message. `isValid()` returns `false` for a forged or stale webhook but still throws for configuration mistakes, such as a typo in the provider name, so they never hide behind a `false`.

### Guarantees from Rust

- **Nothing is forgotten:** every error code and provider is handled in an exhaustive `match`. Adding one fails the build until every place handles it.
- **No null crashes:** a missing header is an `Option` the compiler makes us handle, not an `undefined` at runtime.
- **No accidental copies:** the signed payload (for example timestamp, `.` and body) is passed as borrowed parts, so a large body is never copied, and the compiler checks every borrow is valid.
- **Memory safety** while parsing untrusted headers, with no garbage collector involved.

### Built to be trusted

- Tested against real signatures from GitHub's docs and from `openssl`, through the public API in Rust and through the built package in Node.
- CI on Linux, macOS and Windows with Node 20 and 22. Each release builds binaries for 8 platforms automatically.
- Benchmarks are published with the cases where hookverify loses.
- The core is a pure Rust crate, separate from the Node bindings, so it can serve other languages later without a rewrite.

## Install

```sh
npm install @rockeykotwal/hookverify
```

## Quick start

Signatures are computed over the **exact bytes** the provider sent, so you need the raw body, not parsed JSON.

**Express**

```js
const express = require('express')
const { verify, WebhookVerificationError } = require('@rockeykotwal/hookverify')

const app = express()

app.post('/webhooks/stripe', express.raw({ type: 'application/json' }), (req, res) => {
  try {
    verify('stripe', {
      rawBody: req.body, // a Buffer, thanks to express.raw()
      headers: req.headers,
      secret: process.env.STRIPE_WEBHOOK_SECRET,
    })
  } catch (err) {
    if (err instanceof WebhookVerificationError) {
      return res.status(400).send(err.code)
    }
    throw err
  }

  const event = JSON.parse(req.body)
  // … handle the event
  res.sendStatus(200)
})
```

**Fastify**

```js
fastify.addContentTypeParser('application/json', { parseAs: 'buffer' }, (_req, body, done) =>
  done(null, body),
)

fastify.post('/webhooks/github', (req, reply) => {
  verify('github', { rawBody: req.body, headers: req.headers, secret: process.env.GITHUB_WEBHOOK_SECRET })
  // …
})
```

**Next.js route handler**

```js
export const runtime = 'nodejs' // native addons don't run on the Edge runtime

export async function POST(req) {
  const rawBody = Buffer.from(await req.arrayBuffer())
  verify('shopify', { rawBody, headers: req.headers, secret: process.env.SHOPIFY_SECRET })
  // …
}
```

`headers` accepts Node's `req.headers` or a Fetch API `Headers` object.

## Providers

| Provider | Name | Headers used | Replay protection |
| --- | --- | --- | --- |
| GitHub | `'github'` | `X-Hub-Signature-256` | No (GitHub doesn't sign a timestamp) |
| Razorpay | `'razorpay'` | `X-Razorpay-Signature` | No |
| Shopify | `'shopify'` | `X-Shopify-Hmac-Sha256` | No |
| Stripe | `'stripe'` | `Stripe-Signature` | Yes |
| Slack | `'slack'` | `X-Slack-Signature`, `X-Slack-Request-Timestamp` | Yes |
| Standard Webhooks (Svix, Clerk, Resend, …) | `'standard-webhooks'` | `webhook-id`, `webhook-timestamp`, `webhook-signature` | Yes |

For providers without a signed timestamp, protect against replays by de-duplicating on their delivery ID header (`X-GitHub-Delivery`, `X-Razorpay-Event-Id`, `X-Shopify-Webhook-Id`).

Some well-known providers can't be supported yet, such as Discord, PayPal, Twilio and HubSpot. See [Limitations](#limitations).

## Custom providers

Describe how the provider signs, and hookverify does the rest:

```js
verify(
  {
    signatureHeader: 'x-acme-signature',
    payload: '{ts}.{body}', // what was signed: {body}, {ts}, {id}
    prefix: 'sha256=',      // text before the signature, if any
    algorithm: 'sha256',    // or 'sha512'
    encoding: 'hex',        // or 'base64'
    timestampHeader: 'x-acme-timestamp', // enables replay protection
  },
  { rawBody, headers: req.headers, secret },
)
```

Only `signatureHeader` is required. The defaults are `payload: '{body}'`, `sha256` and `hex`.

A `timestampHeader` must appear as `{ts}` in `payload` (and an `idHeader` as `{id}`), otherwise `verify` throws `INVALID_SCHEME`. A timestamp that isn't signed could be changed by anyone, so it would give no replay protection.

## API

### `verify(provider, options)`

Returns `true`, or throws a `WebhookVerificationError`.

| Option | Type | |
| --- | --- | --- |
| `rawBody` | `Buffer \| Uint8Array \| string` | The exact body received. Not `JSON.stringify(req.body)`. |
| `headers` | `object \| Headers` | The request headers. |
| `secret` | `string` | The webhook signing secret. |
| `toleranceSeconds` | `number` | Replay window for timestamped providers. Default `300`. Throws `UNSUPPORTED_OPTION` for providers without a timestamp, so you never think you're protected when you aren't. |
| `now` | `number` | Override "now" in Unix seconds, for tests. |

### `isValid(provider, options)`

Returns `false` instead of throwing when the webhook isn't authentic. Configuration mistakes still throw.

### Errors

`WebhookVerificationError` has a `code`:

| Code | Meaning |
| --- | --- |
| `MISSING_HEADER` | A required header isn't there |
| `MALFORMED_HEADER` | The header isn't in the provider's format |
| `BAD_SIGNATURE` | The signature doesn't match: wrong secret, or the body was changed |
| `TIMESTAMP_EXPIRED` | The signed timestamp is outside `toleranceSeconds` (possible replay) |
| `UNSUPPORTED_OPTION` | An option that doesn't apply to this provider |
| `UNKNOWN_PROVIDER` | The provider name isn't recognised |
| `INVALID_SCHEME` | The custom scheme is invalid (e.g. unknown placeholder) |
| `INVALID_SECRET` | The secret isn't in the expected format (e.g. Standard Webhooks `whsec_…`) |

Invalid arguments, such as a parsed object as `rawBody`, throw a `TypeError`.

## Runtime support

| Runtime | Supported |
| --- | --- |
| Node.js 20, 22 and 24 on Linux (glibc and Alpine/musl), macOS, Windows, x64 and arm64 | ✅ |
| AWS Lambda, Vercel and Netlify functions (Node.js runtime) | ✅ |
| Bun, Deno | Best effort, through their Node-API support |
| Cloudflare Workers, Vercel Edge | ❌ Native addons can't load there |

## Performance

What hookverify costs your server, in short:

- **About 2 µs per webhook** with a typical 1 KB body
- **Within about 4%** of a hand-written Node `crypto` check on a busy server
- **No errors and flat memory** under sustained load at 500 concurrent connections
- **About 0.5 MB installed**, with no runtime dependencies

Measured on an Apple M1 Pro with Node 22. Scripts are in [`node/benchmark`](node/benchmark) and [`benches`](benches).

**A Fastify webhook endpoint under load (1 KB body, one process, 500 connections)**

| Verifier | req/s | p99 | Errors |
| --- | --- | --- | --- |
| None (baseline) | 70,403 | 8 ms | 0 |
| Hand-written node:crypto | 52,790 | 10 ms | 0 |
| hookverify | 50,570 | 11 ms | 0 |

**Per call, by body size (GitHub scheme)**

| Body | hookverify | Hand-written node:crypto |
| --- | --- | --- |
| 1 KB | 512k ops/s (p50 1.9 µs) | 536k ops/s (p50 1.8 µs) |
| 10 KB | 161k ops/s | 178k ops/s |
| 100 KB | 21k ops/s | 23k ops/s |
| 1 MB | 2.1k ops/s | 2.3k ops/s |

**Install size** (unpacked, without each package's own dependencies)

| Package | Size |
| --- | --- |
| hookverify (JS + one platform binary) | ~0.5 MB, no runtime dependencies |
| `stripe` | 17.9 MB |
| `@shopify/shopify-api` | 18.6 MB |
| `svix` | 1.7 MB |
| `razorpay` | 0.3 MB |
| `@octokit/webhooks` | 0.2 MB |

So checking a Stripe or Shopify signature no longer means installing their full SDK. The Razorpay and GitHub packages are smaller than hookverify, though.

To reproduce:

```sh
cargo bench                      # Rust core alone
cd node && npm run build
npm run bench                    # hookverify vs node:crypto
npm run load                     # Fastify load test (DURATION=60 for longer runs)
```

## Using it from Rust

The core is a plain Rust crate. It isn't on crates.io yet, so add it from GitHub, pinned to a release tag:

```toml
[dependencies]
hookverify = { git = "https://github.com/rockeykotwal/hookverify", tag = "v0.1.2" }
```

```rust
use hookverify::{Headers, Provider, VerifyOptions, verify};

let headers = Headers::from_iter([("Stripe-Signature", signature_header)]);
verify(&Provider::Stripe, body, &headers, secret, &VerifyOptions::default())?;
```

## Troubleshooting

**`BAD_SIGNATURE` for webhooks that should be valid**

Almost always, the body isn't the exact bytes the provider sent. A JSON body parser ran first, and the body was re-serialized. Make sure `rawBody` is the raw `Buffer`:

- Express: `express.raw({ type: 'application/json' })` on the webhook route, registered before any `express.json()` that would handle it
- Fastify: a `parseAs: 'buffer'` content-type parser (see [Quick start](#quick-start))
- Next.js: `Buffer.from(await req.arrayBuffer())`, not `await req.json()`

Also check you're using the **webhook signing secret**, not an API key. For Stripe it starts with `whsec_`, and each endpoint (and the Stripe CLI) has its own.

**`TIMESTAMP_EXPIRED` for fresh webhooks**

The server's clock is probably off. Check it's synced (NTP). When replaying old events on purpose in tests, pass `now` or a larger `toleranceSeconds`.

**`Cannot find module '@rockeykotwal/hookverify-linux-x64-gnu'`** (or another platform)

hookverify installs the binary for the machine that runs `npm install`. This error means `node_modules` was installed on one platform and used on another:

- **Docker:** run `npm ci` inside the image, and add `node_modules` to `.dockerignore`
- **Building on a Mac for Linux (e.g. a Lambda zip):** build in CI or Docker, or install with `npm install --os=linux --cpu=x64` (or `--cpu=arm64`)
- **Lockfile made on another OS:** if it persists, delete `node_modules` and `package-lock.json` and reinstall

**`TypeError: hookverify: rawBody must be the raw request body…`**

A parsed object was passed as `rawBody`. See the first item above.

## Limitations

- **Not faster than Node's built-in `crypto`.** Node's HMAC already runs in native code (OpenSSL), so hookverify is a few percent slower, not faster. On large bodies, OpenSSL's SHA-256 is about 10% faster than the pure-Rust one, and on small bodies about 1 µs goes to crossing from JavaScript into Rust. Choose hookverify for one API, correct defaults and custom providers, not for speed.
- **No Cloudflare Workers or Vercel Edge.** These runtimes can't load native addons. Bun and Deno are best effort, through their Node-API support.
- **Shared-secret HMAC only.** Providers that sign with public keys can't be verified: Discord (Ed25519) and PayPal (certificates).
- **Only the body, a timestamp and an ID can be signed.** Providers that also sign the request URL or method, such as Twilio and HubSpot (v3), don't fit a scheme yet.
- **No replay protection where the provider signs no timestamp** (GitHub, Razorpay, Shopify). That's the provider's design; de-duplicate on their delivery ID header instead.
- **Pre-release (0.x).** The API may still change before 1.0.

## Development

```sh
cargo test --workspace           # Rust unit, integration and doc tests
cd node && npm install && npm run build && npm test
```

Pushing a tag such as `v0.1.0` builds binaries for every platform and publishes to npm (see `.github/workflows/release.yml`).

## License

MIT © Rockey Kotwal
