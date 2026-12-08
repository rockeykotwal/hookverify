# hookverify

Webhook signature verification for Node.js with one API for every provider, powered by Rust.

```js
const { verify } = require('hookverify')

verify('stripe', { rawBody, headers: req.headers, secret: process.env.STRIPE_WEBHOOK_SECRET })
```

- **One API** for Stripe, GitHub, Razorpay, Shopify, Slack and Standard Webhooks (Svix, Clerk, Resend and others)
- **Any other HMAC provider** through a custom scheme, with no new code
- **Correct by default:** constant-time comparison, raw-body checks, replay protection, secret rotation, case-insensitive headers
- **Typed errors** with stable codes (`BAD_SIGNATURE`, `TIMESTAMP_EXPIRED`, …)
- **No Rust needed:** prebuilt binaries for Linux (glibc and musl), macOS and Windows, x64 and arm64

> 🚧 Pre-release. Not published to npm yet.

## Install

```sh
npm install hookverify
```

## Quick start

Signatures are computed over the **exact bytes** the provider sent, so you need the raw body, not parsed JSON.

**Express**

```js
const express = require('express')
const { verify, WebhookVerificationError } = require('hookverify')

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

**Not supported:** providers that don't use a shared-secret HMAC over the body, such as Discord (Ed25519), PayPal (certificates), Twilio and HubSpot v3 (they sign the request URL).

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
| Node.js 18+ on Linux (glibc and Alpine/musl), macOS, Windows, x64 and arm64 | ✅ |
| AWS Lambda, Vercel and Netlify functions (Node.js runtime) | ✅ |
| Bun, Deno | Best effort, through their Node-API support |
| Cloudflare Workers, Vercel Edge | ❌ Native addons can't load there |

## Benchmarks

Measured on an Apple M1 Pro with Node 22. Scripts are in [`node/benchmark`](node/benchmark) and [`benches`](benches).

**Per call: hookverify vs a correct hand-written Node `crypto` verifier (GitHub scheme)**

| Body | hookverify | node:crypto |
| --- | --- | --- |
| 1 KB | 512k ops/s (p50 1.9 µs) | 536k ops/s (p50 1.8 µs) |
| 10 KB | 161k ops/s | 178k ops/s |
| 100 KB | 21k ops/s | 23k ops/s |
| 1 MB | 2.1k ops/s | 2.3k ops/s |

**A Fastify webhook endpoint under load (1 KB body, one process, 500 connections)**

| Verifier | req/s | p99 | Errors |
| --- | --- | --- | --- |
| None (baseline) | 70,403 | 8 ms | 0 |
| node:crypto | 52,790 | 10 ms | 0 |
| hookverify | 50,570 | 11 ms | 0 |

**Honest summary:** hookverify is **not faster** than Node's built-in `crypto`, which is already native code (OpenSSL). It's within a few percent. On large bodies, OpenSSL's SHA-256 is about 10% faster than the pure-Rust implementation. On small bodies, about 1 µs goes to crossing from JavaScript into Rust. The reasons to use hookverify are one API, correct defaults and custom providers, not raw speed. Memory stayed flat under sustained load, and no request failed.

To reproduce:

```sh
cargo bench                      # Rust core alone
cd node && npm run build
npm run bench                    # hookverify vs node:crypto
npm run load                     # Fastify load test (DURATION=60 for longer runs)
```

## Using it from Rust

The core is a plain Rust crate:

```rust
use hookverify::{Headers, Provider, VerifyOptions, verify};

let headers = Headers::from_iter([("Stripe-Signature", signature_header)]);
verify(&Provider::Stripe, body, &headers, secret, &VerifyOptions::default())?;
```

## Development

```sh
cargo test --workspace           # Rust unit, integration and doc tests
cd node && npm install && npm run build && npm test
```

Pushing a tag such as `v0.1.0` builds binaries for every platform and publishes to npm (see `.github/workflows/release.yml`).

## License

MIT © Rockey Kotwal
