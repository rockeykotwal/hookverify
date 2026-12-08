// Compile-only test: `npm run typecheck`. Fails if index.d.ts is wrong.
import { isValid, verify, WebhookVerificationError, type CustomScheme, type VerifyErrorCode } from '..'

declare const req: { body: Buffer; headers: Record<string, string | string[] | undefined> }

const ok: true = verify('stripe', { rawBody: req.body, headers: req.headers, secret: 's', toleranceSeconds: 300 })
const valid: boolean = isValid('github', { rawBody: 'raw', headers: new Headers(), secret: 's' })

const scheme: CustomScheme = { signatureHeader: 'x-sig', payload: '{ts}.{body}', algorithm: 'sha512', encoding: 'base64', timestampHeader: 'x-ts' }
verify(scheme, { rawBody: new Uint8Array(), headers: {}, secret: 's' })

try {
  verify('shopify', { rawBody: req.body, headers: req.headers, secret: 's' })
} catch (err) {
  if (err instanceof WebhookVerificationError) {
    const code: VerifyErrorCode = err.code
    void code
  }
}

// @ts-expect-error unknown provider names are rejected at compile time
verify('paypal', { rawBody: '', headers: {}, secret: 's' })
// @ts-expect-error algorithm must be sha256 or sha512
const badScheme: CustomScheme = { signatureHeader: 'x', algorithm: 'md5' }

void ok, valid, badScheme
