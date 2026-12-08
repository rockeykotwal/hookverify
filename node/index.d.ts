/// <reference types="node" />

export type BuiltInProvider =
  | 'github'
  | 'razorpay'
  | 'shopify'
  | 'stripe'
  | 'slack'
  | 'standard-webhooks'

/** Describes any HMAC-based provider that isn't built in. */
export interface CustomScheme {
  /** Header holding the signature, e.g. "x-acme-signature". */
  signatureHeader: string
  /** What was signed. Placeholders: {body}, {ts}, {id}. Default "{body}". */
  payload?: string
  /** Text before the signature in the header, e.g. "sha256=". */
  prefix?: string
  /** Default "sha256". */
  algorithm?: 'sha256' | 'sha512'
  /** Default "hex". */
  encoding?: 'hex' | 'base64'
  /** Header holding the signed Unix timestamp. Enables replay protection. */
  timestampHeader?: string
  /** Header holding a message ID that is part of the signed payload. */
  idHeader?: string
}

export type HeadersInput =
  | Record<string, string | string[] | undefined>
  | { forEach(callback: (value: string, name: string) => void): void; get(name: string): string | null }

export interface VerifyOptions {
  /** The exact bytes received. Not `JSON.stringify(req.body)`. */
  rawBody: Buffer | Uint8Array | string
  /** `req.headers` (Node) or a Fetch API `Headers` object. */
  headers: HeadersInput
  secret: string
  /**
   * Replay window in seconds for providers that sign a timestamp
   * (Stripe, Slack, Standard Webhooks, custom with `timestampHeader`).
   * Default 300. Setting it for other providers throws `UNSUPPORTED_OPTION`.
   */
  toleranceSeconds?: number
  /** Override "now" (Unix seconds), mainly for tests. */
  now?: number
}

export type VerifyErrorCode =
  | 'MISSING_HEADER'
  | 'MALFORMED_HEADER'
  | 'BAD_SIGNATURE'
  | 'TIMESTAMP_EXPIRED'
  | 'UNSUPPORTED_OPTION'
  | 'UNKNOWN_PROVIDER'
  | 'INVALID_SCHEME'
  | 'INVALID_SECRET'

export declare class WebhookVerificationError extends Error {
  readonly name: 'WebhookVerificationError'
  readonly code: VerifyErrorCode
}

/** Returns `true` or throws a `WebhookVerificationError`. */
export declare function verify(
  provider: BuiltInProvider | CustomScheme,
  options: VerifyOptions,
): true

/**
 * Returns `false` instead of throwing when the webhook isn't authentic.
 * Configuration mistakes still throw.
 */
export declare function isValid(
  provider: BuiltInProvider | CustomScheme,
  options: VerifyOptions,
): boolean
