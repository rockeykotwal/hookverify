'use strict'

const native = require('./binding.js')

const CONFIG_ERRORS = new Set([
  'UNSUPPORTED_OPTION',
  'UNKNOWN_PROVIDER',
  'INVALID_SCHEME',
  'INVALID_SECRET',
])

/** Thrown when a webhook fails verification. Check `err.code`. */
class WebhookVerificationError extends Error {
  constructor(code, message) {
    super(message)
    this.name = 'WebhookVerificationError'
    this.code = code
  }
}

/**
 * Verifies a webhook signature. Returns `true`, or throws a
 * `WebhookVerificationError` with a `code` such as `BAD_SIGNATURE`.
 */
function verify(provider, options) {
  if (options === null || typeof options !== 'object') {
    throw new TypeError('hookverify: options must be an object')
  }
  const { rawBody, headers, secret, toleranceSeconds, now } = options

  if (typeof secret !== 'string' || secret.length === 0) {
    throw new TypeError('hookverify: secret must be a non-empty string')
  }
  checkSeconds('toleranceSeconds', toleranceSeconds)
  checkSeconds('now', now)

  const failure = native.verify(
    provider,
    toBuffer(rawBody),
    normalizeHeaders(headers),
    secret,
    { toleranceSeconds, now },
  )
  if (failure) {
    throw new WebhookVerificationError(failure.code, failure.message)
  }
  return true
}

/**
 * Like `verify`, but returns `false` instead of throwing when the webhook is
 * not authentic. Still throws for configuration mistakes (unknown provider,
 * invalid scheme or secret, unsupported option) so they don't go unnoticed.
 */
function isValid(provider, options) {
  try {
    return verify(provider, options)
  } catch (err) {
    if (err instanceof WebhookVerificationError && !CONFIG_ERRORS.has(err.code)) {
      return false
    }
    throw err
  }
}

function toBuffer(rawBody) {
  if (Buffer.isBuffer(rawBody)) return rawBody
  if (rawBody instanceof Uint8Array) {
    return Buffer.from(rawBody.buffer, rawBody.byteOffset, rawBody.byteLength)
  }
  if (typeof rawBody === 'string') return Buffer.from(rawBody, 'utf8')
  throw new TypeError(
    'hookverify: rawBody must be the raw request body as a Buffer, Uint8Array or string ' +
      '(not a parsed object: JSON.stringify(req.body) will not match the signature)',
  )
}

/** Accepts Node's `req.headers` or a Fetch API `Headers` object. */
function normalizeHeaders(headers) {
  const result = {}
  if (headers == null) return result

  if (typeof headers.forEach === 'function' && typeof headers.get === 'function') {
    headers.forEach((value, name) => {
      result[name.toLowerCase()] = String(value)
    })
    return result
  }
  if (typeof headers !== 'object') {
    throw new TypeError('hookverify: headers must be an object or a Headers instance')
  }
  for (const [name, value] of Object.entries(headers)) {
    if (value === undefined || value === null) continue
    result[name.toLowerCase()] = Array.isArray(value) ? value.join(', ') : String(value)
  }
  return result
}

function checkSeconds(name, value) {
  if (value === undefined) return
  if (!Number.isSafeInteger(value) || value < 0) {
    throw new TypeError(`hookverify: ${name} must be a non-negative integer (seconds)`)
  }
}

module.exports = { verify, isValid, WebhookVerificationError }
