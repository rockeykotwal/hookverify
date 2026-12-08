'use strict'

// Calls the built package exactly as users will. Run: npm run build && npm test

const test = require('node:test')
const assert = require('node:assert/strict')
const crypto = require('node:crypto')

const { verify, isValid, WebhookVerificationError } = require('..')

const hmac = (algorithm, secret, payload, encoding = 'hex') =>
  crypto.createHmac(algorithm, secret).update(payload).digest(encoding)

const expectCode = (fn, code) =>
  assert.throws(fn, (err) => err instanceof WebhookVerificationError && err.code === code)

const now = Math.floor(Date.now() / 1000)

test('github: valid signature (example from GitHub docs)', () => {
  assert.equal(
    verify('github', {
      rawBody: Buffer.from('Hello, World!'),
      headers: {
        'x-hub-signature-256':
          'sha256=757107ea0eb2509fc211221cce984b8a37570b6d7586c22c46f4379c8b043e17',
      },
      secret: "It's a Secret to Everybody",
    }),
    true,
  )
})

test('github: tampered body throws BAD_SIGNATURE', () => {
  const secret = 'gh_secret'
  const signature = `sha256=${hmac('sha256', secret, '{"a":1}')}`
  expectCode(
    () => verify('github', { rawBody: '{"a":2}', headers: { 'x-hub-signature-256': signature }, secret }),
    'BAD_SIGNATURE',
  )
})

test('headers: case-insensitive, arrays and Fetch API Headers', () => {
  const secret = 'rzp_secret'
  const body = '{"event":"payment.captured"}'
  const signature = hmac('sha256', secret, body)

  assert.ok(verify('razorpay', { rawBody: body, headers: { 'X-Razorpay-Signature': signature }, secret }))
  assert.ok(verify('razorpay', { rawBody: body, headers: { 'x-razorpay-signature': [signature] }, secret }))
  assert.ok(verify('razorpay', { rawBody: body, headers: new Headers({ 'X-Razorpay-Signature': signature }), secret }))
})

test('shopify: base64 signature', () => {
  const secret = 'shopify_secret'
  const body = Buffer.from('{"id":1}')
  const signature = hmac('sha256', secret, body, 'base64')
  assert.ok(verify('shopify', { rawBody: new Uint8Array(body), headers: { 'x-shopify-hmac-sha256': signature }, secret }))
})

test('stripe: valid, secret rotation and replay protection', () => {
  const secret = 'whsec_test'
  const body = '{"id":"evt_1"}'
  const v1 = hmac('sha256', secret, `${now}.${body}`)
  const header = `t=${now},v1=${'0'.repeat(64)},v1=${v1}`

  assert.ok(verify('stripe', { rawBody: body, headers: { 'stripe-signature': header }, secret }))

  expectCode(
    () => verify('stripe', { rawBody: body, headers: { 'stripe-signature': header }, secret, now: now + 3600 }),
    'TIMESTAMP_EXPIRED',
  )
  assert.ok(
    verify('stripe', {
      rawBody: body,
      headers: { 'stripe-signature': header },
      secret,
      now: now + 3600,
      toleranceSeconds: 7200,
    }),
  )
})

test('slack: v0 signature with timestamp header', () => {
  const secret = 'slack_secret'
  const body = 'token=abc&team_id=T1'
  const signature = `v0=${hmac('sha256', secret, `v0:${now}:${body}`)}`
  assert.ok(
    verify('slack', {
      rawBody: body,
      headers: { 'x-slack-signature': signature, 'x-slack-request-timestamp': String(now) },
      secret,
    }),
  )
})

test('standard webhooks: whsec_ secret and several signatures', () => {
  const key = crypto.randomBytes(32)
  const secret = `whsec_${key.toString('base64')}`
  const body = '{"type":"user.created"}'
  const signature = hmac('sha256', key, `msg_1.${now}.${body}`, 'base64')
  assert.ok(
    verify('standard-webhooks', {
      rawBody: body,
      headers: {
        'webhook-id': 'msg_1',
        'webhook-timestamp': String(now),
        'webhook-signature': `v1,bm9wZQ== v1,${signature}`,
      },
      secret,
    }),
  )
})

test('custom scheme: sha512, base64, timestamp', () => {
  const secret = 'acme_secret'
  const body = '{"order":42}'
  const signature = hmac('sha512', secret, `${now}.${body}`, 'base64')
  const scheme = {
    signatureHeader: 'x-acme-signature',
    payload: '{ts}.{body}',
    algorithm: 'sha512',
    encoding: 'base64',
    timestampHeader: 'x-acme-timestamp',
  }
  assert.ok(
    verify(scheme, {
      rawBody: body,
      headers: { 'x-acme-signature': signature, 'x-acme-timestamp': String(now) },
      secret,
    }),
  )
  expectCode(
    () => verify({ signatureHeader: 'x', payload: '{nope}' }, { rawBody: '', headers: {}, secret }),
    'INVALID_SCHEME',
  )
})

test('configuration errors', () => {
  const opts = { rawBody: '', headers: {}, secret: 's' }
  expectCode(() => verify('paypal', opts), 'UNKNOWN_PROVIDER')
  expectCode(() => verify('github', { ...opts, toleranceSeconds: 300 }), 'UNSUPPORTED_OPTION')
  expectCode(() => verify('github', opts), 'MISSING_HEADER')
  assert.throws(() => verify('github', { ...opts, rawBody: { parsed: true } }), TypeError)
  assert.throws(() => verify('github', { ...opts, secret: '' }), TypeError)
  assert.throws(() => verify('stripe', { ...opts, toleranceSeconds: -1 }), TypeError)
})

test('isValid: false for bad webhooks, throws for config mistakes', () => {
  const opts = { rawBody: 'x', headers: { 'x-hub-signature-256': 'sha256=00' }, secret: 's' }
  assert.equal(isValid('github', opts), false)
  assert.equal(isValid('github', { ...opts, headers: {} }), false)
  assert.throws(() => isValid('paypal', opts), WebhookVerificationError)
})

test('error has a readable message and the right name', () => {
  try {
    verify('github', { rawBody: 'x', headers: {}, secret: 's' })
    assert.fail('should throw')
  } catch (err) {
    assert.equal(err.name, 'WebhookVerificationError')
    assert.equal(err.code, 'MISSING_HEADER')
    assert.equal(err.message, 'missing header: x-hub-signature-256')
  }
})
