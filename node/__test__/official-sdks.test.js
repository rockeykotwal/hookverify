'use strict'

// Signatures created by each provider's own official library must verify
// with hookverify, and tampered ones must not. This guards against subtle
// differences between our implementation and what providers really send.

const test = require('node:test')
const assert = require('node:assert/strict')
const crypto = require('node:crypto')

const Stripe = require('stripe')
const { Webhook } = require('standardwebhooks')
const { validateWebhookSignature } = require('razorpay/dist/utils/razorpay-utils')
const { isValid, verify } = require('..')

const bodies = [
  '{"id":"evt_1","type":"payment_intent.succeeded"}',
  '{}',
  '{"name":"Zoë 🚀 ₹499","nested":{"list":[1,2,3]}}',
  JSON.stringify({ id: 'evt_big', data: 'x'.repeat(256 * 1024) }),
]

test('stripe: headers from the official stripe SDK', () => {
  const stripe = new Stripe('sk_test_not_a_real_key')
  const secret = 'whsec_official_sdk_test'

  for (const payload of bodies) {
    const header = stripe.webhooks.generateTestHeaderString({ payload, secret })
    const opts = { rawBody: payload, headers: { 'stripe-signature': header }, secret }

    assert.ok(verify('stripe', opts), 'valid payload should verify')
    // And the official SDK agrees it's valid
    assert.ok(stripe.webhooks.constructEvent(payload, header, secret))
    assert.equal(isValid('stripe', { ...opts, rawBody: payload + ' ' }), false)
    assert.equal(isValid('stripe', { ...opts, secret: 'whsec_other' }), false)
  }
})

test('github: signatures from @octokit/webhooks-methods', async () => {
  const { sign } = await import('@octokit/webhooks-methods')
  const secret = 'github_official_sdk_test'

  for (const payload of bodies) {
    const signature = await sign(secret, payload)
    const opts = { rawBody: payload, headers: { 'x-hub-signature-256': signature }, secret }
    assert.ok(verify('github', opts))
    assert.equal(isValid('github', { ...opts, rawBody: payload.slice(1) }), false)
  }
})

test('standard webhooks: signatures from the standardwebhooks reference library', () => {
  const secret = `whsec_${crypto.randomBytes(24).toString('base64')}`
  const wh = new Webhook(secret)

  for (const payload of bodies) {
    const id = `msg_${crypto.randomUUID()}`
    const timestamp = new Date()
    const signature = wh.sign(id, timestamp, payload)
    const headers = {
      'webhook-id': id,
      'webhook-timestamp': String(Math.floor(timestamp.getTime() / 1000)),
      'webhook-signature': signature,
    }
    assert.ok(verify('standard-webhooks', { rawBody: payload, headers, secret }))
    // The reference library agrees
    wh.verify(payload, headers)
    assert.equal(
      isValid('standard-webhooks', { rawBody: payload, headers: { ...headers, 'webhook-id': 'msg_other' }, secret }),
      false,
    )
  }
})

test('razorpay: agrees with the official razorpay validateWebhookSignature', () => {
  const secret = 'razorpay_official_sdk_test'

  for (const payload of bodies) {
    const good = crypto.createHmac('sha256', secret).update(payload).digest('hex')
    const bad = crypto.createHmac('sha256', 'wrong').update(payload).digest('hex')

    for (const signature of [good, bad]) {
      const official = validateWebhookSignature(payload, signature, secret)
      const ours = isValid('razorpay', {
        rawBody: payload,
        headers: { 'x-razorpay-signature': signature },
        secret,
      })
      assert.equal(ours, official, `signature ${signature === good ? 'good' : 'bad'}`)
    }
  }
})
