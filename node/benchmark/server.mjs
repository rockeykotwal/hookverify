// A webhook endpoint for load testing. Usage: node server.mjs <none|node|hookverify>

import crypto from 'node:crypto'
import { createRequire } from 'node:module'
import Fastify from 'fastify'

const require = createRequire(import.meta.url)
const { isValid } = require('../index.js')

const mode = process.argv[2] ?? 'hookverify'
const secret = 'load_test_secret'

const verifiers = {
  none: () => true,
  node: (rawBody, headers) => {
    const header = headers['x-hub-signature-256']
    if (!header?.startsWith('sha256=')) return false
    const expected = Buffer.from(header.slice(7), 'hex')
    const actual = crypto.createHmac('sha256', secret).update(rawBody).digest()
    return expected.length === actual.length && crypto.timingSafeEqual(expected, actual)
  },
  hookverify: (rawBody, headers) => isValid('github', { rawBody, headers, secret }),
}
const check = verifiers[mode]
if (!check) throw new Error(`unknown mode ${mode}`)

const app = Fastify()
// Keep the raw bytes: signatures are computed over them, not over parsed JSON.
app.addContentTypeParser('application/json', { parseAs: 'buffer' }, (_req, body, done) =>
  done(null, body),
)
app.post('/webhook', (req, reply) => {
  reply.code(check(req.body, req.headers) ? 200 : 401).send()
})
app.get('/stats', () => ({ rss: process.memoryUsage().rss }))

await app.listen({ port: Number(process.env.PORT ?? 3456), host: '127.0.0.1' })
console.log('ready')
