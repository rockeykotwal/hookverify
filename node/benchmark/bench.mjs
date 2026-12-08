// What Node users actually get: hookverify (Rust via napi) vs Node's own
// crypto. Run: npm run build && npm run bench

import crypto from 'node:crypto'
import os from 'node:os'
import { createRequire } from 'node:module'
import { Bench } from 'tinybench'

const require = createRequire(import.meta.url)
const { verify } = require('../index.js')

const secret = 'bench_secret'
const sizes = [
  [1024, '1KB'],
  [10 * 1024, '10KB'],
  [100 * 1024, '100KB'],
  [1024 * 1024, '1MB'],
]

// The usual hand-written verifier, done correctly (constant-time compare).
function verifyWithNodeCrypto(rawBody, headers) {
  const header = headers['x-hub-signature-256']
  if (!header?.startsWith('sha256=')) return false
  const expected = Buffer.from(header.slice(7), 'hex')
  const actual = crypto.createHmac('sha256', secret).update(rawBody).digest()
  return expected.length === actual.length && crypto.timingSafeEqual(expected, actual)
}

console.log(`Node ${process.version} on ${os.cpus()[0].model}, ${os.platform()} ${os.arch()}\n`)

const rows = []
for (const [size, label] of sizes) {
  const rawBody = Buffer.alloc(size, 'a')
  const signature = crypto.createHmac('sha256', secret).update(rawBody).digest('hex')
  const headers = { 'x-hub-signature-256': `sha256=${signature}` }

  const bench = new Bench({ time: 1000, warmupTime: 200 })
  bench
    .add('hookverify', () => verify('github', { rawBody, headers, secret }))
    .add('node:crypto', () => verifyWithNodeCrypto(rawBody, headers))
  await bench.run()

  for (const task of bench.tasks) {
    const { throughput, latency } = task.result
    rows.push({
      size: label,
      implementation: task.name,
      'ops/sec': Math.round(throughput.mean).toLocaleString('en-US'),
      'p50 (µs)': (latency.p50 * 1000).toFixed(2),
      'p99 (µs)': (latency.p99 * 1000).toFixed(2),
    })
  }
}
console.table(rows)
