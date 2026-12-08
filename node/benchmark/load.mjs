// Measures what verification costs a real server under load: the same
// Fastify endpoint with no verification (baseline), Node's crypto, and
// hookverify. Run: npm run build && npm run load
// Env: DURATION (seconds per run, default 10), PORT (default 3456).

import { spawn } from 'node:child_process'
import crypto from 'node:crypto'
import os from 'node:os'
import { fileURLToPath } from 'node:url'
import autocannon from 'autocannon'

const duration = Number(process.env.DURATION ?? 10)
const port = Number(process.env.PORT ?? 3456)
const url = `http://127.0.0.1:${port}/webhook`
const serverPath = fileURLToPath(new URL('./server.mjs', import.meta.url))

const secret = 'load_test_secret'
const body = JSON.stringify({ id: 'evt_load', type: 'payment.captured', data: 'x'.repeat(900) })
const signature = crypto.createHmac('sha256', secret).update(body).digest('hex')
const headers = {
  'content-type': 'application/json',
  'x-hub-signature-256': `sha256=${signature}`,
}

function startServer(mode) {
  return new Promise((resolve, reject) => {
    const child = spawn(process.execPath, [serverPath, mode], {
      env: { ...process.env, PORT: String(port) },
      stdio: ['ignore', 'pipe', 'inherit'],
    })
    child.stdout.on('data', (data) => data.toString().includes('ready') && resolve(child))
    child.on('error', reject)
  })
}

const rssMb = async () => {
  const { rss } = await (await fetch(`http://127.0.0.1:${port}/stats`)).json()
  return Math.round(rss / 1024 / 1024)
}

console.log(
  `Node ${process.version} on ${os.cpus()[0].model}; ~1 KB body; ${duration}s per run; one server process\n`,
)

const rows = []
for (const mode of ['none', 'node', 'hookverify']) {
  const server = await startServer(mode)
  const rssStart = await rssMb()

  for (const connections of [10, 100, 500]) {
    const result = await autocannon({ url, method: 'POST', headers, body, connections, duration })
    rows.push({
      verifier: mode === 'none' ? 'none (baseline)' : mode,
      connections,
      'req/sec': Math.round(result.requests.average).toLocaleString('en-US'),
      'p99 (ms)': result.latency.p99,
      errors: result.errors + result.timeouts,
      'non-200': result.non2xx,
    })
  }

  const rssEnd = await rssMb()
  rows.at(-1)['RSS start→end (MB)'] = `${rssStart}→${rssEnd}`
  server.kill()
}
console.table(rows)
