// Runs the app and an oid4vci-issuer instance behind temporary public tunnels,
// for testing with real wallets. See "Trial" in README.md.
import { spawn } from 'node:child_process'
import { randomUUID } from 'node:crypto'
import { existsSync } from 'node:fs'
import { resolve } from 'node:path'
import { issuerEnv } from './oid4vci.js'

const APP_PORT = process.env.TRIAL_APP_PORT || '9637'
const ISSUER_PORT = process.env.TRIAL_ISSUER_PORT || '4017'
const issuerDir = resolve(process.env.OID4VCI_ISSUER_DIR || '../oid4vci-issuer')
const useX5c = !process.argv.includes('--no-x5c')

if (!existsSync(`${issuerDir}/node_modules`)) {
  console.error(`No installed oid4vci-issuer in ${issuerDir}. Clone it and run npm ci there, or set OID4VCI_ISSUER_DIR.`)
  process.exit(1)
}

const children = []
let stopping = false
function stop(code = 0) {
  if (stopping) return
  stopping = true
  for (const child of children) child.kill()
  process.exitCode = code
}
process.on('SIGINT', () => stop())
process.on('SIGTERM', () => stop())

function start(name, command, args, options = {}) {
  const child = spawn(command, args, { stdio: ['ignore', 'pipe', 'pipe'], ...options })
  children.push(child)
  child.on('error', error => {
    console.error(`[${name}] ${error.message}`)
    stop(1)
  })
  child.on('exit', code => {
    if (!stopping) {
      console.error(`[${name}] stopped (${code}), ending the trial`)
      stop(1)
    }
  })
  return child
}

function show(name, child) {
  for (const stream of [child.stdout, child.stderr]) {
    stream.on('data', data => process.stdout.write(String(data).replace(/^(?=.)/gm, `[${name}] `)))
  }
}

// Cloudflare sometimes refuses a new tunnel, so try a few times.
async function openTunnel(name, port) {
  for (let attempt = 1; !stopping; attempt++) {
    try {
      return await tryTunnel(name, port)
    }
    catch (error) {
      if (attempt === 4 || error.code === 'ENOENT') throw error
      if (!stopping) {
        console.warn(`${error.message}\nTrying again...`)
        await new Promise(resolve => setTimeout(resolve, 5000))
      }
    }
  }
}

function tryTunnel(name, port) {
  const child = spawn('cloudflared', ['tunnel', '--no-autoupdate', '--url', `http://localhost:${port}`], {
    stdio: ['ignore', 'ignore', 'pipe']
  })
  children.push(child)
  return new Promise((resolve, reject) => {
    let log = ''
    let open = false
    const timer = setTimeout(() => child.kill(), 30_000)
    child.on('error', error => {
      clearTimeout(timer)
      reject(error)
    })
    child.on('exit', () => {
      clearTimeout(timer)
      if (!open) {
        const reason = log.match(/ERR .*/g)?.at(-1) ?? 'no answer from Cloudflare'
        reject(new Error(`The ${name} did not open: ${reason}`))
      }
      else if (!stopping) {
        console.error(`The ${name} closed, ending the trial`)
        stop(1)
      }
    })
    child.stderr.on('data', data => {
      if (open) return
      log += data
      const url = log.match(/https:\/\/(?!api\.)[a-z0-9-]+\.trycloudflare\.com/)?.[0]
      if (url) {
        open = true
        clearTimeout(timer)
        resolve(url)
      }
    })
  })
}

// A new tunnel's name takes a while to appear in DNS. Asks Cloudflare directly:
// an early lookup through the system would cache the "not found" answer.
async function waitForDns(url) {
  const query = `https://cloudflare-dns.com/dns-query?type=A&name=${new URL(url).hostname}`
  for (let i = 0; i < 45 && !stopping; i++) {
    const answer = await fetch(query, { headers: { Accept: 'application/dns-json' }, signal: AbortSignal.timeout(5000) })
      .then(response => response.json())
      .catch(() => ({}))
    if (answer.Answer?.length) return
    await new Promise(resolve => setTimeout(resolve, 2000))
  }
  if (!stopping) throw new Error(`Cloudflare did not publish ${url} in DNS. Try again later, or set TRIAL_APP_URL and TRIAL_ISSUER_URL.`)
}

try {
  const appUrl = process.env.TRIAL_APP_URL || await openTunnel('app tunnel', APP_PORT)
  const issuerUrl = process.env.TRIAL_ISSUER_URL || await openTunnel('issuer tunnel', ISSUER_PORT)
  if (!stopping) {
    const token = randomUUID()
    const { PATH, HOME } = process.env // the issuer doesn't need the Procivis credentials
    show('issuer', start('issuer', process.execPath, ['index.js'], {
      cwd: issuerDir,
      env: {
        PATH,
        HOME,
        ...issuerEnv({ publicUrl: appUrl }),
        NODE_ENV: 'development',
        DOTENV_CONFIG_PATH: '/dev/null', // ignore the checkout's own .env
        PORT: ISSUER_PORT,
        CREDENTIAL_ISSUER: issuerUrl,
        SD_JWT_ISSUER: issuerUrl,
        SD_JWT_SIGNING_KEY: 'generate',
        SD_JWT_X5C: useX5c ? 'generate' : '',
        COORDINATOR_TOKEN: token,
        LOG_REQUESTS: '1'
      }
    }))
    show('app', start('app', process.execPath, ['server.js'], {
      env: {
        ...process.env,
        JOULU_ISSUE_VIA: 'oid4vci',
        JOULU_OID4VCI_URL: `http://localhost:${ISSUER_PORT}`,
        JOULU_OID4VCI_TOKEN: token,
        JOULU_SERVER_PORT: APP_PORT
      }
    }))
    console.log('Checking the public addresses...')
    if (!process.env.TRIAL_APP_URL) await waitForDns(appUrl)
    if (!process.env.TRIAL_ISSUER_URL) await waitForDns(issuerUrl)
    if (!stopping) console.log(`
Get a credential:  http://localhost:${APP_PORT}/
Show it to Santa:  http://localhost:${APP_PORT}/pukki.html
The same publicly: ${appUrl}/
Issuer:            ${issuerUrl}
x5c certificate:   ${useX5c ? 'yes' : 'no'}
Stop with Ctrl+C.
`)
  }
}
catch (error) {
  console.error(error.message)
  stop(1)
}
