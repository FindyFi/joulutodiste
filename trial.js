// Runs the issuer and the verifier at temporary public addresses, for testing
// with real wallets:
//
//   npm run trial
//
// The addresses come from https://localhost.run, through ssh. To use others,
// point them at ports 9637 (issuer) and 9638 (verifier) of this machine, and set
// them as TRIAL_ISSUER_URL and TRIAL_VERIFIER_URL.
//
// No trust anchor knows these addresses, so the federation check is off.
import { spawn } from 'node:child_process'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'

const ISSUER_PORT = '9637'
const VERIFIER_PORT = '9638'

const temporary = mkdtempSync(join(tmpdir(), 'joulutodiste-'))
const children = new Set()
let stopping = false

function stop(code = 0) {
  if (stopping) return
  stopping = true
  for (const child of children) child.kill()
  rmSync(temporary, { recursive: true, force: true })
  process.exitCode = code
}
process.on('SIGINT', () => stop())
process.on('SIGTERM', () => stop())

function start(name, command, args, options) {
  const child = spawn(command, args, options)
  children.add(child)
  child.on('error', error => {
    console.error(`${name}: ${error.message}`)
    stop(1)
  })
  child.on('exit', code => {
    children.delete(child)
    if (!stopping && !child.discarded) {
      console.error(`The ${name} stopped (${code}), ending the trial`)
      stop(1)
    }
  })
  return child
}

function openTunnel(name, port) {
  const child = start(`${name} tunnel`, 'ssh', [
    // Only what this needs: no settings, keys or known hosts of yours
    '-F', '/dev/null', '-T',
    '-o', 'PubkeyAuthentication=no',
    '-o', 'IdentityAgent=none',
    '-o', 'StrictHostKeyChecking=accept-new',
    '-o', `UserKnownHostsFile=${join(temporary, 'known_hosts')}`,
    '-o', 'ExitOnForwardFailure=yes',
    '-o', 'ServerAliveInterval=30',
    '-R', `80:localhost:${port}`,
    'nokey@localhost.run', '--', '--output', 'json'
  ], { stdio: ['ignore', 'pipe', 'pipe'] })
  return new Promise((resolve, reject) => {
    let log = ''
    let address
    const timer = setTimeout(() => reject(new Error(`localhost.run gave no address for the ${name}:\n${log.slice(0, 1000)}`)), 30_000)
    child.on('exit', () => {
      clearTimeout(timer)
      reject(new Error(`localhost.run refused the ${name} tunnel:\n${log.slice(0, 1000)}`))
    })
    const read = data => {
      if (address) return
      log += data // one long line: it has a QR code in it too
      address = log.match(/"address":"([a-z0-9.-]+)"/)?.[1]
      if (address) {
        clearTimeout(timer)
        resolve({ url: `https://${address}`, child })
      }
    }
    child.stdout.on('data', read)
    child.stderr.on('data', read)
  })
}

// localhost.run sometimes gives two tunnels the same address. Then neither
// works properly, so drop both and start over.
async function openTunnels() {
  for (let attempt = 1; ; attempt++) {
    const issuer = await openTunnel('issuer', ISSUER_PORT)
    const verifier = await openTunnel('verifier', VERIFIER_PORT)
    if (issuer.url !== verifier.url) return [issuer.url, verifier.url]
    if (attempt === 5) throw new Error('localhost.run keeps giving the same address twice. Try again later.')
    console.log('Got the same address twice, asking again...')
    for (const { child } of [issuer, verifier]) {
      child.discarded = true
      child.kill()
    }
    await new Promise(resolve => setTimeout(resolve, 5000))
  }
}

function runService(name, script, env) {
  const child = start(name, process.execPath, [script], { stdio: ['ignore', 'pipe', 'pipe'], env: { ...process.env, ...env } })
  for (const stream of [child.stdout, child.stderr]) {
    stream.on('data', data => process.stdout.write(String(data).replace(/^(?=.)/gm, `[${name}] `)))
  }
}

async function waitFor(url) {
  for (let i = 0; i < 20 && !stopping; i++) {
    const response = await fetch(url, { signal: AbortSignal.timeout(10_000) }).catch(() => undefined)
    if (response?.ok) return
    await new Promise(resolve => setTimeout(resolve, 1500))
  }
  if (!stopping) throw new Error(`${url} does not answer`)
}

try {
  const { TRIAL_ISSUER_URL, TRIAL_VERIFIER_URL } = process.env
  if (Boolean(TRIAL_ISSUER_URL) !== Boolean(TRIAL_VERIFIER_URL)) {
    throw new Error('Set both TRIAL_ISSUER_URL and TRIAL_VERIFIER_URL, or neither')
  }
  const [issuerUrl, verifierUrl] = TRIAL_ISSUER_URL ? [TRIAL_ISSUER_URL, TRIAL_VERIFIER_URL] : await openTunnels()
  const env = {
    NODE_ENV: 'development',
    JOULU_HOST: 'localhost',
    JOULU_ISSUER_URL: issuerUrl,
    JOULU_VERIFIER_URL: verifierUrl,
    JOULU_ISSUER_PORT: ISSUER_PORT,
    JOULU_VERIFIER_PORT: VERIFIER_PORT,
    JOULU_FEDERATION_CHECK: 'off',
    JOULU_LOG_REQUESTS: '1',
    // temporary keys: these addresses are gone after the trial anyway
    JOULU_ISSUER_KEY: '',
    JOULU_ISSUER_X5C: '',
    JOULU_VERIFIER_KEY: ''
  }
  if (!stopping) {
    runService('issuer', 'issuer.js', env)
    runService('verifier', 'verifier.js', env)
    await waitFor(`${issuerUrl}/.well-known/openid-credential-issuer`)
    await waitFor(`${verifierUrl}/.well-known/did.json`)
  }
  if (!stopping) {
    console.log(`
Open these on this computer, and scan the codes with a phone:

Get a credential:  http://localhost:${ISSUER_PORT}/
Show it to Santa:  http://localhost:${VERIFIER_PORT}/

Wallets use ${issuerUrl} and ${verifierUrl}.
localhost.run is slow when it is busy: if a wallet gives up, make a new code.
Credentials can be checked only while this is running. Stop with Ctrl+C.
`)
  }
}
catch (error) {
  if (!stopping) console.error(error.message)
  stop(1)
}
