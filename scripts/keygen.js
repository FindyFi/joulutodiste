// Makes the issuer's and the verifier's permanent keys and the issuer's
// certificate, and adds them to .env:
//
//   npm run keygen
//
// Values already in .env are kept. Losing or changing JOULU_ISSUER_KEY makes
// every issued credential invalid, and the trust anchor has to be given the new
// key, so keep a copy of .env somewhere safe.
import { appendFileSync, chmodSync, existsSync, readFileSync } from 'node:fs'
import { parseEnv } from 'node:util'
import { exportJWK, generateKeyPair } from 'jose'
import { loadSigningKey } from 'oid4vci-issuer/src/keys.js'
import { selfSigned } from 'oid4vci-issuer/src/x5c.js'

const CERTIFICATE_DAYS = 3650
const file = process.argv[2] || '.env'

const text = existsSync(file) ? readFileSync(file, 'utf8') : ''
const env = parseEnv(text)
const added = []

async function newKey() {
  const { privateKey } = await generateKeyPair('ES256', { extractable: true })
  return JSON.stringify(await exportJWK(privateKey))
}

function add(name, value, quote) {
  added.push([name, `${name}=${quote}${value}${quote}`])
  env[name] = value
}

const issuerUrl = env.JOULU_ISSUER_URL || 'https://joulu.todiste.fi'
if (!env.JOULU_ISSUER_KEY) add('JOULU_ISSUER_KEY', await newKey(), "'")
if (!env.JOULU_ISSUER_X5C) {
  const key = await loadSigningKey(env.JOULU_ISSUER_KEY)
  const certificate = await selfSigned({ issuer: issuerUrl, key, days: CERTIFICATE_DAYS })
  add('JOULU_ISSUER_X5C', certificate.toString('pem').trim().replace(/\r?\n/g, '\n'), '"')
}
if (!env.JOULU_VERIFIER_KEY) add('JOULU_VERIFIER_KEY', await newKey(), "'")

if (added.length) {
  const start = text && !text.endsWith('\n') ? '\n' : ''
  appendFileSync(file, `${start}${added.map(([, line]) => line).join('\n')}\n`, { mode: 0o600 })
}
if (existsSync(file)) chmodSync(file, 0o600)
console.log(added.length ? `Added ${added.map(([name]) => name).join(', ')} to ${file}` : `${file} already has all the keys`)
