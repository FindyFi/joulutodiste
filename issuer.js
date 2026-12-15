// Runs joulu.todiste.fi: the page and the credential issuer.
import { loadSigningKey } from 'oid4vci-issuer/src/keys.js'
import { loadX5c } from 'oid4vci-issuer/src/x5c.js'
import { host, issuerPort, issuerUrl, privateKey, trustAnchor, verifierUrl } from './src/config.js'
import { createIssuerApp } from './src/issuer-app.js'

const keyValue = privateKey('JOULU_ISSUER_KEY')
if (!keyValue) {
  console.warn('JOULU_ISSUER_KEY is not set: using a temporary key. Credentials stop verifying when this stops.')
}
const key = await loadSigningKey(keyValue ?? 'generate')

// Some wallets (Paradym) find the issuer's key only from a certificate
const x5c = await loadX5c(process.env.JOULU_ISSUER_X5C || 'generate', { issuer: issuerUrl, key })

createIssuerApp({ issuerUrl, verifierUrl, trustAnchor, key, x5c, logRequests: process.env.JOULU_LOG_REQUESTS === '1' })
  .listen(issuerPort, host, error => {
    if (error) throw error
    console.log(`Issuer ${issuerUrl} is listening on ${host}:${issuerPort}`)
  })
