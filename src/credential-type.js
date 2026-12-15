// The Joulutodiste credential type. Everything about it comes from its type
// metadata, public/credentials/v1/Joulutodiste.json, which wallets and
// verifiers can also read at the address that identifies the type (`vct`).
//
// Issued credentials carry a hash of that file, so once it is in use, publish
// changes as a new version (v2) instead of editing it.
import { readFileSync } from 'node:fs'
import { sri } from 'oid4vci-issuer/src/vct-integrity.js'

const PUBLISHED_AT = 'https://joulu.todiste.fi'

export const CONFIGURATION_ID = 'Joulutodiste'
export const TYPE_PATH = '/credentials/v1/Joulutodiste.json'
export const CLAIMS = ['Etunimi', 'Sukunimi', 'Kiltti']

export const vctOf = issuerUrl => issuerUrl + TYPE_PATH

// The type metadata as served by an issuer at `issuerUrl`. At its real address
// this is the file as it is; elsewhere the addresses in it are replaced.
export function typeMetadata(issuerUrl) {
  const text = readFileSync(new URL(`../public${TYPE_PATH}`, import.meta.url), 'utf8')
  return text.replaceAll(PUBLISHED_AT, issuerUrl)
}

// Wallets load images only over https, so local development uses the real site's.
const imagesFrom = issuerUrl => (issuerUrl.startsWith('https:') ? issuerUrl : PUBLISHED_AT)

// The OpenID4VCI credential configuration, built from the type metadata.
export function credentialConfiguration(issuerUrl) {
  const { display, claims } = JSON.parse(typeMetadata(imagesFrom(issuerUrl)))
  return {
    format: 'dc+sd-jwt',
    vct: vctOf(issuerUrl),
    'vct#integrity': sri(Buffer.from(typeMetadata(issuerUrl))),
    cryptographic_binding_methods_supported: ['jwk'],
    credential_signing_alg_values_supported: ['ES256'],
    proof_types_supported: { jwt: { proof_signing_alg_values_supported: ['ES256'] } },
    credential_metadata: {
      display: display.map(({ locale, name, description, rendering }) => ({ locale, name, description, ...rendering.simple })),
      claims: claims.map(({ path, mandatory, display }) => ({
        path,
        mandatory,
        display: display.map(({ locale, label }) => ({ locale, name: label }))
      }))
    }
  }
}

// Who issues, for wallets to show. Finnish first: some only show the first entry.
export function issuerDisplay(issuerUrl) {
  const logo = { uri: `${imagesFrom(issuerUrl)}/favicon.png`, alt_text: 'Joulutodiste' }
  return ['fi', 'en', 'sv'].map(locale => ({ locale, name: 'Joulutodiste', logo }))
}
