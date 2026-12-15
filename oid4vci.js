// Issues Joulutodiste through an oid4vci-issuer instance
// (https://github.com/FindyFi/oid4vci-issuer) instead of Procivis.
// Used when JOULU_ISSUE_VIA=oid4vci. Verification stays on Procivis.

const CONFIGURATION_ID = 'Joulutodiste'
const NAVY = '#0d0342'
const SNOW = '#dfe6f2' // shown by wallets that don't show the background image

// The permanent identifier of the credential type. Its metadata is
// public/credentials/v1/Joulutodiste.json. Credentials carry it, so publish a
// new version instead of changing it.
export const VCT = process.env.JOULU_VCT || 'https://joulu.todiste.fi/credentials/v1/Joulutodiste.json'

// What Procivis needs to verify these credentials. The name must not start
// with the name in credentialschema.json: Procivis searches by prefix.
export function verifierSchema(credentialSchema) {
  return {
    name: 'Olen ollut kiltti (oid4vci-issuer)',
    formats: [{ format: 'SD_JWT_VC', ecosystemSchemaId: VCT }],
    allowRevocation: false,
    allowSuspension: false,
    claims: credentialSchema.claims,
    walletAttestation: { requireInstanceAttestation: false }
  }
}

// Environment variables for the oid4vci-issuer instance. `publicUrl` is this
// app's public https origin, where wallets load the images.
export function issuerEnv({ publicUrl }) {
  const logo = { uri: `${publicUrl}/favicon.png`, alt_text: 'Joulutodiste' }
  const locales = ['fi', 'en', 'sv'] // some wallets only show the first one
  const claim = (key, mandatory, fi, en, sv) => ({
    path: [key],
    mandatory,
    display: [{ locale: 'fi', name: fi }, { locale: 'en', name: en }, { locale: 'sv', name: sv }]
  })
  const configuration = {
    format: 'dc+sd-jwt',
    vct: VCT,
    cryptographic_binding_methods_supported: ['jwk'],
    credential_signing_alg_values_supported: ['ES256'],
    proof_types_supported: { jwt: { proof_signing_alg_values_supported: ['ES256'] } },
    credential_metadata: {
      display: locales.map(locale => ({
        locale,
        name: 'Joulutodiste',
        logo,
        background_image: { uri: `${publicUrl}/cards/joulutodiste.jpg` },
        background_color: SNOW,
        text_color: NAVY
      })),
      claims: [
        claim('Etunimi', false, 'Etunimi', 'First name', 'Förnamn'),
        claim('Sukunimi', true, 'Sukunimi', 'Last name', 'Efternamn'),
        claim('Kiltti', true, 'Kiltti', 'Nice', 'Snäll')
      ]
    }
  }
  return {
    CREDENTIAL_CONFIGURATIONS_SUPPORTED: JSON.stringify({ [CONFIGURATION_ID]: configuration }),
    OID4VCI_ISSUER_METADATA: JSON.stringify({
      display: locales.map(locale => ({ locale, name: 'joulu.todiste.fi', logo }))
    })
  }
}

// Creates an offer and returns its URL for the wallet. `kiltti` is a boolean.
export async function createOffer({ etunimi, sukunimi, kiltti }) {
  const { JOULU_OID4VCI_URL: baseUrl, JOULU_OID4VCI_TOKEN: token } = process.env
  if (!baseUrl || !token) {
    throw new Error('Set JOULU_OID4VCI_URL and JOULU_OID4VCI_TOKEN to issue through oid4vci-issuer')
  }
  const validUntil = new Date()
  validUntil.setFullYear(validUntil.getFullYear() + 1) // the page promises one year
  const response = await fetch(`${baseUrl}/instance/joulu/offers`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${token}` },
    body: JSON.stringify({
      credentialConfigurationId: CONFIGURATION_ID,
      unsignedCredential: { vct: VCT, Etunimi: etunimi, Sukunimi: sukunimi, Kiltti: kiltti },
      disclosable: ['Etunimi', 'Sukunimi', 'Kiltti'],
      validUntil: validUntil.toISOString()
    }),
    signal: AbortSignal.timeout(10_000)
  })
  if (!response.ok) {
    const { error } = await response.json().catch(() => ({}))
    throw new Error(`oid4vci-issuer responded with ${response.status} ${error ?? ''}`)
  }
  return { url: (await response.json()).offerUri }
}
