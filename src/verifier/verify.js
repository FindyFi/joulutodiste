// Checks a presented Joulutodiste. A shorter version of src/core/verifier.ts of
// https://github.com/FindyFi/discount-eligibility-verifier: one credential type,
// no eligibility rules or status lists.
import { FederationResolver } from './federation.js'
import { resolveIssuerKeys } from './issuer-keys.js'
import { verifyKeyBinding } from './keybinding.js'
import { parseSdJwt, reconstructClaims } from './sdjwt.js'
import { isHttpsUrl, nowSeconds, TransientError, verifyWithJwks } from './util.js'

const ALGS = ['ES256', 'ES384', 'ES512', 'EdDSA']
const SKEW = 60 // seconds of clock difference to accept

// Returns verify(presentation, { nonce, audience }), which resolves to
//   { outcome: 'accepted', claims, issuer }
//   { outcome: 'rejected', reason }  the credential isn't valid or trusted
//   { outcome: 'error', reason }     could not check now, trying again may help
//
// With `checkFederation` off, any https issuer is accepted: only for testing.
export function createVerifier({ vct, claims: wanted, trustAnchor, checkFederation = true, fetch: fetcher = fetch }) {
  const federation = new FederationResolver({ trustAnchors: [{ entityId: trustAnchor }], fetch: fetcher })

  async function issuerKeys(iss) {
    if (!isHttpsUrl(iss)) throw new Error(`Issuer ${JSON.stringify(iss)} is not an https address`)
    if (!checkFederation) {
      return resolveIssuerKeys({ entityId: iss, metadata: {} }, { fetch: fetcher, allowJwtVcIssuerMetadata: true })
    }
    const chain = await federation.resolve(iss)
    if (chain.ok) return resolveIssuerKeys(chain, { fetch: fetcher })
    const message = `Issuer is not trusted: ${chain.errors.join('; ')}`
    throw chain.transient && (await federation.membership(iss)) !== 'not_member' ? new TransientError(message) : new Error(message)
  }

  async function check(presentation, { nonce, audience }) {
    const parsed = parseSdJwt(presentation)
    const { header, payload } = parsed
    if (header.typ !== 'dc+sd-jwt') throw new Error(`Unexpected typ ${JSON.stringify(header.typ)}`)
    if (payload.vct !== vct) throw new Error(`Credential type ${JSON.stringify(payload.vct)} is not accepted here`)

    const now = nowSeconds()
    if (typeof payload.exp !== 'number' || payload.exp + SKEW < now) throw new Error('Credential has expired')
    for (const claim of ['iat', 'nbf']) {
      if (payload[claim] !== undefined && !(payload[claim] - SKEW <= now)) throw new Error('Credential is not valid yet')
    }
    if (payload.status !== undefined) throw new Error('Credential has a revocation status, which is not supported')

    if (!parsed.kbJwt) throw new Error('Presentation has no key binding')
    await verifyKeyBinding(parsed.kbJwt, payload.cnf, parsed.presentedSdJwt, payload._sd_alg ?? 'sha-256', {
      nonce,
      audience,
      allowedAlgs: ALGS,
      clockSkewSeconds: SKEW
    })

    const keys = (await issuerKeys(payload.iss)).flatMap(({ jwks }) => jwks.keys)
    if (!keys.length) throw new TransientError(`No credential signing keys found for ${payload.iss}`)
    await verifyWithJwks(parsed.issuerJwt, { keys }, ALGS)

    const { claims } = reconstructClaims(parsed)
    const missing = wanted.filter(name => claims[name] === undefined)
    if (missing.length) throw new Error(`Not disclosed: ${missing.join(', ')}`)
    return { claims: Object.fromEntries(wanted.map(name => [name, claims[name]])), issuer: payload.iss }
  }

  return async function verify(presentation, expected) {
    try {
      return { outcome: 'accepted', ...(await check(presentation, expected)) }
    }
    catch (error) {
      return { outcome: error instanceof TransientError ? 'error' : 'rejected', reason: error.message }
    }
  }
}
