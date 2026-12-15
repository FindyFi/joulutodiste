// OpenID4VP 1.0 requests, signed as a did:web. Based on src/server/oid4vp.ts and
// src/server/did-entity.ts of https://github.com/FindyFi/discount-eligibility-verifier,
// where this kind of request worked in all the wallets tested (Heidi, Hovi,
// Paradym and Toppan).
import { calculateJwkThumbprint, exportJWK, generateKeyPair, importJWK, SignJWT } from 'jose'

const ALGS = ['ES256', 'ES384', 'ES512', 'EdDSA']

// `key` is a private P-256 JWK as JSON. Without one, a temporary key is made.
export async function createRequester({ verifierUrl, vct, claims, key }) {
  let jwk
  if (key) {
    try {
      jwk = JSON.parse(key)
    }
    catch {
      throw new Error('JOULU_VERIFIER_KEY must be a private EC P-256 key as JSON (JWK)')
    }
  }
  else {
    jwk = await exportJWK((await generateKeyPair('ES256', { extractable: true })).privateKey)
  }
  const { kty, crv, x, y, d } = jwk
  if (kty !== 'EC' || crv !== 'P-256' || !x || !y || !d) {
    throw new Error('JOULU_VERIFIER_KEY must be a private EC P-256 key as JSON (JWK)')
  }
  const privateKey = await importJWK({ kty, crv, x, y, d }, 'ES256')
  const publicKeyJwk = { kty, crv, x, y, alg: 'ES256', use: 'sig', kid: await calculateJwkThumbprint({ kty, crv, x, y }) }

  const did = `did:web:${encodeURIComponent(new URL(verifierUrl).host)}`
  const keyId = `${did}#key-1`
  const clientId = `decentralized_identifier:${did}`

  return {
    // Who the wallet may name as the recipient of the presentation. Older
    // wallets leave out the prefix.
    audience: [clientId, did],

    didDocument: {
      '@context': ['https://www.w3.org/ns/did/v1', 'https://w3id.org/security/suites/jws-2020/v1'],
      id: did,
      verificationMethod: [{ id: keyId, type: 'JsonWebKey2020', controller: did, publicKeyJwk }],
      authentication: [keyId],
      assertionMethod: [keyId]
    },

    // The link in the QR code. The request itself is fetched from request_uri.
    walletUrl: ({ state }) => `openid4vp://?${new URLSearchParams({ client_id: clientId, request_uri: `${verifierUrl}/oid4vp/request/${state}` })}`,

    signedRequest({ state, nonce, expiresAt }) {
      return new SignJWT({
        client_id: clientId,
        iss: did,
        aud: 'https://self-issued.me/v2',
        response_type: 'vp_token',
        response_mode: 'direct_post',
        response_uri: `${verifierUrl}/oid4vp/response`,
        nonce,
        state,
        dcql_query: {
          credentials: [{
            id: 'joulutodiste',
            format: 'dc+sd-jwt',
            meta: { vct_values: [vct] },
            claims: claims.map(name => ({ path: [name] }))
          }]
        },
        client_metadata: {
          client_name: 'Joulupukki',
          vp_formats_supported: { 'dc+sd-jwt': { 'sd-jwt_alg_values': ALGS, 'kb-jwt_alg_values': ALGS } }
        }
      })
        .setProtectedHeader({ alg: 'ES256', kid: keyId, typ: 'oauth-authz-req+jwt' })
        .setIssuedAt()
        .setExpirationTime(Math.floor(expiresAt / 1000))
        .sign(privateKey)
    }
  }
}

// The presentations in a vp_token, in any of the shapes wallets send:
// { "<query id>": ["<sd-jwt>"] }, { "<query id>": "<sd-jwt>" }, a string, an
// array, or any of these as a JSON string.
export function extractPresentations(vpToken) {
  if (typeof vpToken === 'string') {
    const text = vpToken.trim()
    if (/^[{["]/.test(text)) {
      try {
        return extractPresentations(JSON.parse(text))
      }
      catch {
        return []
      }
    }
    return text ? [text] : []
  }
  if (vpToken && typeof vpToken === 'object') return Object.values(vpToken).flatMap(extractPresentations)
  return []
}
