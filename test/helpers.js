import { createHash } from 'node:crypto'
import { once } from 'node:events'
import { exportJWK, generateKeyPair, SignJWT } from 'jose'
import { loadSigningKey } from 'oid4vci-issuer/src/keys.js'
import { loadX5c } from 'oid4vci-issuer/src/x5c.js'
import { createIssuerApp } from '../src/issuer-app.js'
import { createVerifierApp } from '../src/verifier-app.js'

export const ISSUER = 'https://joulu.test'
export const VERIFIER = 'https://pukki.test'
export const ANCHOR = 'https://anchor.test'

// Both services on local ports, and a fetch that finds them, and a trust
// anchor, at their https addresses.
export async function startServices(t, { registered = true, checkFederation = true, issuerUrl = ISSUER } = {}) {
  const servers = new Map()
  const log = []
  const net = { anchorDown: false, registered }
  const anchor = await createAnchor(net)

  const localFetch = async (url, init) => {
    const { origin, pathname, search } = new URL(url)
    if (origin === ANCHOR) return anchor(pathname, new URLSearchParams(search))
    const server = servers.get(origin)
    if (!server) throw new Error(`No such host: ${origin}`)
    return fetch(`http://localhost:${server.address().port}${pathname}${search}`, init)
  }
  async function listen(url, app) {
    const server = app.listen(0, 'localhost')
    await once(server, 'listening')
    t.after(() => server.close())
    servers.set(url, server)
  }

  async function startIssuer(url) {
    const key = await loadSigningKey('generate')
    const x5c = await loadX5c('generate', { issuer: url, key })
    await listen(url, createIssuerApp({ issuerUrl: url, verifierUrl: VERIFIER, trustAnchor: ANCHOR, key, x5c }))
    return key
  }
  net.issuerKey = await startIssuer(issuerUrl)
  await listen(VERIFIER, await createVerifierApp({
    issuerUrl: ISSUER, verifierUrl: VERIFIER, trustAnchor: ANCHOR, checkFederation, fetch: localFetch, log: line => log.push(line)
  }))
  return { fetch: localFetch, log, net }
}

// An OpenID Federation trust anchor that has registered the issuer, or not
async function createAnchor(net) {
  const { privateKey, publicKey } = await generateKeyPair('ES256')
  const jwk = { ...(await exportJWK(publicKey)), kid: 'anchor' }
  const statement = payload => new SignJWT({ iss: ANCHOR, ...payload })
    .setProtectedHeader({ alg: 'ES256', kid: 'anchor', typ: 'entity-statement+jwt' })
    .setIssuedAt().setExpirationTime('1h').sign(privateKey)
  return async (path, query) => {
    if (net.anchorDown) return new Response('', { status: 503 })
    if (path === '/.well-known/openid-federation') {
      return new Response(await statement({
        sub: ANCHOR,
        jwks: { keys: [jwk] },
        metadata: { federation_entity: { federation_fetch_endpoint: `${ANCHOR}/fetch`, federation_list_endpoint: `${ANCHOR}/list` } }
      }))
    }
    if (path === '/list') return Response.json(net.registered ? [ISSUER] : [])
    if (path === '/fetch' && net.registered && query.get('sub') === ISSUER) {
      return new Response(await statement({ sub: ISSUER, jwks: { keys: [net.registeredKey ?? net.issuerKey.publicJwk] } }))
    }
    return new Response('', { status: 404 })
  }
}

const post = body => ({ method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) })
const form = body => ({ method: 'POST', body: new URLSearchParams(body) })

async function json(response) {
  const body = await response.json()
  if (!response.ok) throw new Error(`${response.status} ${JSON.stringify(body)}`)
  return body
}

export function createWallet({ fetch }) {
  return {
    // Fills in the form and stores the credential, as a real wallet would
    async getCredential(answers, issuerUrl = ISSUER) {
      const { offerUri } = await json(await fetch(`${issuerUrl}/issue`, post(answers)))
      const offer = await json(await fetch(new URL(offerUri).searchParams.get('credential_offer_uri')))
      const issuer = offer.credential_issuer
      const metadata = await json(await fetch(`${issuer}/.well-known/openid-credential-issuer`))
      const [id] = offer.credential_configuration_ids
      const [[grantType, grant]] = Object.entries(offer.grants)
      const { access_token: token } = await json(await fetch(metadata.token_endpoint, form({
        grant_type: grantType, 'pre-authorized_code': grant['pre-authorized_code']
      })))
      const { c_nonce: nonce } = await json(await fetch(metadata.nonce_endpoint, { method: 'POST' }))

      const holder = await generateKeyPair('ES256')
      const proof = await new SignJWT({ nonce })
        .setProtectedHeader({ alg: 'ES256', typ: 'openid4vci-proof+jwt', jwk: await exportJWK(holder.publicKey) })
        .setAudience(issuer).setIssuedAt().sign(holder.privateKey)
      const request = post({ credential_configuration_id: id, proofs: { jwt: [proof] } })
      request.headers.Authorization = `Bearer ${token}`
      const { credentials } = await json(await fetch(metadata.credential_endpoint, request))
      return { sdJwt: credentials[0].credential, holderKey: holder.privateKey, configuration: metadata.credential_configurations_supported[id] }
    },

    // Reads the request behind Santa's QR code
    async readRequest(url) {
      const jwt = await (await fetch(new URL(url).searchParams.get('request_uri'))).text()
      return { jwt, ...JSON.parse(Buffer.from(jwt.split('.')[1], 'base64url')) }
    },

    async present({ sdJwt, holderKey }, request, { nonce = request.nonce, aud = request.client_id } = {}) {
      const kb = await new SignJWT({ nonce, aud, sd_hash: createHash('sha256').update(sdJwt).digest('base64url') })
        .setProtectedHeader({ alg: 'ES256', typ: 'kb+jwt' }).setIssuedAt().sign(holderKey)
      return fetch(request.response_uri, form({ state: request.state, vp_token: JSON.stringify({ joulutodiste: [sdJwt + kb] }) }))
    }
  }
}

export function createSanta({ fetch }) {
  return {
    ask: async () => json(await fetch(`${VERIFIER}/verify`, { method: 'POST' })),
    result: async id => json(await fetch(`${VERIFIER}/status/${id}`))
  }
}

