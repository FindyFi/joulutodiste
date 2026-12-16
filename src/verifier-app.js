// pukki.joulu.todiste.fi: Santa's page, and the OpenID4VP verifier behind it.
import { fileURLToPath } from 'node:url'
import express from 'express'
import { CLAIMS, vctOf } from './credential-type.js'
import { jsonErrors } from './errors.js'
import { createRequester, extractPresentations } from './verifier/oid4vp.js'
import { createRequests } from './verifier/requests.js'
import { createVerifier } from './verifier/verify.js'

const publicDir = fileURLToPath(new URL('../public', import.meta.url))

export async function createVerifierApp({ issuerUrl, verifierUrl, trustAnchor, key, checkFederation = true, fetch, log = console.log }) {
  const vct = vctOf(issuerUrl)
  const requester = await createRequester({ verifierUrl, vct, claims: CLAIMS, key })
  const verify = createVerifier({ vct, claims: CLAIMS, trustAnchor, checkFederation, fetch })
  const requests = createRequests()

  const app = express()
  app.disable('x-powered-by')
  app.use(['/verify', '/status', '/oid4vp'], (req, res, next) => {
    res.set('Cache-Control', 'no-store')
    next()
  })

  // For Santa's page

  app.post('/verify', (req, res) => {
    const request = requests.create()
    res.json({ id: request.id, url: requester.walletUrl(request) })
  })

  // status: pending, accepted (with claims), rejected, declined, error or expired
  app.get('/status/:id', (req, res) => {
    const request = requests.byId(req.params.id)
    if (!request) return res.status(404).json({ error: 'Unknown request' })
    const status = request.status === 'checking' ? 'pending' : request.status
    res.json({ status, claims: request.claims })
  })

  // For wallets

  app.use('/oid4vp', (req, res, next) => {
    res.set('Access-Control-Allow-Origin', '*') // wallets that run in a browser
    next()
  })

  app.get('/oid4vp/request/:state', async (req, res) => {
    const request = requests.byState(req.params.state)
    if (request?.status !== 'pending') return res.status(404).json({ error: 'invalid_request' })
    res.type('application/oauth-authz-req+jwt').send(await requester.signedRequest(request))
  })

  app.post('/oid4vp/response', express.urlencoded({ extended: false, limit: '200kb' }), express.json({ limit: '200kb' }), async (req, res) => {
    const { state, vp_token: vpToken, error } = req.body ?? {}
    const request = requests.byState(state)
    if (request?.status !== 'pending') {
      return res.status(400).json({ error: 'invalid_request', error_description: 'Unknown or finished request' })
    }
    if (error) {
      request.status = error === 'access_denied' ? 'declined' : 'error'
      log(`Wallet error: ${String(error).slice(0, 100)}`)
      return res.json({})
    }
    request.status = 'checking' // each request takes one answer
    const presentations = extractPresentations(vpToken)
    const result = presentations.length === 1
      ? await verify(presentations[0], { nonce: request.nonce, audience: requester.audience })
      : { outcome: 'rejected', reason: `Expected one presentation, got ${presentations.length}` }
    request.status = result.outcome
    request.claims = result.claims
    log(`Presentation ${result.outcome}${result.reason ? `: ${result.reason}` : ` from ${result.issuer}`}`)
    res.json({})
  })

  app.get('/.well-known/did.json', (req, res) => {
    res.set('Access-Control-Allow-Origin', '*').type('application/did+json').send(JSON.stringify(requester.didDocument))
  })

  app.get('/', (req, res) => res.sendFile('pukki.html', { root: publicDir }))
  // The issuer's page is elsewhere: the link to it here works at any address
  app.get('/index.html', (req, res) => {
    res.redirect(`${issuerUrl}/${new URL(req.url, issuerUrl).search}`)
  })
  app.use(express.static(publicDir, { index: false }))
  app.use(jsonErrors)
  return app
}
