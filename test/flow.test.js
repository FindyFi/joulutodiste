import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { readFileSync } from 'node:fs'
import { test } from 'node:test'
import { decodeJwt, decodeProtectedHeader, exportJWK, generateKeyPair, importJWK, jwtVerify } from 'jose'
import { createSanta, createWallet, ISSUER, startServices, VERIFIER, ANCHOR } from './helpers.js'

const MATTI = { Etunimi: ' Matti ', Sukunimi: 'Meikäläinen', Kiltti: true }

async function setUp(t, options) {
  const services = await startServices(t, options)
  return { ...services, wallet: createWallet(services), santa: createSanta(services) }
}

async function show({ wallet, santa }, credential, options) {
  const { id, url } = await santa.ask()
  const response = await wallet.present(credential, await wallet.readRequest(url), options)
  assert.equal(response.status, 200)
  return santa.result(id)
}

test('a nice child gets a credential and Santa accepts it', async t => {
  const all = await setUp(t)
  const credential = await all.wallet.getCredential(MATTI)
  assert.deepEqual(await show(all, credential), {
    status: 'accepted', claims: { Etunimi: 'Matti', Sukunimi: 'Meikäläinen', Kiltti: true }
  })
})

test('a naughty child is told apart', async t => {
  const all = await setUp(t)
  const credential = await all.wallet.getCredential({ ...MATTI, Kiltti: false })
  const { status, claims } = await show(all, credential)
  assert.deepEqual([status, claims.Kiltti], ['accepted', false])
})

test('the credential is valid for a year, bound to the wallet and carries a certificate', async t => {
  const { wallet } = await setUp(t)
  const { sdJwt, configuration } = await wallet.getCredential(MATTI)
  const [jwt] = sdJwt.split('~')
  const { iss, vct, iat, exp, cnf, ...rest } = decodeJwt(jwt)
  assert.equal(iss, ISSUER)
  assert.equal(vct, `${ISSUER}/credentials/v1/Joulutodiste.json`)
  assert.ok(Math.abs((exp - iat) / 86400 - 365.5) <= 1)
  assert.ok(cnf.jwk)
  assert.equal(rest.Etunimi, undefined, 'names are selectively disclosable')
  assert.equal(decodeProtectedHeader(jwt).x5c.length, 1)
  const [display] = configuration.credential_metadata.display
  assert.equal(display.locale, 'fi')
  assert.equal(display.text_color, '#0d0342')
  assert.equal(display.background_image.uri, `${ISSUER}/cards/joulutodiste.jpg`)
})

test('an issuer that the trust anchor has not registered is rejected', async t => {
  const all = await setUp(t, { registered: false })
  const { status, claims } = await show(all, await all.wallet.getCredential(MATTI))
  assert.deepEqual([status, claims], ['rejected', undefined])
  assert.match(all.log.at(-1), /Issuer is not trusted/)
})

test('an issuer registered with another key is rejected', async t => {
  const all = await setUp(t)
  all.net.registeredKey = { ...(await exportJWK((await generateKeyPair('ES256')).publicKey)), kid: 'other' }
  assert.equal((await show(all, await all.wallet.getCredential(MATTI))).status, 'rejected')
})

test('a trust anchor that is down is an error, not a rejection', async t => {
  const all = await setUp(t)
  all.net.anchorDown = true
  assert.equal((await show(all, await all.wallet.getCredential(MATTI))).status, 'error')
})

test('with the federation check off, an unregistered issuer is accepted', async t => {
  const all = await setUp(t, { registered: false, checkFederation: false })
  assert.equal((await show(all, await all.wallet.getCredential(MATTI))).status, 'accepted')
})

test('a stolen or changed presentation is rejected', async t => {
  const all = await setUp(t)
  const credential = await all.wallet.getCredential(MATTI)
  const thief = { ...credential, holderKey: (await generateKeyPair('ES256')).privateKey }
  const [jwt, ...disclosures] = credential.sdJwt.split('~')
  const [header, , signature] = jwt.split('.')
  const forged = Buffer.from(JSON.stringify({ ...decodeJwt(jwt), exp: 4102444800 })).toString('base64url')
  const saysNice = Buffer.from(JSON.stringify(['salt', 'Kiltti', true])).toString('base64url')

  const attempts = {
    'another key': [/holder key/, thief],
    'an old nonce': [/nonce/, credential, { nonce: 'old' }],
    'another verifier': [/audience/, credential, { aud: 'decentralized_identifier:did:web:evil.test' }],
    'a changed payload': [/signature verification failed/, { ...credential, sdJwt: [`${header}.${forged}.${signature}`, ...disclosures].join('~') }],
    'a made-up claim': [/does not reference/, { ...credential, sdJwt: [jwt, saysNice, ''].join('~') }],
    'a missing claim': [/Not disclosed/, { ...credential, sdJwt: [jwt, disclosures[0], ''].join('~') }]
  }
  for (const [name, [reason, held, options]] of Object.entries(attempts)) {
    assert.equal((await show(all, held, options)).status, 'rejected', name)
    assert.match(all.log.at(-1), reason, name)
  }
})

test('each request takes one answer, and only its page can read the result', async t => {
  const all = await setUp(t)
  const credential = await all.wallet.getCredential(MATTI)
  const { id, url } = await all.santa.ask()
  assert.equal((await all.santa.result(id)).status, 'pending')
  const request = await all.wallet.readRequest(url)
  assert.ok(!JSON.stringify(request).includes(id))
  await assert.rejects(all.santa.result(request.state), /404/)
  assert.equal((await all.wallet.present(credential, request)).status, 200)
  assert.equal((await all.wallet.present(credential, request)).status, 400)
  assert.equal((await all.santa.result(id)).status, 'accepted')
})

test('a wallet that declines is told apart from an error', async t => {
  const all = await setUp(t)
  for (const [error, status] of [['access_denied', 'declined'], ['invalid_request', 'error']]) {
    const { id, url } = await all.santa.ask()
    const { state, response_uri: uri } = await all.wallet.readRequest(url)
    await all.fetch(uri, { method: 'POST', body: new URLSearchParams({ state, error }) })
    assert.equal((await all.santa.result(id)).status, status)
  }
})

test('the request is signed with the key in the DID document', async t => {
  const { wallet, santa, fetch } = await setUp(t)
  const { jwt } = await wallet.readRequest((await santa.ask()).url)
  const document = await (await fetch(`${VERIFIER}/.well-known/did.json`)).json()
  const { kid } = decodeProtectedHeader(jwt)
  const { publicKeyJwk } = document.verificationMethod.find(method => method.id === kid)
  const { payload } = await jwtVerify(jwt, await importJWK(publicKeyJwk))
  assert.equal(payload.client_id, `decentralized_identifier:${document.id}`)
  assert.equal(document.id, 'did:web:pukki.test')
})

test('the issuer publishes an Entity Configuration for the trust anchor', async t => {
  const { fetch } = await setUp(t)
  const response = await fetch(`${ISSUER}/.well-known/openid-federation`)
  assert.match(response.headers.get('content-type'), /^application\/entity-statement\+jwt/)
  const { iss, sub, authority_hints: hints, jwks, metadata } = decodeJwt(await response.text())
  assert.deepEqual([iss, sub, hints], [ISSUER, ISSUER, [ANCHOR]])
  assert.equal(jwks.keys.length, 1)
  assert.equal(jwks.keys[0].d, undefined)
  assert.equal(metadata.federation_entity.display_name, 'Joulutodiste')
  assert.equal(metadata.federation_entity.information_uri, `${ISSUER}/`)
  assert.ok(metadata.federation_entity.keywords.includes('joulutodiste'))
  assert.deepEqual(metadata.vc_issuer.jwks, jwks)
})

test('nobody can have other contents signed', async t => {
  const { fetch } = await setUp(t)
  const post = body => ({ method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) })
  assert.equal((await fetch(`${ISSUER}/instance/joulu/offers`, post({}))).status, 401)
  for (const answers of [{}, { ...MATTI, Etunimi: '' }, { ...MATTI, Sukunimi: 'x'.repeat(101) }, { ...MATTI, Etunimi: { a: 1 } }]) {
    assert.equal((await fetch(`${ISSUER}/issue`, post(answers))).status, 400)
  }
})

// Issued credentials carry this hash. Once version 1 is in use, don't update the
// hash: publish changes as /credentials/v2/ instead.
test('the published type metadata has not changed', () => {
  const file = readFileSync(new URL('../public/credentials/v1/Joulutodiste.json', import.meta.url))
  assert.equal(createHash('sha256').update(file).digest('base64'), 'Y/Wf4DgS/7ZKI7df4694NynCWnqbvOfBU6sN/p21WdY=')
})

test('both pages have a sharing image of the size they promise', async t => {
  const { fetch } = await setUp(t)
  for (const [origin, live] of [[ISSUER, 'https://joulu.todiste.fi'], [VERIFIER, 'https://pukki.joulu.todiste.fi']]) {
    const html = await (await fetch(`${origin}/`)).text()
    const tag = name => html.match(new RegExp(`<meta (?:property|name)="${name}" content="([^"]*)">`))?.[1]
    assert.equal(tag('og:url'), `${live}/`)
    assert.equal(tag('twitter:card'), 'summary_large_image')
    const image = tag('og:image')
    assert.ok(image.startsWith(`${live}/`), 'sharing services need the full address')
    const response = await fetch(image.replace(live, origin))
    assert.equal(response.headers.get('content-type'), 'image/jpeg')
    const jpeg = Buffer.from(await response.arrayBuffer())
    const frame = jpeg.indexOf(Buffer.from([0xff, 0xc0])) // start of frame: height at +5, width at +7
    assert.deepEqual([jpeg.readUInt16BE(frame + 7), jpeg.readUInt16BE(frame + 5)], [1200, 630])
    assert.deepEqual([tag('og:image:width'), tag('og:image:height')], ['1200', '630'])
  }
})

test('the pages link to each other and keep the language', async t => {
  const { fetch } = await setUp(t)
  for (const [from, path, to] of [[ISSUER, '/pukki.html', VERIFIER], [VERIFIER, '/index.html', ISSUER]]) {
    assert.match(await (await fetch(`${from}/`)).text(), new RegExp(path))
    for (const search of ['', '?lang=sv']) {
      const response = await fetch(`${from}${path}${search}`, { redirect: 'manual' })
      assert.equal(response.headers.get('location'), `${to}/${search}`)
    }
  }
})
