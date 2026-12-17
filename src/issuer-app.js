// joulu.todiste.fi: the page for getting a Joulutodiste, and the OpenID4VCI
// issuer (https://github.com/FindyFi/oid4vci-issuer) that wallets talk to.
import { randomUUID } from 'node:crypto'
import { fileURLToPath } from 'node:url'
import express from 'express'
import { createApp } from 'oid4vci-issuer/src/app.js'
import { createOfferHandlers } from 'oid4vci-issuer/src/offers.js'
import { createSigners } from 'oid4vci-issuer/src/signers.js'
import { createStore } from 'oid4vci-issuer/src/store.js'
import { CLAIMS, CONFIGURATION_ID, TYPE_PATH, credentialConfiguration, issuerDisplay, typeMetadata, vctOf } from './credential-type.js'
import { jsonErrors } from './errors.js'

const MAX_NAME_LENGTH = 100
const publicDir = fileURLToPath(new URL('../public', import.meta.url))

const isName = value => typeof value === 'string' && value.trim() !== '' && value.length <= MAX_NAME_LENGTH

// `key` and `x5c` are what oid4vci-issuer's loadSigningKey and loadX5c return.
export function createIssuerApp({ issuerUrl, verifierUrl, trustAnchor, key, x5c, logRequests = false }) {
  const credentialConfigurationsSupported = { [CONFIGURATION_ID]: credentialConfiguration(issuerUrl) }
  const sdJwt = { issuer: issuerUrl, key, x5c }
  const store = createStore()

  // The OpenID Federation Entity Configuration, which the trust anchor needs
  // for registering this issuer. Entity identifiers are always https.
  const federation = issuerUrl.startsWith('https:')
    ? {
        entityMetadata: {
          organization_name: 'Findynet',
          organization_uri: 'https://findynet.fi/',
          description: 'Olen ollut kiltti -todiste joulupukille näytettäväksi',
          homepage_uri: `${issuerUrl}/`,
          information_uri: `${issuerUrl}/`,
          keywords: ['joulutodiste', 'joulu', 'joulupukki', 'kiltti', 'Christmas', 'Santa Claus', 'demo'],
          contacts: ['info@findy.fi']
        },
        authorityHints: [trustAnchor],
        trustMarks: [],
        ttl: 24 * 60 * 60,
        key
      }
    : undefined

  const issuer = createApp({
    credentialIssuer: issuerUrl,
    credentialConfigurationsSupported,
    // Its own endpoint for creating offers would sign anything. Nobody gets this
    // token, so offers are made only through /issue below.
    coordinatorToken: randomUUID(),
    sdJwt,
    federation,
    display: issuerDisplay(issuerUrl),
    store,
    logRequests
  })
  issuer.disable('x-powered-by')

  const { createOffer } = createOfferHandlers({
    store,
    credentialIssuer: issuerUrl,
    checkOffer: createSigners({ credentialConfigurationsSupported, sdJwt }).checkOffer
  })

  const app = express()
  app.disable('x-powered-by')

  app.post('/issue', express.json({ limit: '10kb' }), (req, res, next) => {
    const { Etunimi, Sukunimi, Kiltti } = req.body ?? {}
    if (!isName(Etunimi) || !isName(Sukunimi)) {
      return res.status(400).json({ error: 'Missing or invalid claim values' })
    }
    const validUntil = new Date()
    validUntil.setFullYear(validUntil.getFullYear() + 1) // the page promises one year
    req.params.tenant = 'joulu' // only a part of the offer's address
    req.body = {
      credentialConfigurationId: CONFIGURATION_ID,
      unsignedCredential: {
        vct: vctOf(issuerUrl),
        Etunimi: Etunimi.trim(),
        Sukunimi: Sukunimi.trim(),
        Kiltti: Kiltti === true || Kiltti === 'true'
      },
      disclosable: CLAIMS,
      validUntil: validUntil.toISOString()
    }
    next()
  }, createOffer)

  app.get(TYPE_PATH, (req, res) => {
    res.set('Access-Control-Allow-Origin', '*').type('json').send(typeMetadata(issuerUrl))
  })

  // Santa's page used to be here
  app.get('/pukki.html', (req, res) => {
    res.redirect(`${verifierUrl}/${new URL(req.url, issuerUrl).search}`)
  })

  app.use(express.static(publicDir))
  app.use(issuer)
  app.use(jsonErrors)
  return app
}
