import express from "express";
import { agent } from './agent.js'
import { createOffer } from './oid4vci.js'

const config = {
  "server_port": process.env.JOULU_SERVER_PORT || 9627
}

const ISSUE_VIA = process.env.JOULU_ISSUE_VIA || 'procivis'
if (!['procivis', 'oid4vci'].includes(ISSUE_VIA)) {
  throw new Error(`JOULU_ISSUE_VIA must be "procivis" or "oid4vci", not "${ISSUE_VIA}"`)
}
const ISSUE_PROTOCOLS = ['OPENID4VCI_FINAL1']
const VERIFY_PROTOCOLS = ['OPENID4VP_FINAL1']
const MAX_NAME_LENGTH = 100

const app = express();
app.disable('x-powered-by')
app.use(express.json({ limit: '10kb' }))
app.use(express.static('public'))

const isName = value => typeof value === 'string' && value.trim() !== '' && value.length <= MAX_NAME_LENGTH

app.post('/issue', async (req, res) => {
  const { Etunimi, Sukunimi, Kiltti, protocol = ISSUE_PROTOCOLS[0] } = req.body ?? {}
  if (!isName(Etunimi) || !isName(Sukunimi)) {
    return res.status(400).json({ error: 'Missing or invalid claim values' })
  }
  if (!ISSUE_PROTOCOLS.includes(protocol)) {
    return res.status(400).json({ error: 'Unsupported protocol' })
  }
  const values = {
    Etunimi: Etunimi.trim(),
    Sukunimi: Sukunimi.trim(),
    // the form sends a boolean, query strings and older clients a string
    Kiltti: String(Kiltti === true || Kiltti === 'true')
  }
  if (ISSUE_VIA === 'oid4vci') {
    try {
      return res.json(await createOffer({
        etunimi: values.Etunimi,
        sukunimi: values.Sukunimi,
        kiltti: values.Kiltti === 'true'
      }))
    }
    catch (error) {
      console.error('Issuing failed:', error.message)
      return res.status(500).json({ error: 'Failed to create credential offer' })
    }
  }
  const credentialParams = {
    credentialSchemaId: agent.schemas.credential.id,
    issuer: agent.issuer.id,
    issuerKey: agent.issuer.keyId,
    protocol,
    claimValues: agent.schemas.credential.claims.map(claim => ({
      claimId: claim.id,
      value: values[claim.key],
      path: claim.key
    }))
  }
  try {
    const offer = await agent.issueCredential(credentialParams)
    if (offer?.url) {
      return res.json({ url: offer.url, id: offer.id })
    }
  }
  catch (error) {
    console.error('Issuing failed:', error.message)
  }
  res.status(500).json({ error: 'Failed to create credential offer' })
})

app.post('/verify', async (req, res) => {
  const { protocol = VERIFY_PROTOCOLS[0] } = req.body ?? {}
  if (!VERIFY_PROTOCOLS.includes(protocol)) {
    return res.status(400).json({ error: 'Unsupported protocol' })
  }
  const proofParams = {
    proofSchemaId: agent.schemas.proof.id,
    verifier: agent.verifier.id,
    protocol,
    transport: ['HTTP'],
    clientIdScheme: 'did'
  }
  try {
    const request = await agent.requestCredential(proofParams)
    if (request?.url) {
      return res.json({ url: request.url, id: request.id })
    }
  }
  catch (error) {
    console.error('Proof request failed:', error.message)
  }
  res.status(500).json({ error: 'Failed to create credential request' })
})

app.get('/status/:id', async (req, res) => {
  try {
    const status = await agent.getStatus(req.params.id)
    if (status) {
      return res.json(status)
    }
  }
  catch (error) {
    console.error('Status check failed:', error.message)
  }
  res.status(500).json({ error: 'Failed to check status' })
})

// JSON errors without stack traces, e.g. for malformed request bodies
app.use((error, req, res, next) => {
  const status = error.status || error.statusCode || 500
  if (status >= 500) {
    console.error(error)
  }
  res.status(status).json({ error: status < 500 ? 'Bad request' : 'Internal server error' })
})

app.listen(config.server_port, () => {
  console.log(`Server is running on port ${config.server_port}`)
})
