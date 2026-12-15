
import { Agent } from 'credential-agent-procivis'
import procivisSchema from './credentialschema.json' with { type: "json" }
import { verifierSchema } from './oid4vci.js'

// Credentials issued through oid4vci-issuer have their own type to verify
const credentialSchema = process.env.JOULU_ISSUE_VIA === 'oid4vci' ? verifierSchema(procivisSchema) : procivisSchema

const config = {
    "api_base": process.env.JOULU_API_BASE || 'https://procivis.staging.findy.fi/api',
    "api_token": process.env.JOULU_API_TOKEN || '',
    "token_endpoint": process.env.JOULU_TOKEN_ENDPOINT || "https://keycloak.trial.procivis-one.com/realms/trial/protocol/openid-connect/token",
    "client_id": process.env.JOULU_CLIENT_ID || "",
    "client_secret": process.env.JOULU_CLIENT_SECRET || "",
    "server_host": process.env.JOULU_SERVER_HOST || "localhost",
    "issuer_url": process.env.JOULU_ISSUER_HOST || "joulu.todiste.fi",
    "verifier_url": process.env.JOULU_VERIFIER_HOST || "joulu.todiste.fi"
}

const agentParams = {
  api_base: config.api_base
}
const authParams = {}
if (config.api_token) {
  authParams.api_token = config.api_token
}
else if (config.client_id && config.client_secret) {
  authParams.client_id = config.client_id
  authParams.client_secret = config.client_secret
  authParams.token_endpoint = config.token_endpoint
}
else {
  throw new Error('No authentication method configured!')
}
// The agent returns false when a Procivis call fails, after logging the status
// and Procivis's error message. Stop startup there with a clear error instead
// of crashing later on undefined, which made pm2 restart us in a tight loop.
function check(result, what) {
  if (result === false || result == null) {
    throw new Error(`Procivis API call failed: ${what}. Is ${config.api_base} up, and is the token valid?`)
  }
  return result
}

const agent = new Agent(agentParams)
await agent.authenticate(authParams)
await agent.setOrganization(await initOrg())
agent.issuer = await initDID(config.issuer_url)
// agent.verifier = await initDID(config.verifier_url)
agent.verifier = agent.issuer
agent.schemas.credential = await initCredentialSchema()
agent.schemas.proof = await initVerificationSchema()

export { agent }

async function initOrg() {
  const list = check(await agent.getOrganizations({sort: 'createdDate', sortDirection: 'DESC'}), 'list organisations')
  const orgs = list?.values || (Array.isArray(list) ? list : [])

  if (orgs.length === 0) {
    const created = check(await agent.createOrganization({}), 'create organisation')
    console.log('Created organisation:', created.id)
    return { id: created.id }
  }

  for (const org of orgs) {
    const dids = check(await agent.getDIDs({
      organisationId: org.id,
      "didMethods[]": 'WEB',
      name: config.issuer_url
    }), `list DIDs of organisation ${org.id}`)
    if (dids?.values?.length > 0) {
      // console.log(`Found organisation ${org.id} with DID "${config.issuer_url}"`)
      return org
    }
  }
  return orgs[0]
}

async function initKey() {
  let key = {}
  const list = check(await agent.getKeys({ name: config.issuer_url, sort: 'createdDate', sortDirection: 'DESC' }), 'list keys')
  const id = list?.values?.at(0)?.id // use the first returned
  if (id) {
    key = list?.values?.at(0)
  }
  else {
    const data = {
      keyType: 'ECDSA',
      keyParams: {},
      name: config.issuer_url,
      storageType: 'INTERNAL',
      storageParams: {}
    }
    key = check(await agent.createKey(data), 'create key')
    console.log('New key: ', key)
  }
  return key?.id
}

async function initDID(url) {
  const listParams = {
    "didMethods[]": 'WEB',
    name: url,
    sort: 'createdDate',
    sortDirection: 'DESC'
  }
  const list = check(await agent.getDIDs(listParams), `list DIDs named ${url}`)
  const id = list?.values?.at(0)?.id // use the first returned
  let identifier, keyId
  if (id) {
    identifier = check(await agent.getDID(id), `get DID ${id}`)
    keyId = identifier?.did?.keys?.assertionMethod?.at(0)?.id
  }
  else {
    keyId = await initKey()
    const data = {
      name: url,
      method: 'WEB',
      keys: {
        authentication: [keyId],
        assertionMethod: [keyId],
        keyAgreement: [keyId],
        capabilityInvocation: [keyId],
        capabilityDelegation: [keyId]
      },
      params: {
        externalHostingUrl: `https://${url}`
      }
    }
    identifier = await agent.createDID(data)
    if (!identifier?.id) {
      throw new Error(`Could not create DID "${url}".`)
    }
  }
  return { id: identifier?.id, did: identifier?.did?.id, keyId }
}
async function initCredentialSchema() {
  const searchParams = {
    name: credentialSchema.name,
    "exact[]": 'name', // the default matches the start of the name
    "formats[]": credentialSchema.formats[0].format,
    sort: 'createdDate',
    sortDirection: 'DESC'
  }
  const list = check(await agent.getCredentialSchemas(searchParams), 'list credential schemas')
  const id = list?.values?.at(0)?.id // use the first returned
  let schema = {}
  if (id) {
    schema = check(await agent.getCredentialSchema(id), `get credential schema ${id}`)
  }
  else {
    const org = await agent.getOrganization()
    const data = {
      ...credentialSchema,
      organisationId: org.id
    }
    console.log('Creating credential schema with organisationId:', org.id)
    const res = await agent.createCredentialSchema(data)
    if (!res?.id) {
      throw new Error(`Could not create credential schema "${credentialSchema.name}" in organisation ${org.id}.`)
    }
    schema = check(await agent.getCredentialSchema(res.id), `get credential schema ${res.id}`)
  }
  return schema
}

async function initVerificationSchema() {
  const list = check(await agent.getVerificationSchemas({
    name: agent.schemas.credential.name,
    "exact[]": 'name',
    sort: 'createdDate',
    sortDirection: 'DESC'
  }), 'list verification schemas')
  const pid = list?.values?.at(0)?.id // use the first returned
  let schema = {}
  if (pid) {
    schema = check(await agent.getVerificationSchema(pid), `get verification schema ${pid}`)
  }
  else {
    const cs = agent.schemas.credential
    const proofSchema = {
      name: cs.name,
      expireDuration: 0,
      proofInputSchemas: [
       {
        "credentialSchemaId": cs.id,
        "claimSchemas": [
        ]
       }
      ]
    }
    cs.claims.forEach(claim => {
      proofSchema.proofInputSchemas[0].claimSchemas.push({
        id: claim.id,
        required: true
      })
    })
    schema = check(await agent.createVerificationSchema(proofSchema), 'create verification schema')
  }
  return schema
}

async function clearSchemas() {
  let list = await agent.getCredentialSchemas({ name: credentialSchema.name })
  for (const item of list?.values || []) {
    console.log('Delete credential schema: ', JSON.stringify(item, null, 2))
    await agent.deleteCredentialSchema(item.id)
  }
  list = await agent.getVerificationSchemas({ name: credentialSchema.name })
  for (const item of list?.values || []) {
    console.log('Delete verification schema: ', JSON.stringify(item, null, 2))
    await agent.deleteVerificationSchema(item.id)
  }
}
