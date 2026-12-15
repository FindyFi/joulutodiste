// Runs pukki.joulu.todiste.fi: Santa's page and the credential verifier.
import { host, issuerUrl, privateKey, trustAnchor, verifierPort, verifierUrl } from './src/config.js'
import { createVerifierApp } from './src/verifier-app.js'

const key = privateKey('JOULU_VERIFIER_KEY')
const checkFederation = process.env.JOULU_FEDERATION_CHECK !== 'off'
if (!checkFederation) {
  console.warn('JOULU_FEDERATION_CHECK=off: a Joulutodiste from ANY issuer is accepted. For testing only.')
}

const app = await createVerifierApp({ issuerUrl, verifierUrl, trustAnchor, key, checkFederation })
app.listen(verifierPort, host, error => {
  if (error) throw error
  console.log(`Verifier ${verifierUrl} is listening on ${host}:${verifierPort}, trusting ${checkFederation ? trustAnchor : 'any issuer'}`)
})
