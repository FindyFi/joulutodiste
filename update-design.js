// Sends layoutProperties (colors, logo, background image) from
// credentialschema.json to the credential schema already stored in Procivis.
// The server only uses the file when it creates a schema, so run this after
// changing the design:
//
//   npm run update-design
//
// Offers that haven't been accepted yet expire when the schema is updated.
import { agent } from './agent.js'
import credentialSchema from './credentialschema.json' with { type: "json" }

const { id, name } = agent.schemas.credential
const { layoutProperties } = credentialSchema
const result = await agent.api('PATCH', `/credential-schema/v1/${encodeURIComponent(id)}`, {
  layoutProperties: {
    ...layoutProperties,
    // Procivis allows a background color or an image, not both. Omitted fields
    // keep their stored value, so null removes the one that isn't in the file.
    background: { color: null, image: null, ...layoutProperties.background }
  }
})
if (result === false) { // a successful update returns an empty body
  throw new Error(`Could not update the design of credential schema "${name}" (${id}).`)
}
console.log(`Updated the design of credential schema "${name}" (${id}).`)
