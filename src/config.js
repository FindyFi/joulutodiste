// Settings shared by issuer.js and verifier.js, from JOULU_* environment
// variables. .env.example lists them all.
const env = process.env
const production = env.NODE_ENV === 'production'

// An origin only: both services serve their well-known documents at the root.
export function origin(name, fallback) {
  const value = env[name] || fallback
  if (!URL.canParse(value) || new URL(value).origin !== value) {
    throw new Error(`${name} must be an origin such as https://joulu.todiste.fi, without a path or a trailing slash`)
  }
  return value
}

// A private key, or undefined in development, where a temporary one is made.
export function privateKey(name) {
  if (!env[name] && production) {
    throw new Error(`${name} is not set. Run npm run keygen to make the keys.`)
  }
  return env[name] || undefined
}

export const host = env.JOULU_HOST || 'localhost' // nginx runs on the same machine
export const issuerPort = env.JOULU_ISSUER_PORT || 9627
export const verifierPort = env.JOULU_VERIFIER_PORT || 9628
export const issuerUrl = origin('JOULU_ISSUER_URL', `http://localhost:${issuerPort}`)
export const verifierUrl = origin('JOULU_VERIFIER_URL', `http://localhost:${verifierPort}`)
export const trustAnchor = origin('JOULU_TRUST_ANCHOR', 'https://findy.trustregistry.eu')
