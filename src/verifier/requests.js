// Requests for a presentation, kept in memory until a while after they end.
import { randomBytes } from 'node:crypto'

const LIFETIME_MS = 10 * 60 * 1000 // as long as Santa's page waits
const KEEP_MS = 5 * 60 * 1000
const MAX_REQUESTS = 5000

const random = () => randomBytes(24).toString('base64url')

export function createRequests({ now = Date.now } = {}) {
  const byId = new Map()
  const byState = new Map()

  function sweep() {
    for (const [id, request] of byId) {
      if (request.expiresAt + KEEP_MS > now()) break // the map is in order of creation
      byId.delete(id)
      byState.delete(request.state)
    }
  }
  setInterval(sweep, 60_000).unref()

  const current = request => {
    if (request?.status === 'pending' && request.expiresAt <= now()) request.status = 'expired'
    return request
  }

  return {
    // `id` is for Santa's page only. The wallet knows the request by `state`, so
    // someone who sees the QR code can't read the result.
    create() {
      sweep()
      if (byId.size >= MAX_REQUESTS) throw new Error('Too many open requests')
      const request = { id: random(), state: random(), nonce: random(), status: 'pending', expiresAt: now() + LIFETIME_MS }
      byId.set(request.id, request)
      byState.set(request.state, request)
      return request
    },
    byId: id => current(byId.get(id)),
    byState: state => current(byState.get(state))
  }
}
