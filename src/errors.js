// JSON errors without stack traces, e.g. for malformed request bodies
export function jsonErrors(error, req, res, next) {
  if (res.headersSent) return next(error)
  const status = error.status || error.statusCode || 500
  if (status >= 500) {
    console.error(error)
  }
  res.status(status).json({ error: status < 500 ? 'Bad request' : 'Internal server error' })
}
