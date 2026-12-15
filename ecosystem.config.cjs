// pm2 process file: pm2 start ecosystem.config.cjs
// Settings and keys are in .env (see .env.example), never in this file.
const service = (name, script) => ({
  name,
  script,
  cwd: __dirname,
  node_args: '--env-file=.env',
  env: { NODE_ENV: 'production' },
  // Offers and requests are kept in memory: one instance each, no cluster mode.
  exec_mode: 'fork',
  instances: 1,
  // Give up instead of restarting forever if the settings are wrong.
  min_uptime: '10s',
  max_restarts: 5,
  restart_delay: 2000,
  max_memory_restart: '300M',
  // Without this, pm2's own monitoring code swallows errors at startup, and a
  // service that failed to start still shows as online.
  pmx: false,
  time: true
})

module.exports = {
  apps: [
    service('Joulutodiste issuer', 'issuer.js'), // joulu.todiste.fi, port 9627
    service('Joulutodiste verifier', 'verifier.js') // pukki.joulu.todiste.fi, port 9628
  ]
}
