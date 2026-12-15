# Findynet Christmas Credential

Demo: Issue and verify a "naughty or nice" credential using Procivis One Core.

Based on [Procivis One Core API Reference](https://docs.procivis.ch/reference/core/procivis-one-core-api).

Requires Procivis One Core v1.90 (through [credential-agent-procivis](https://www.npmjs.com/package/credential-agent-procivis) 0.1) and Node.js 22 or later.

Test a [running instance](https://joulu.todiste.fi/) with the [Procivis Wallet](https://www.procivis.ch/components/procivis-one-wallet).

## Trial: issuing with oid4vci-issuer

With `JOULU_ISSUE_VIA=oid4vci`, credentials are issued by an [oid4vci-issuer](https://github.com/FindyFi/oid4vci-issuer) instance instead of Procivis. Santa's page still verifies with Procivis. The default is `procivis`.

To try it with real wallets, install `cloudflared`, run `npm ci` in a checkout of oid4vci-issuer next to this one (or set `OID4VCI_ISSUER_DIR`), and run this with the usual `JOULU_*` variables:

```sh
npm run trial               # with a self-signed x5c certificate, which Paradym needs
npm run trial -- --no-x5c   # without it, if Procivis refuses the certificate
```

It opens two temporary public tunnels, one for the issuer and one for this app, and prints the address to open. The issuer's address and key are new on every start, so credentials can be verified only while the same trial is running.

If Cloudflare's temporary tunnels don't work, point your own https addresses at ports 9637 (the app) and 4017 (the issuer), and set them as `TRIAL_APP_URL` and `TRIAL_ISSUER_URL`, without a trailing slash.

On its first start it creates a credential schema and a proof schema in Procivis for verifying these credentials.
