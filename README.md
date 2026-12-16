# Findynet Christmas Credential

Demo: get an "I have been nice" credential in a wallet, and show it to Santa.

| Service | Address | Port | Start |
| --- | --- | --- | --- |
| Issuer | https://joulu.todiste.fi | 9627 | `npm run start:issuer` |
| Verifier (Santa's page) | https://pukki.joulu.todiste.fi | 9628 | `npm run start:verifier` |

The credential is an SD-JWT VC. It is issued with OpenID4VCI 1.0, using [oid4vci-issuer](https://github.com/FindyFi/oid4vci-issuer) as a library, and presented with OpenID4VP 1.0. The verification code in `src/verifier` comes from discount-eligibility-verifier.

Tested with the Heidi, Hovi, Paradym, Procivis One and TOPPAN wallets. The issuer's page links to them: when you have tested another one, add it to `wallets` in `public/index.html`.

## Trust

The issuer publishes an OpenID Federation Entity Configuration at `/.well-known/openid-federation`. The verifier accepts a credential only if the trust anchor, `https://findy.trustregistry.eu`, has issued an Entity Statement for its issuer, and the credential is signed with a key from that chain.

Until `https://joulu.todiste.fi` is registered at the trust anchor, Santa's page rejects every credential. The identifier must match exactly, so register it without a slash at the end. Register it again if `JOULU_ISSUER_KEY` changes.

`JOULU_FEDERATION_CHECK=off` makes the verifier accept credentials from any issuer. Use it only for testing.

## Development

Requires Node.js 22 or later.

```sh
npm ci
npm test
```

Without any settings, the services run at `http://localhost:9627` and `http://localhost:9628` with temporary keys. Wallets on a phone can't reach those addresses, so use the trial for them.

### Trying it with real wallets

```sh
npm run trial
```

This runs both services at temporary public addresses from [localhost.run](https://localhost.run), through `ssh`, and prints the pages to open. The addresses and keys are new every time, so the federation check is off and credentials can be checked only while the same trial is running.

The free addresses are slow and sometimes drop connections. Card images may not load in the wallet. To use your own https addresses instead, point them at ports 9637 (issuer) and 9638 (verifier), and set both `TRIAL_ISSUER_URL` and `TRIAL_VERIFIER_URL`.

### Changing the credential

`public/credentials/v1/Joulutodiste.json` defines the claims, their labels and the look of the card. Issued credentials contain a hash of this file, so don't edit it once v1 is in use: add a v2. A test fails if the file changes.

### Changing the sharing image

`scripts/share-card.html` is the source of the images shown when a link to either page is shared. It says how to make them again.

## Deployment

The server runs the services with pm2 behind nginx. Settings and keys are in `.env`, which is not in git.

### First time

1. Add a DNS record for `pukki.joulu.todiste.fi`, pointing to the same server as `joulu.todiste.fi`.
2. When the name resolves, add it to nginx and get a certificate:

   ```sh
   sudo cp deploy/pukki.joulu.todiste.conf /etc/nginx/conf.d/
   sudo nginx -t && sudo systemctl reload nginx
   sudo certbot --nginx -d pukki.joulu.todiste.fi
   ```

3. Create the settings and keys:

   ```sh
   npm ci
   cp .env.example .env
   npm run keygen
   ```

   Back up `.env` somewhere safe. Keygen keeps keys that are already there.

4. Start the services:

   ```sh
   pm2 start ecosystem.config.cjs
   pm2 save
   ```

5. Register `https://joulu.todiste.fi` at the trust anchor, without a slash at the end.

### Replacing the Procivis version

The old version can keep running during steps 1 and 2. Take the nginx file from GitHub without updating the checkout:

```sh
git fetch
git show origin/main:deploy/pukki.joulu.todiste.conf | sudo tee /etc/nginx/conf.d/pukki.joulu.todiste.conf
```

Then stop the old process before `git pull`, because the new pages don't work with the old server, and continue from step 3:

```sh
pm2 stop Joulutodiste
git pull
```

Keep the stopped process until the new version works: its settings may exist only in pm2. To go back:

```sh
pm2 delete ecosystem.config.cjs
git checkout 4a5bdfd && npm ci
pm2 start Joulutodiste
```

When you no longer need it, run `pm2 delete Joulutodiste` and `pm2 save`.

Santa's page doesn't accept credentials issued by the Procivis version.

### Updating

```sh
git pull && npm ci
pm2 restart ecosystem.config.cjs
```
