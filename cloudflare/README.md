# Cloudflare dashboard

Deploy from this directory with `npx wrangler deploy`. Keep the existing Cloudflare Access application covering the dashboard hostname, restrict it to administrators, and disable unprotected alternate hostnames. The Worker validates Access JWTs on its API and Google OAuth routes.

The Worker expects the existing D1 binding to be named `DB`. Apply the channel schema to that database before deploying:

```sh
npx wrangler d1 migrations apply DB --remote
```

In the Google Cloud OAuth client, register `https://YOUR_DASHBOARD_HOSTNAME/oauth/google/callback` as an authorized redirect URI. `GOOGLE_CLIENT_ID` and `GOOGLE_CLIENT_SECRET` must remain Cloudflare secrets. Set a separate 32-byte AES key as the `GOOGLE_TOKEN_ENCRYPTION_KEY` secret; the following generates and uploads it without printing it:

```sh
openssl rand -base64 32 | npx wrangler secret put GOOGLE_TOKEN_ENCRYPTION_KEY
```

The Worker also expects `ACCESS_ISSUER`, `ACCESS_AUD`, `BACKEND_URL`, and `BACKEND_API_KEY`; the backend `API_KEY` must match `BACKEND_API_KEY`. Keep existing R2 and Queue bindings configured in the Cloudflare dashboard; this integration does not modify or use them. OAuth state is short-lived and single-use. Refresh tokens are encrypted with AES-256-GCM in D1, with a unique ciphertext and IV per authorized channel. A Cloudflare Access subject owns its channel records; disconnect removes that subject's record without revoking Google access.

The static dashboard tracks job IDs in browser storage. The backend runs separately, and clipping, global analytics, R2 object management, and queue processing remain outside this integration.
