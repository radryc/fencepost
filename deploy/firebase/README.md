# Firebase / GCP reference deployment

1. Create or select a Firebase/GCP project (no project IDs are compiled into
   Fencepost source).
2. Enable Firestore Native mode and deploy rules/indexes:

   ```bash
   cd deploy/firebase
   firebase deploy --only firestore
   ```

3. Deploy the control-plane container to Cloud Run (min instances 0, max 1
   instance for SQLite or Firestore as configured). Set runtime configuration
   through environment variables, never compiled defaults:

   ```bash
   gcloud run deploy fencepost-control \
     --image "$FENCEPOST_CONTROL_IMAGE" \
     --region "$REGION" \
     --allow-unauthenticated \
     --min-instances 0 \
     --set-env-vars "FENCEPOST_DOMAIN=$DOMAIN,FENCEPOST_API_URL=https://api.$DOMAIN,FENCEPOST_STORE=firestore,FENCEPOST_GCP_PROJECT=$GCP_PROJECT,FENCEPOST_AUTH_MODE=firebase,FENCEPOST_PLATFORM_ADMINS=admin@example.com"
   ```

4. Build the Web Console static assets with a runtime `config.json`:

   ```bash
   cp web/config.example.json web/config.json
   # edit web/config.json: apiUrl=https://api.$DOMAIN, authMode=firebase,
   # firebase={apiKey,authDomain,projectId,appId,messagingSenderId,provider}
   firebase deploy --only hosting
   ```

   Firebase Hosting rewrites `/api/**` and `/.well-known/fencepost` to the
   `fencepost-control` Cloud Run service; adjust `serviceId`/`region` in
   `firebase.json` for your deployment.

5. Create the operator tenant and invite with the platform admin token:

   ```bash
   fencepost tenant create acme --max-endpoints 25 --control-url https://api.$DOMAIN
   fencepost invite create acme --max-uses 1 --control-url https://api.$DOMAIN
   ```

Supported stores: `memory`, `sqlite`, `monofs`, and `firestore` (`--gcp-project` required for Firestore). Auth modes: `invite` (admin token), `oidc` (`--oidc-issuer`/`--oidc-audience`), and `firebase` (`--gcp-project`; verifies Firebase Auth ID tokens and authorizes platform admins/tenant roles). The static Web Console supports runtime-configured Firebase popup login (`config.json.firebase`) as well as pasting a bearer token. The Firestore adapter currently stores a compact transactional control-plane state document (`fencepost/state`); see docs/testing.md for verification commands and limitations.
