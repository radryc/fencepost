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
     --set-env-vars "FENCEPOST_DOMAIN=$DOMAIN,FENCEPOST_API_URL=https://api.$DOMAIN,FENCEPOST_STORE=sqlite,FENCEPOST_SQLITE_PATH=/var/lib/fencepost/control.db"
   ```

4. Build the Web Console static assets with a runtime `config.json`:

   ```bash
   cp web/config.example.json web/config.json
   # edit web/config.json: apiUrl=https://api.$DOMAIN, authMode=invite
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

Note: `--auth-mode=oidc` verifies OIDC bearer tokens for platform admins and tenant roles, and `--auth-mode=invite` with the admin token covers self-hosted deployments. The Firestore store backend and Firebase SDK browser popup login in the Web Console are still pending milestones; the current binary supports `memory`, `sqlite`, and `monofs` stores.
