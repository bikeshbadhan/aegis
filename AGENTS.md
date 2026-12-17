# AEGIS

Never read `.env`, `.dev.vars` or `.worker-secrets`, directly or through
commands that load them. For Git ignore checks, use filenames only.

Use the project-local Cloudflare CLI (`npx cf`) and `cloudflare.config.ts` for
Cloudflare operations, including authentication, D1 diagnostics and deployment.
If authentication is missing, use `npx cf auth login` and verify the account
with `npx cf auth whoami`. Do not switch to the Wrangler CLI or its credentials.
Wrangler remains a dependency for builds and local SQL parsing.
