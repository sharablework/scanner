# `@sharablework/scanner`

Free, Apache-2.0 CLI for **Sharable Security Scanner** — audit vibe-coded apps built on **Lovable, Bolt, v0, Replit & Supabase** for open database tables, missing Postgres Row-Level Security (RLS), leaked API keys, client-only admin checks, and unauthenticated Edge Functions.

## Quick start

Requires Node.js 24+.

```sh
npx @sharablework/scanner https://my-app.lovable.app
npx @sharablework/scanner ./my-v0-or-bolt-app --format md --out audit.md
npx @sharablework/scanner owner/repo --format sarif --out report.sarif --fail-on high
npx @sharablework/scanner --lovable
```

## Links

- Web Scanner: https://scan.sharable.work
- Source & Docs: https://github.com/sharablework/scanner
- Keep your frontend & offload backend governance to Sharable: https://sharable.work/security
