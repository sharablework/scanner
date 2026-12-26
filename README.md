<div align="center">
  <a href="https://sharable.work/security">
    <picture>
      <source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/sharablework/.github/main/assets/sharable-lockup-dark.svg"/>
      <source media="(prefers-color-scheme: light)" srcset="https://raw.githubusercontent.com/sharablework/.github/main/assets/sharable-lockup-light.svg"/>
      <img alt="Sharable Security Scanner" src="https://raw.githubusercontent.com/sharablework/.github/main/assets/sharable-lockup-light.svg" width="260"/>
    </picture>
  </a>

  <h3>Sharable Security Scanner</h3>
  <p>
    Free, Apache-2.0 security scanner (CLI, Web UI, API &amp; GitHub Action) for vibe-coded apps built on <strong>Lovable, Bolt, v0, Replit, Base44 &amp; Supabase</strong>.
  </p>

  <p>
    <a href="https://scan.sharable.work"><img alt="Live Web Scanner" src="https://img.shields.io/badge/Try_Web_Scanner-scan.sharable.work-ff5c8a?style=for-the-badge&logoColor=white"/></a>
    <a href="./LICENSE"><img alt="License: Apache-2.0" src="https://img.shields.io/badge/License-Apache_2.0-22d98a?style=for-the-badge&logoColor=280f32"/></a>
    <a href="#github-action-code-scanning-sarif"><img alt="SARIF 2.1.0" src="https://img.shields.io/badge/SARIF_2.1.0-a8329b?style=for-the-badge&logoColor=white"/></a>
    <a href="https://sharable.work/security"><img alt="Security & IT" src="https://img.shields.io/badge/sharable.work%2Fsecurity-5d2182?style=for-the-badge&logoColor=white"/></a>
    <a href="https://github.com/sharablework/scanner/discussions"><img alt="Discussions" src="https://img.shields.io/badge/Discussions-ffc45e?style=for-the-badge&logoColor=280f32"/></a>
  </p>
</div>

---

## Why this exists

AI app builders make it easy to ship a working prototype in 20 minutes - and just as easy to ship a public PostgREST table with missing Postgres Row-Level Security (RLS), a client-only admin check, or a leaked service key.

**Sharable Security Scanner** audits live URLs, local folders, ZIP exports, GitHub repositories, and Lovable workspaces (including Free & Pro accounts via localhost OAuth) in seconds - with **zero PII stored** and standard **SARIF 2.1.0** output for GitHub Code Scanning.

## What it checks

- **Passive backend probes (zero PII):** detects exposed Supabase PostgREST tables, permissive GoTrue auth settings, and open public endpoints without downloading user data.
- **Static SQL, RLS & Edge Function analysis:** parses migrations, `types.ts`, `config.toml`, client bundles, and sourcemaps to catch missing RLS, overly broad policies (`USING (true)`), unauthenticated functions, and hardcoded keys.
- **Live DB drift & Lovable MCP adapter:** read-only SQL guard + localhost OAuth for all Lovable plans (`--lovable`) or workspace API key (`LOVABLE_API_KEY`).
- **Actionable reporting:** A-F security grade, terminal table, JSON, Markdown, and SARIF 2.1.0 for CI/CD.

---

## GitHub Action (Code Scanning SARIF + PR Security Scorecard)

Run the scanner on every pull request to post an in-place **Security Scorecard comment** (updated on each push, never spammed) and surface findings directly in GitHub's **Security -> Code scanning** tab:

```yaml
name: Vibe-Code Security Scan

on:
  pull_request:
  push:
    branches: [main]

permissions:
  contents: read
  pull-requests: write
  security-events: write

jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4

      - name: Run Sharable Security Scanner
        uses: sharablework/scanner@v0.2.0
        with:
          target: .
          format: sarif
          out: sharable-scan.sarif
          comment-on-pr: "true"
          fail-on: high
          no-live-probes: "true"

      - name: Upload SARIF to GitHub Code Scanning
        if: always()
        uses: github/codeql-action/upload-sarif@v3
        with:
          sarif_file: sharable-scan.sarif
```

You can also point `target` at a deployed preview URL (e.g. `https://my-app.lovable.app`) and set `no-live-probes: "false"` to include passive PostgREST / GoTrue checks.

### Add a Security Badge to Your README

Let users and contributors know your app is checked for missing Postgres RLS policies, exposed tables, and leaked keys on every PR:

```markdown
[![RLS Checked by Sharable](https://img.shields.io/badge/RLS_Checked_by-Sharable_Scanner-22d98a?style=flat-square&logo=shield&logoColor=white)](https://scan.sharable.work?utm_source=readme_badge&utm_medium=badge)
```

[![RLS Checked by Sharable](https://img.shields.io/badge/RLS_Checked_by-Sharable_Scanner-22d98a?style=flat-square&logo=shield&logoColor=white)](https://scan.sharable.work?utm_source=readme_badge&utm_medium=badge)

---

## Quick start (CLI & Web UI)

Requires Node 24+ and pnpm 12+.

```sh
pnpm install
FAKE_LOVABLE=1 pnpm dev   # API on http://localhost:4100 (with built-in demo & FakeLovableServer)
pnpm dev:web              # Web UI on http://localhost:5174
```

### CLI examples

```sh
pnpm scan https://my-app.lovable.app
pnpm scan ./my-v0-or-bolt-app --format md --out audit.md
pnpm scan owner/repo --format sarif --out report.sarif --fail-on high
pnpm scan --lovable                   # Free/Pro/Business/Enterprise via Lovable MCP
```

## What is inside

| Package / App | Role |
| :--- | :--- |
| `packages/app-ir` | Shared normalized `AppIR` schema, SSRF-hardened URL/bundle/sourcemap fetcher, GitHub & ZIP/folder ingestors, and Supabase SQL / `types.ts` / `config.toml` parsers |
| `packages/lovable` | Dedicated Lovable adapter: MCP client (`https://mcp.lovable.dev`) with strict read-only SQL guard + localhost OAuth for all Lovable plans, REST API client (`https://api.lovable.dev/v1`), live Postgres RLS introspection, and `FakeLovableServer` |
| `packages/scanner` | 3-layer rule engine (live URL/PostgREST zero-PII probes, static SQL/RLS/Edge Functions/client auth, live DB drift), A-F scoring, SARIF 2.1.0 / Markdown / JSON reporters, and HMAC-signed Sharable migration handoff tokens |
| `apps/api` | Stateless Hono API (local Node server + AWS Lambda handler in `src/lambda.ts`) |
| `apps/web` | Sharable-branded standalone web app built for **AWS Amplify** (`amplify.yml`) |
| `apps/cli` | Standalone CLI (`pnpm scan`) supporting live URLs, directories, ZIPs, GitHub repos, and `--lovable` |

## Verify

```sh
pnpm test
pnpm typecheck
pnpm lint
pnpm build:web
```

---

## Ready to move off fragile generated code?

You can use this scanner forever with zero strings attached. If your team wants governed business apps built from reusable building blocks instead of piles of generated code - with platform-enforced RLS, Slack unfurls, mobile apps, and MCP built in - take a look at [**Sharable (`sharablework/platform`)**](https://github.com/sharablework/platform) or [**sharable.work/security**](https://sharable.work/security).

## Contributing & License

- Looking to add a check for **Base44, Bolt, v0, Replit, or Supabase**? Browse [`good first issue`](https://github.com/sharablework/scanner/issues?q=is%3Aissue+is%3Aopen+label%3A%22good+first+issue%22) or open a PR!
- Licensed under the **Apache License 2.0** - see [`LICENSE`](LICENSE) and [`NOTICE`](NOTICE).
- Trademarks and brand assets are governed by [`TRADEMARKS.md`](TRADEMARKS.md).
- Contributions require agreeing to [`CLA.md`](CLA.md) (see [`CONTRIBUTING.md`](CONTRIBUTING.md)).
