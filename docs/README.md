# Adoption dashboard

`index.html` is the public adoption dashboard for the Terminal 3
Build+Scale Agent Micro Grant entry. Live copy:
https://mcp.edgeone.site/share/teek-pqNFmOI8QCpD2EjR

Source of truth is the tool's metering ledger
(`~/.mcp-guard/t3n-ledger.jsonl`); `ledger-snapshot.jsonl` here is the
snapshot the published dashboard was generated from.

## How it updates (daily during the grant window)

1. Regenerate from the ledger:
   `mcp-guard t3n dashboard --out docs/index.html`
   and copy the current ledger to `docs/ledger-snapshot.jsonl`.
2. Commit/push `docs/` so the repo copy stays current.
3. Redeploy the same HTML to the public page and update the live link
   above + in the root README if the URL changes.

## Accounting rules

- **Measured** credits (live mode, balance-delta read from the T3N
  network under a real `did:t3n`) and **estimated** credits (local
  fallback model) are always reported separately, never blended.
- Adoption counts unique DIDs; no self-generated traffic is presented
  as third-party adoption. Dogfooding runs by the maintainer are
  labelled as such in the submission.
