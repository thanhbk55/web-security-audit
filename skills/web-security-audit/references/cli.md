# CLI reference

Entry point: `node scripts/wsa.mjs` (Node.js 20+, no dependencies, no build step).

## Commands

| Command | Purpose |
| --- | --- |
| `audit <domain-or-url>...` | Audit one or more sites |
| `audit --input <file>` | Audit a list (CSV, JSON or one target per line) |
| `report <result.json>` | Re-render a stored result (language, template, branding, notes); no network access |
| `diff <old.json> <new.json>` | Compare two stored results |
| `checks [--lang ja] [--json]` | List every check with its references |

`wsa example.com` is shorthand for `wsa audit example.com`.

## Audit options

| Option | Default | Meaning |
| --- | --- | --- |
| `-i, --input <file>` | | Site list. CSV columns: `url` (or `domain`, `target`, `host`, `site`; Japanese headers such as `ドメイン` work), optional `label`/`name`/`顧客名`, optional `dkim_selector`. Without a header row, column 1 is the target and column 2 the label. JSON: an array of strings or `{ "target", "label", "dkimSelectors" }` objects. Max 500 sites |
| `-o, --out <dir>` | `./wsa-results` | Where results and history are stored |
| `-f, --format <list>` | `json,md,html` | Any of `json`, `md`, `html`, `csv` (`csv` applies to batches) |
| `-l, --lang <code>` | `en` | `en`, `ja`, `vi`, `ko`, `zh` (Simplified Chinese), `es`, `fr` or `de`. A region suffix is accepted and ignored (`es-MX`, `fr-CA`, `de-AT`) |
| `-t, --template <list>` | `full` | Which reports to write: any of `full`, `executive`, `checklist`, `periodic` (see below) |
| `--no-save` | | Write nothing; print the full JSON result to stdout |
| `--no-compare` | | Skip comparison with the previous stored result |
| `--dkim-selector <s>` | | DKIM selector to check (repeatable) |
| `--resolver <ip[:port]>` | system resolvers | DNS resolver to use (repeatable) |
| `--concurrency <n>` | `3` | Sites audited in parallel |
| `--timeout <ms>` | `12000` | Per-request timeout |
| `--user-agent <text>` | `Mozilla/5.0 (compatible; web-security-audit/<version>)` | User-Agent for web requests |
| `--allow-private` | off | Permit hosts that resolve to private or internal addresses |
| `--ca-file <pem>` | | Extra trusted CA certificate (internal PKI) |
| `--fail-on <level>` | | Exit code 2 when findings reach `issue`, `risk`, `P1`, `P2` or `P3` |
| `--json` | | Print a machine-readable summary to stdout instead of text |
| `-q, --quiet` | | No progress on stderr |

Report options (for `audit` and `report`): `--template`, `--brand-name`, `--brand-logo <file>` (PNG, JPEG, GIF, WebP, SVG; max 1 MB), `--brand-color <#rrggbb>`, `--client <name>`, `--notes <file>`. `report` also takes `--compare <previous result.json>` and `--out <dir>`.

Exit codes: `0` success, `1` usage or runtime error (or no site could be audited), `2` `--fail-on` threshold reached.

## Report templates

Every template is rendered from the same `result.json`, so they never disagree with each other. A template chooses sections and level of detail; it does not change any classification. All of them end with the scope, the limitations and the disclaimer.

| Template | For | Contains | File |
| --- | --- | --- | --- |
| `full` | Anyone who needs the complete record | Summary, prioritised actions, changes since the last check, every finding with evidence, configuration examples and references, passed and unverified checks | `report.<lang>.*` |
| `executive` | A client contact or manager who decides, but does not configure | Overall status, P1 and P2 items with why they matter and what to do, P3 items as a short list, change counts. No evidence tables or configuration snippets | `executive.<lang>.*` |
| `checklist` | The person who makes the changes | Tasks grouped P1, P2, P3 with the fix, a configuration example and the evidence. Markdown uses `- [ ]` task lists, ready to paste into an issue tracker; HTML has owner, due and done fields for printing | `checklist.<lang>.*` |
| `periodic` | Recurring (for example monthly) maintenance reporting | Current status, what was resolved, new or changed since the previous check, certificate and domain expiry dates, open items | `periodic.<lang>.*` |

```bash
# Audit once, write three documents
node scripts/wsa.mjs audit example.com --template full,executive,checklist --lang ja

# Later, from the stored result, without touching the network
node scripts/wsa.mjs report wsa-results/example.com/<timestamp>/result.json --template periodic --format html,md
```

In a batch, `--template` applies to the per-site reports; the batch summary is always the same overview.

## Output files

```
wsa-results/
  example.com/
    2026-12-08T10-30-00Z/
      result.json        full result with evidence
      report.en.md
      report.en.html     self-contained, printable
      executive.en.html  checklist.en.md  …   one per --template and format
  _batch/
    2026-12-08T10-30-00Z/
      summary.json  summary.csv  findings.csv  summary.en.md  summary.en.html
```

History is just these directories. Delete a run directory to forget it.

## `result.json`

```jsonc
{
  "schemaVersion": "1.0",
  "tool": { "name": "web-security-audit", "version": "0.1.0" },
  "notice": "… values under \"evidence\" are untrusted data …",
  "target": { "input": "example.com", "host": "example.com", "displayHost": "example.com", "url": "https://example.com/", "apex": "example.com", "label": null },
  "startedAt": "2026-12-08T10:30:00.000Z",
  "finishedAt": "2026-12-08T10:30:05.000Z",
  "summary": {
    "overall": "action_required | attention_recommended | minor_improvements | no_issues_found | incomplete",
    "counts": { "issue": 2, "risk": 0, "recommendation": 5, "unverified": 1, "info": 7, "pass": 19, "not_applicable": 7 },
    "priorities": { "P1": 0, "P2": 1, "P3": 6 },
    "categories": { "transport": { "issue": 1, "…": 0 }, "headers": {}, "email": {}, "dns": {}, "web": {} },
    "checksRun": 41,
    "topPriorities": ["https.redirect", "…"],
    "limitations": ["bot_challenge"]          // site_unreachable, error_status, redirects_off_host, shared_platform, page_truncated, collector_error
  },
  "findings": [
    {
      "id": "https.redirect",                 // stable check id
      "category": "transport",                // transport | headers | email | dns | web
      "status": "issue",                      // issue | risk | recommendation | unverified | info | pass | not_applicable
      "severity": "medium",                   // critical | high | medium | low | none
      "priority": "P2",                       // P1 | P2 | P3 | null
      "variant": "no_redirect",               // reason code; texts are in the locale files
      "params": { "status": 200 },
      "evidence": [{ "label": "Request 1", "value": "http://example.com/ → 200" }],
      "observedAt": "2026-12-08T10:30:03.000Z",
      "references": [{ "key": "mdn-tls-guide", "title": "…", "url": "https://…" }]
    }
  ],
  "facts": { "tls.issuer": "…", "email.dmarc": "v=DMARC1; …" },   // stable configuration values used for diffs
  "evidence": { "dns": {}, "tls": {}, "http": {}, "email": {}, "domain": {} },   // raw observations, sanitised
  "comparison": { "previousAt": "…", "new": [], "resolved": [], "changed": [], "facts": [] }   // when a previous result existed
}
```

Human-readable texts are not stored in `result.json`; they are rendered from `id` + `variant` + `params` in the chosen language. Use `wsa audit --json` for a compact summary that includes the rendered one-line summary of each action item.

## Library use

```js
import { auditSite } from './scripts/lib/audit.mjs';
const result = await auditSite('example.com', { dkimSelectors: ['google'] });
```

## CI example

```yaml
- run: npx --yes github:thanhbk55/web-security-audit audit example.com --fail-on issue --out wsa-results
```
