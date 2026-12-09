# Contributing

Thank you for helping. This project values **accuracy over coverage**: a small set of checks that people can trust is worth more than a long list of noisy ones.

## Getting started

```bash
git clone https://github.com/thanhbk55/web-security-audit.git
cd web-security-audit
npm test
```

Node.js 20 or newer is all you need. There are no dependencies to install, and the test suite does not use the internet: it starts mock DNS, HTTP, HTTPS, RDAP and WHOIS servers on 127.0.0.1.

| Command | What it does |
| --- | --- |
| `npm test` | Run all tests |
| `npm run check` | Validate `SKILL.md` and the repository layout against the Agent Skills specification |
| `npm run docs` | Regenerate `references/checks.md` from the rule registry |
| `npm run examples` | Regenerate the sample reports in `examples/` |
| `npm run locales` | Check every translation against the English source |
| `npm run site` | Build the project site (landing pages and every sample report) into `_site/` |
| `npm run previews` | Regenerate the images in `docs/images/` (needs headless Chrome and ImageMagick) |
| `npm run wsa -- audit example.com` | Run the CLI from the working tree |

## Project principles

Please keep these in mind; pull requests are reviewed against them.

1. **External and passive only.** Public DNS, a TLS handshake, a few ordinary GET requests. No exploitation, brute force, fuzzing, path or subdomain guessing, port scanning or authentication bypass. No checks that need many requests.
2. **Evidence before judgement.** A finding is a *confirmed issue* only with direct evidence. If the evidence is indirect, it is a *potential risk*. If hardening is merely absent, it is a *recommendation*. If the tool cannot tell, it says *could not verify*. Never guess.
3. **No false alarms.** Prefer missing a marginal problem to reporting something that is fine. Every new check needs a test proving it stays quiet on a well-configured site.
4. **Collectors collect, rules judge, locales speak.** Keep network code out of rules and judgement out of collectors. User-facing text lives only in `locales/`.
5. **Zero dependencies.** Runtime and development. If something truly cannot be done without one, open an issue first.
6. **Primary sources.** References point to standards bodies, browser vendors, OWASP, IPA or the software vendor. Version and end-of-life data must cite the vendor.
7. **Untrusted input everywhere.** Anything from the network may be hostile: cap it, sanitise it, escape it on output.

## Adding or changing a check

1. **Rule**: add an object to the right file in `skills/web-security-audit/scripts/lib/rules/`:

   ```js
   {
     id: 'headers.example',            // area.kebab-name, stable forever
     category: 'headers',              // transport | headers | email | dns | web
     refs: ['mdn-example'],            // keys from data/references.mjs
     run(ev, ctx) {
       const gate = httpsGate(ev);     // returns an "unverified" finding when there is nothing to judge
       if (gate) return gate;
       const value = firstHeader(ev, 'example');
       if (!value) return { status: 'recommendation', severity: 'low', variant: 'missing', evidence: [E('Response', 'no Example header')] };
       return { status: 'pass', variant: 'ok', evidence: [E('Example', value)] };
     },
   }
   ```

   `ctx.flags` describes the site (`hasLogin`, `sessionCookies`, `interactive`, `hasMx`, `hstsActive`); use it to weigh severity. `ctx.now` is the audit time; never call `Date.now()` in a rule.

2. **Evidence**: if you need new data, extend a collector in `collect/`. Go through `ctx.guard` and the clients in `net/` for every connection. Store only what the rule needs, sanitised with `clip()`.
3. **Texts**: add `title`, `why`, `fix` and one entry per `variant` to `locales/en.mjs` **and every other file in `locales/`**. If you cannot write one of the languages, say so in the pull request so a speaker can review that text; do not leave English in a translated file. Titles are neutral topic names ("HTTP to HTTPS redirect"), not statements. Texts explain consequences in plain language.
4. **References**: add primary sources to `data/references.mjs`.
5. **Tests**: unit tests in `tests/unit/rules.test.mjs` using `goodEvidence()` plus your change, including the pass case and the "could not verify" case. If you changed a collector, extend `tests/helpers/world.mjs` and the end-to-end tests.
6. **Docs**: run `npm run docs`, and add the check's method and limits to `docs/methodology.md`.

`tests/unit/registry.test.mjs` fails when a variant has no text, a text is unused, locales disagree, or a reference is missing, so you cannot forget a step.

## Updating data

- **End-of-life and vulnerable versions** (`data/eol.mjs`): cite the vendor page in the pull request. Update `EOL_DATA_AS_OF`. Be conservative: no entry is better than a wrong entry.
- **Technology signatures** (`data/signatures.mjs`): a signature must be specific enough not to match unrelated sites. Add a test.
- **DKIM selectors, mail providers, shared platform suffixes**: include a source or a real-world example in the pull request description.

## Adding a language

1. Copy `locales/en.mjs` to `locales/<code>.mjs` and translate every value. Keep keys and `{placeholders}`; leave header names, record types and other literals untranslated; keep every claim exactly as strong as the English (a recommendation stays a recommendation, "could not verify" stays unverified).
2. Optionally export `evidenceTerms` (see `locales/ja.mjs`) so the labels in "what was observed" are translated too.
3. Run `node tools/check-locale.mjs <code>` until it reports OK, and review its "same as English" warnings.
4. Register the locale in `report/i18n.mjs` (`LOCALES`, `EVIDENCE_TERMS`, `DATE_FORMATS` if dates are not written as ISO 8601, and `COLONS` if the language does not write "Label: value" with a plain colon), add a font stack to `report/html.mjs` if the script needs one, and list the code in `references/cli.md` and `SKILL.md`.

The registry test checks completeness. Please have a native speaker review the result; reports go to clients.

## Adding a report template

A template is a different arrangement of the same result (see `report/templates.mjs`). Register it there, add a body function to both `report/markdown.mjs` and `report/html.mjs`, and add its title to every locale. A template may leave detail out, but it must not change a classification, and it must keep the scope, limitations and disclaimer; `tests/unit/report.test.mjs` checks this for every registered template.

## Tests that need the network

None do, and new ones should not either. Use the mock world. For manual checks against real servers, use hosts you own, `example.com`, or services that exist for this purpose such as `badssl.com`.

## Style

- Modern JavaScript (ES modules), no build step, no TypeScript; JSDoc where types help.
- Comments explain why, not what.
- Keep modules small and free of cross-layer imports (rules must not import from `net/` or `collect/`).

## Pull requests

- One topic per pull request, with tests.
- Describe what you observed in the wild that motivated the change.
- By contributing you agree that your contribution is licensed under the MIT Licence.

## Security issues

Do not open public issues for vulnerabilities in this tool. See [SECURITY.md](SECURITY.md).
