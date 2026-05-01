# codeql-sdk Interactive Demo

A single-file, zero-dependency web demo that shows how to use `codeql-sdk` to audit ClawHub-hosted AI skills.

## Open it

```bash
# macOS
open examples/demo/index.html

# Linux
xdg-open examples/demo/index.html

# or just drag index.html into any browser
```

No build step, no server, no dependencies.

## What it demonstrates

- **Live snippet generator** — type or pick a ClawHub skill slug/ref (`clawhub:<slug>`, `clawhub:<slug>@<version>`, or a `https://clawhub.ai/...` URL) and watch CLI / SDK / source-command snippets update instantly.
- **CLI usage** — `npx clawhub-audit audit`, output formats (console / JSON / SARIF), severity filters, `--github-risk`, `--fail-on-high`, `--source-command`.
- **SDK usage** — `auditSkill()`, reporters (`printConsoleReport`, `writeJsonReport`, `writeSarifReport`), `parseSarifFile()`, `parseClawHubSkillRef()`, `resolveSkillSource()`.
- **Security rules** — the 11 CodeQL queries with severity badges.
