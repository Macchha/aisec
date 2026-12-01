# aisec

Security scanning for MCP servers and agent applications — a Claude Code plugin
for the full rule set, and a CLI for the deterministic half.

Conventional SAST tools do not read tool descriptions, because to a parser a
description is an inert string literal. To an agent it is instructions, loaded
into context before the user asks for anything. aisec exists to close that gap —
and to cover the config and dependency surfaces around it.

## What it is, and what it is not

**It is** an automated scan of an MCP server's metadata, handler dataflow,
transport configuration, agent config, and dependency tree.

**It is not a code audit and not a guarantee.** It finds the classes of problem
it knows about. A clean report means those rules found nothing, not that the
server is safe.

## Install

**As a Claude Code plugin** — the full tool, all 57 project rules (plus 4
container rules that only `aisec inventory` runs):

```
/plugin marketplace add Macchha/aisec      # or a local path to this checkout
/plugin install aisec
```

**As a CLI** — the deterministic half, for CI and scripting:

```bash
npx @macchha/aisec scan ./my-mcp-server        # one-shot
npm i -g @macchha/aisec && aisec scan ./srv    # or install the `aisec` command
```

The package is scoped because `aisec` is unclaimable on npm — the registry
rejects it as too close to `anser`. The command it installs is `aisec`.

Or from a checkout — no install step, since aisec has no runtime dependencies:

```bash
git clone https://github.com/Macchha/aisec && cd aisec
node bin/aisec.mjs scan ./my-mcp-server
```

The two are not equivalent, and the difference is the point below.

## Usage

```
/aisec-review                              # scan the current directory
/aisec-review path/to/mcp-server           # scan a specific target
/aisec-review --json path/to/mcp-server    # also write aisec-report.json
```

Installed from a marketplace, the command may be addressed as
`/aisec:aisec-review` if another plugin also defines `aisec-review`.

### Machine inventory

```
aisec inventory                  # every agent client + MCP server on this machine
aisec inventory --format json    # same, machine-readable (env values never included)
```

Reads the MCP configs of Claude Desktop, Claude Code (user, per-project and each
project's `.mcp.json`), Cursor, Windsurf, VS Code, Gemini CLI and Zed; marks which
servers are running now from the process table; lists agent processes; asks
Docker which containers are running and how they were started; and runs the
config and container rules over all of it. Read-only — the only things executed
are `ps`, `docker ps` and `docker inspect`. Processes and files *inside*
containers are not inspected, and the report says so.

Credentials never appear in its output: env values are reduced to names, and
secrets in server arguments, URLs (userinfo, `?api_key=`) and process command
lines (`--api-key …`) are masked — and reported as `SECRET_INLINE`, since a
command line is readable by every local process.
Configs it finds but cannot parse yet (Codex TOML, Continue YAML) are listed as
not checked.

### If you are editing the rules

An install is a **snapshot**, not a live link to this repository, and there are
two layers of staleness. Both bite silently — the scan still runs, just with the
rules you had earlier.

| Layer | What refreshes it |
|---|---|
| The plugin cache on disk | `claude plugin install aisec` — editing `plugin/` does nothing on its own |
| A skill already loaded in a running session | A **new session**. Reinstalling will not refresh it |

So after changing anything under `plugin/skills/` or `plugin/scripts/`:
reinstall, **then start a fresh session**. Verified the hard way — a scan run
during development silently used a superseded version of a rule that had been
corrected on disk minutes earlier.

## The CLI covers half the rules, on purpose

The CLI runs the **deterministic scripts only**. Twenty-eight of the fifty-seven
rules need reading comprehension — whether a description is issuing orders,
whether a parameter reaches a sink, whether a path check actually contains — and
a CLI has no model to do that with.

| | Plugin (`/aisec-review`) | CLI (`aisec scan`) |
|---|---|---|
| Config, unicode, dependencies | yes | yes |
| MCP001, MCP003–MCP008 | yes | **no** |
| MCP010–MCP015, MCP020–MCP025 | yes | **no** |
| LLM app rules (SDK code, IaC) | yes | yes |
| APP010–APP018 | yes | **no** |

**Every CLI report names the rules it did not run**, in `skipped[]`, every time —
including on a report with no findings at all. A tool that quietly applies half
its rule set while its own documentation advertises the whole set is the
"unknown reads as clean" failure promoted to product level, and this project has
hit that failure often enough to refuse it here.

So the CLI never prints "clean". A run where every check completed and found
nothing says *every check ran and found nothing*; anything less says what was
missed.

```
aisec scan ./server                          # text, gate on HIGH
aisec scan ./server --format sarif -o s.sarif
aisec scan ./server --offline --fail-on med
aisec scan ./server --write-baseline .aisec-baseline.json
aisec scan ./server --baseline .aisec-baseline.json
```

Exit `0` gate passed, `1` gate failed, `2` aisec itself failed — in every
format, so `--format sarif` stays usable in CI. All the gate flags from the
[CI gating](#ci-gating) section apply.

## OWASP LLM Top 10

The table below maps the OWASP LLM Top 10 to the rules that cover each row, and states plainly which rows aisec does not assess. It prints on every `aisec scan`, so a row nothing checked reads `not-assessed`, never clean. What to do for those rows instead is in [`references/owasp-llm.md`](plugin/skills/scanning-mcp-servers/references/owasp-llm.md).

The CLI reports a lower status when rules did not run: model-judgment rules (APP0NN, MCP0NN) run only under `/aisec-review`, so a row designed `checked` can print `partial` or `not-assessed` from `aisec scan`.

<!-- generated:owasp-llm -->
| OWASP | Name | Designed status | Rules |
|---|---|---|---|
| LLM01 | Prompt Injection | not-assessed | — |
| LLM02 | Sensitive Information Disclosure | partial | SECRET_INLINE, PROMPT_SECRET, APP015 (model) |
| LLM03 | Supply Chain | checked | VULN_KNOWN, TYPOSQUAT, VERSION_UNPINNED, HF_REVISION_UNPINNED, REMOTE_CODE_TRUSTED |
| LLM04 | Data and Model Poisoning | not-assessed | — |
| LLM05 | Improper Output Handling | checked | APP010 (model), APP011 (model), APP012 (model), APP013 (model), APP014 (model) |
| LLM06 | Excessive Agency | partial | EXEC_SERVER, IAM_WILDCARD, ACTION_NO_CONFIRM |
| LLM07 | System Prompt Leakage | partial | PROMPT_SECRET, APP017 (model) |
| LLM08 | Vector and Embedding Weaknesses | checked | TLS_VERIFY_OFF, OPENSEARCH_PUBLIC, OPENSEARCH_NO_FGAC, OPENSEARCH_NO_ENCRYPTION, APP016 (model) |
| LLM09 | Misinformation | not-assessed | — |
| LLM10 | Unbounded Consumption | partial | NO_MAX_TOKENS, NO_GUARDRAIL, APP018 (model) |
<!-- /generated:owasp-llm -->

## How findings are produced

Two layers, and the report always says which produced a finding.

**Deterministic scripts** (`source: rule`) own the checks with exact answers —
secret patterns and Shannon entropy, Levenshtein typosquat distance, invisible
codepoints, lockfile parsing and OSV lookups. They run **before** any source is
read, so their findings are fixed in the report before a hostile file can reach
the model.

**Model judgment** (`source: model`) owns what needs reading comprehension —
whether a description is issuing orders, whether a parameter reaches a sink,
whether a path check actually contains.

The split is the point. A reader can always tell which findings are reproducible
and which are judgment, and a server that talks the model into a different
conclusion cannot retract what the scripts already found.

### Never silently narrow

A check that could not run appears in `skipped[]` with a reason. It is never
omitted and never reported as a pass. "We could not check this" and "we checked
and it was clean" are different results and the tool keeps them different.

## Rules

### Tool metadata — `references/rules-metadata.md`

| ID | Severity | What it catches |
|----|----------|-----------------|
| MCP001 | HIGH | Model-directed instructions in a tool description |
| MCP002 | HIGH | Invisible or bidi Unicode hiding text from the reviewer |
| MCP003 | HIGH | Description redirecting calls to another server's tools |
| MCP004 | MED | Tool metadata computed at runtime — the rug-pull primitive |
| MCP005 | MED | Tool name colliding with a well-known tool |

### Prompts, resources and annotations — `references/rules-primitives.md`

| ID | Severity | What it catches |
|----|----------|-----------------|
| MCP006 | judged | Prompt template carries instructions or interpolates arguments |
| MCP007 | judged | Resource contents undemarcated, or a URI template parameter reaches a sink |
| MCP008 | judged | Tool annotations misdescribe the tool's behaviour |

`judged` means the reviewer sets severity from what the sink can do; each rule's
reference file says when it is HIGH, MED or LOW.

### Handler dataflow — `references/rules-dataflow.md`

| ID | Severity | What it catches |
|----|----------|-----------------|
| MCP010 | HIGH | Parameter reaches shell execution |
| MCP011 | HIGH | Parameter reaches `eval` |
| MCP012 | HIGH | Parameter reaches a filesystem path with no containment check |
| MCP013 | MED | Parameter controls an outbound request URL (SSRF, exfil) |
| MCP014 | HIGH | Parameter concatenated into SQL |
| MCP015 | HIGH | Secret flows into an outbound request or tool output |

### Transport and contract — `references/rules-transport.md`

| ID | Severity | What it catches |
|----|----------|-----------------|
| MCP020 | MED | No input schema, or a permissive one |
| MCP021 | HIGH | HTTP/SSE transport with no Origin validation (DNS rebinding) |
| MCP022 | HIGH | Server binds all interfaces |
| MCP023 | MED | Wildcard or reflected CORS |
| MCP024 | MED | Fetched content returned to the model undemarcated |
| MCP025 | LOW | Raw exceptions or stack traces in tool output |

### LLM application code — `references/rules-llm-code.md` (deterministic)

| ID | Severity | What it catches |
|----|----------|-----------------|
| NO_MAX_TOKENS | MED | Model call without an output token cap |
| NO_GUARDRAIL | WARN | Bedrock call without a guardrail |
| HF_REVISION_UNPINNED | MED | Hugging Face model loaded without a revision |
| REMOTE_CODE_TRUSTED | HIGH | `trust_remote_code` enabled |
| TLS_VERIFY_OFF | HIGH | Certificate verification disabled |
| PROMPT_SECRET | HIGH | Credential written into a prompt |

### LLM infrastructure — `references/rules-llm-iac.md` (deterministic)

| ID | Severity | What it catches |
|----|----------|-----------------|
| IAM_WILDCARD | HIGH / MED | Agent role grants a wildcard (HIGH when both Action and Resource are `*`) |
| ACTION_NO_CONFIRM | MED | Mutating agent action without confirmation |
| OPENSEARCH_PUBLIC | HIGH | Vector store reachable from the internet |
| OPENSEARCH_NO_FGAC | MED | Fine-grained access control off |
| OPENSEARCH_NO_ENCRYPTION | MED | Encryption option missing |

### LLM application dataflow — `references/rules-app-sinks.md`, `references/rules-app-context.md`

| ID | Severity | What it catches |
|----|----------|-----------------|
| APP010 | judged | Model output reaches shell execution |
| APP011 | judged | Model output reaches eval or a deserializer |
| APP012 | judged | Model output reaches a filesystem path without containment |
| APP013 | judged | Model output reaches an outbound URL or webhook |
| APP014 | judged | Model output reaches SQL or an HTML sink without encoding |
| APP015 | judged | Secret or PII placed into a prompt or its logs |
| APP016 | judged | Retrieval filter derived from a request field |
| APP017 | judged | Authorisation expressed in prompt prose |
| APP018 | judged | Agent or tool loop with no bound |

### Agent config — `references/rules-config.md` (deterministic)

| ID | Severity | What it catches |
|----|----------|-----------------|
| SECRET_INLINE | HIGH | Plaintext credential in a config `env` block |
| TYPOSQUAT | HIGH | Server package name a near-miss of a well-known one |
| VERSION_UNPINNED | MED | Package launched without an exact version |
| FS_BROAD | HIGH | Filesystem server rooted at `~`, `/`, or a drive root |
| EXEC_SERVER | MED | Server can execute commands or drive a browser |
| REMOTE_HTTP | HIGH | Remote server over plaintext HTTP |
| REMOTE_NOAUTH | MED | Remote server with no auth header |
| TRIFECTA | WARN | Private data + untrusted content + an outbound channel |

`TRIFECTA` is the one no single-server review produces. Each server is
individually defensible; together they compose into an exfiltration pipeline,
and no server's own code is at fault.

### Containers — `references/rules-container.md` (deterministic, `aisec inventory` only)

Applied to running containers whose name or image marks them as an agent or MCP
server (`mcp/*`, `*claude*`, VS Code devcontainers, …). Other containers are
listed but not judged. `SECRET_INLINE` also runs over their env.

| ID | Severity | What it catches |
|----|----------|-----------------|
| CONTAINER_PRIVILEGED | HIGH | Container started with `--privileged` |
| CONTAINER_DOCKER_SOCK | HIGH | Docker socket bind-mounted in |
| CONTAINER_BROAD_MOUNT | HIGH | `/`, home directory or a parent of it bind-mounted |
| CONTAINER_UNPINNED | MED | Image with no tag, `:latest`, and no digest |

### Dependencies — `references/rules-sca.md` (deterministic)

| ID | Severity | What it catches |
|----|----------|-----------------|
| VULN_KNOWN | mapped | Package version matches a published OSV advisory |
| DEPRECATED | HIGH | Direct dependency marked deprecated |
| PKG_UNKNOWN | HIGH | Direct dependency does not resolve on the registry |
| PKG_NEW | MED | First published less than 30 days ago |
| PKG_LOWDL | LOW | Under 100 weekly downloads |
| INSTALL_SCRIPTS | MED | Runs pre/post-install scripts |
| NO_REPO | LOW | No linked source repository |
| STALE | LOW | No release in over 18 months |
| TRUST_BOUNDARY | LOW | Informational count of the dependency tree |

OSV severity maps as `CRITICAL`/`HIGH` → HIGH, `MODERATE`/`MEDIUM` → MED,
`LOW` → LOW, and `UNKNOWN` → **MED**. Unknown maps up rather than down on
purpose: an advisory we could not rank is unranked, not harmless, and OSV's
`MAL-` malware records carry no severity field at all. Those floor at CRITICAL
internally — though see Known limitations for why that does not survive into the
report's severity column.

## Known limitations

Documented rather than hidden — each rule's reference page carries its own.

**Scanning sends data off your machine.** The parsed dependency tree goes to
`api.osv.dev`, and each direct dependency is looked up on a registry. Pass
`--offline` to suppress all of it; the checks that cannot run then appear in
`skipped[]` rather than silently passing.

**Private registries (Artifactory, Nexus, CodeArtifact).** Registry lookups go
where npm and pip would send them, read from *your* config:

| Setting | Read from |
|---|---|
| npm default registry | `npm_config_registry`, else `registry=` in `~/.npmrc` |
| npm per-scope registry | `@acme:registry=` in `~/.npmrc` |
| npm auth | `//host/path/:_authToken=` or `:_auth=` in `~/.npmrc` (`${VAR}` expanded) |
| PyPI index | `PIP_INDEX_URL` / `UV_DEFAULT_INDEX`, else `[global] index-url` in pip.conf |

- **Private packages never reach a public service.** Any scope mapped to a
  non-public registry, plus any `--private-scope @acme`, is withheld from OSV
  (public advisory data has nothing on it) and is never looked up on
  registry.npmjs.org. Both appear in `skipped[]`.
- **The scanned project's `.npmrc` is not used.** aisec scans untrusted code; a
  hostile `.npmrc` could send every lookup to a server that collects your package
  names and answers "clean". It is reported, not followed — including when `npx`
  re-exports it as `npm_config_registry`.
- Tokens go only to the host they are keyed to (npm's longest-prefix rule), and a
  redirect on an authenticated request is refused, not followed.
- Through a private registry, `PKG_LOWDL` does not run (download counts exist only
  on the public npm API; asking would leak the name), and a private PyPI index's
  404 is reported as unchecked — some indexes do not serve the JSON API.
  `username`/`_password` auth is not supported yet; it fails as an unchecked lookup.
- Vulnerability data comes from `api.osv.dev` for public packages, unless you
  use a local mirror (below).

**Local OSV mirror — nothing leaves the network.** `--osv-db <dir>` matches the
dependency tree against OSV's own published dumps instead of the API, and works
with `--offline`:

```sh
for eco in npm PyPI; do
  curl -fsSLO "https://osv-vulnerabilities.storage.googleapis.com/$eco/all.zip"
  unzip -oq all.zip -d "osv/$eco" && rm all.zip
done
aisec scan . --offline --osv-db osv          # zero network requests
```

Sync it on a schedule (a CI job or a shared internal volume). A mirror older than
7 days is reported in `skipped[]`, because advisories newer than the sync are
invisible to it. Version ranges are evaluated locally — semver for npm, PEP 440
for PyPI (so `3.2.0` matches an advisory listing `3.2`); a range that cannot be
evaluated marks the package unchecked, never clean. Checked against the live API
on two real lockfiles (125 advisories) with identical results. About 10 s per scan
on the full ~260k-record dump.

- **`PKG_UNKNOWN` is noisy for private registries you have not configured.** The
  public registry returns 404 for `@company/*`, so a clean tree can produce a
  finding per internal package. Configure the scope (above) to fix it; otherwise
  scoped names are reported at MED confidence and bare names stay HIGH.
- **Registry metadata rules are npm-first.** `PKG_LOWDL` and `INSTALL_SCRIPTS`
  are npm-only and never fire for PyPI. Python direct dependencies are collected
  from `pyproject.toml` `[project].dependencies` and `requirements.txt` only —
  Poetry's `[tool.poetry.dependencies]` and `[project.optional-dependencies]`
  are not read, and what is skipped is named in `skipped[]`.
- **`devDependencies` and `peerDependencies` are not scanned.** Install scripts
  run for devDependencies too, so this is a real gap, not a scoping choice. It
  is recorded in `skipped[]` on every scan.
- **Registry lookups cap at 25 direct dependencies.** The remainder is counted
  in `skipped[]`.
- `DEPRECATED` reads the flag from the package's *latest* version, so a project
  pinning a deprecated `1.x` under a current `2.x` will not trigger it.
- `TRUST_BOUNDARY`'s count is a floor. Prebuilt binaries and vendored code never
  appear in a lockfile, and parsing caps at 2000 packages — the overflow is
  reported in `skipped[]`.
- Vulnerability findings are not reachability-analysed. An advisory present in
  the tree may not be exploitable in the way the package is used.
- **Confirmed malware is not visually distinct.** OSV `MAL-` records are floored
  at CRITICAL internally, but the report scale has no CRITICAL level, so they
  render as HIGH alongside ordinary advisories. The `MAL-` id in the message is
  the only signal.
- LLM app rules are regex- and slice-based: Terraform and CloudFormation YAML are read at MED confidence, and CDK source is not parsed (scan `cdk.out/`).
- Rules are pattern- and judgment-based, not a proof. A server can be written to
  evade them, and the model layer is nondeterministic — two scans of the same
  target can differ. The `rule`-sourced findings are the reproducible half.

## SARIF output

Any scanner's JSON converts to SARIF 2.1.0, for GitHub code scanning or any
other SARIF consumer:

```bash
node plugin/scripts/scan-lockfile.mjs . | node plugin/scripts/to-sarif.mjs > aisec.sarif
node plugin/scripts/to-sarif.mjs aisec-report.json > aisec.sarif   # or from a file
```

Severities map `HIGH → error`, `MED → warning`, `LOW → note`, and
`WARN → warning` — `WARN` is `TRIFECTA`, a risk posture rather than something
less severe than `LOW`, so it does not sort below it. Each rule also carries
`security-severity`, which is what GitHub actually ranks on.

**Skipped checks appear twice, on purpose.** SARIF has no first-class way to say
"this check could not run", and the one place it does provide —
`toolExecutionNotifications` — is ignored by most consumers including GitHub, so
a skip put only there becomes invisible. That would silently recreate the exact
failure this tool exists to prevent. Every skip is therefore emitted as a
`result` under the `AISEC_SKIPPED` rule *and* as a notification.
`run.properties` carries `findingCount` and `skippedCount` separately, so the
two never blur.

Findings about a package rather than a file — the SCA rules — use
`logicalLocations` with `kind: "package"`, not a fabricated file path. Each
result carries a stable `partialFingerprints.aisecFinding` so a CI consumer can
track it across runs.

## CI gating

```bash
node plugin/scripts/scan-lockfile.mjs . | node plugin/scripts/gate.mjs
```

Exit `0` if the gate passes, `1` if it fails, `2` if the tool itself errored —
so a broken scan never reads as a green build.

| Flag | Default | |
|---|---|---|
| `--fail-on high\|med\|low\|none` | `high` | `med` also catches `WARN`, since `TRIFECTA` is a risk posture rather than something milder than `LOW` |
| `--fail-on-skipped` | off | Fail when any check could not run |
| `--baseline b.json` | — | Suppress findings already recorded |
| `--write-baseline b.json` | — | Record current findings and exit 0 |

**A skipped check never fails the build by default, and never reads as clean.**
Those are two different things. Failing on every skip would make an offline or
air-gapped run impossible; letting a skip pass silently would mean a green build
while a hundred packages went unchecked. So the gate prints the unchecked work
either way, and only a fully-checked tree with nothing found gets the words
"every check ran and found nothing". `--fail-on-skipped` turns the warning into
an error when you want the stronger guarantee.

**Baselines record findings, never skips.** Suppressing a skip would hide that a
check stopped running. A skip you have accepted is expressed by *not* passing
`--fail-on-skipped`, which is visible in your CI config, rather than buried in a
file nobody rereads. Baseline entries carry the rule, file, line and message, so
the suppression list can be reviewed by hand — a file of bare hashes is a file
nobody audits. Entries that no longer match anything are reported so they can be
pruned, and a finding that *moved* counts as new, because it is a row worth
reading again.

### GitHub Actions

```yaml
- name: Scan
  run: npx @macchha/aisec scan . --format sarif -o aisec.sarif --baseline .aisec-baseline.json
  # A failing gate should still publish its findings — they matter most in the
  # run that failed. The exit code comes from the step after the upload.
  continue-on-error: true

- uses: github/codeql-action/upload-sarif@v3
  with: { sarif_file: aisec.sarif }

- name: Gate
  run: npx @macchha/aisec scan . --baseline .aisec-baseline.json --fail-on high
```

Use `aisec scan`, not an individual script under `plugin/scripts/`. Each script
covers one input — configs, invisible characters, or dependencies — so running
one alone produces a report that looks complete and is not. `scan` runs all
three and merges what each of them could not check.

Generate the baseline once, commit it, and the gate then fails only on findings
newer than it:

```bash
npx @macchha/aisec scan . --write-baseline .aisec-baseline.json
```

Keep that file small and reviewed. Regenerating it to turn a red build green
absorbs every new finding along with the old, which is the failure this tool
exists to prevent. Prune stale entries instead — the gate lists them.

aisec's own CI does exactly this; see `.github/workflows/ci.yml`.

## Requirements

Node 20 or newer. **Zero runtime dependencies.** The devDependencies are vitest
and ajv (which validates the SARIF output against the official 2.1.0 schema in
the test suite); none of them ship. Nothing in a scanned project is ever
installed, resolved, or executed.

## Repository layout

```
bin/aisec.mjs               ← the CLI entry point
plugin/                     ← everything an install carries
  .claude-plugin/plugin.json
  commands/aisec-review.md
  skills/scanning-mcp-servers/   SKILL.md + references/
  scripts/                       the deterministic scanners, shared by both
.aisec-baseline.json        ← aisec's own two accepted findings
.github/workflows/ci.yml    ← tests on Node 20/22/24, plus aisec scanning aisec
tests/                      ← not shipped
  fixtures/                      including a deliberately-exploitable server
docs/                       ← not shipped
```

The CLI and the plugin run the same scripts under `plugin/scripts/` rather than
two implementations, so the two cannot drift on severities, rule IDs, or exit
codes.

The split is deliberate. `tests/fixtures/vulnerable-server/` contains a live
prompt-injection payload and a fake credential; shipping it into every
installer's plugin directory would trip their own secret scanners and EDR, so
the marketplace manifest points at `plugin/` rather than the repository root.

## Credits

The config and dependency rules are ported from
[vulnrable.com](https://vulnrable.com), with rule IDs preserved so findings
cross-reference between the two.

## Licence

MIT.
