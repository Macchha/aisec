# aisec: from scanner to company

**Date:** 2026-11-08
**Status:** Draft, written without a brainstorm (the user said "just start"). Every call below is Claude's, and the user has not agreed to any of it.

## Where aisec is today

- `@macchha/aisec@0.1.0` is on npm. It has 37 rules (18 deterministic, 19 that need model judgment), SARIF output, a CI gate with baselines, a Claude Code plugin, and zero runtime dependencies.
- Its pitch is honesty: anything it could not check goes in `skipped[]` and is never reported as clean.
- Its limit is that it scans **a project you point it at**. It has never answered "what is on this machine?"

## Roadmap already written down, but not built

From `2026-08-24-aisec-v1.2.md` and the parked roadmap brainstorm:

| Item | Source | State |
| --- | --- | --- |
| CRITICAL severity (OSV `MAL-` = malware) | V1.2 §1 | specced, queued |
| Registry response cache (removes the 25-lookup cap) | V1.2 §2 | specced |
| devDeps and peerDeps for the metadata rules | V1.2 §3 | specced |
| Config discovery breadth (Cursor, Windsurf, monorepos) | V1.2 §4 | **partly done by `inventory`, see below** |
| `aisec explain <RULE>` | V1.2 §5 | specced |
| `aisec scan npm:<pkg>` (inspect before install) | brainstorm | rated highest value for installers |
| `aisec probe` (talk MCP to a live server) | V2 headline | blocked on a design decision: it executes untrusted code |
| `aisec pin` / `verify` (hash the served manifest, catch rug pulls) | V2 | depends on probe |
| tree-sitter IR, CycloneDX SBOM, a published GitHub Action, baseline expiry | V1.2 deferred | ranked, unscheduled |

## The market gap (compared with AiSOC)

[beenuar/AiSOC](https://github.com/beenuar/AiSOC) has 6.7k stars, an MIT licence, and Cyble funding. It is a **server-side SOC platform**: a Docker Compose stack of Kafka, ClickHouse, Neo4j, OpenSearch and more. It ingests vendor logs, correlates them into incidents, and uses LLM agents to triage. Its users are SOC analysts.

It does **not** discover AI agents or MCP servers on endpoints. Its own ROADMAP marks "AI estate discovered on the endpoint" as PARTIAL, and its only path there is osquery packs.

**So the product is different on every axis:**

| | AiSOC | aisec (proposed) |
| --- | --- | --- |
| Where it runs | Your server cluster | The developer's laptop, as one `npx` command |
| Unit of truth | Alerts from other tools | Agents, MCP servers and their configs, observed directly |
| User | SOC analyst | Developer first, then their security team |
| Setup | 10+ services | Zero dependencies |
| Trust model | LLM triage | Deterministic rules; anything unchecked is said out loud |
| Relationship | — | **Complement.** aisec can become the endpoint feed AiSOC lacks |

One-line positioning: **"Know every AI agent and MCP server on every laptop, and what it can touch."**

## Product shape: three layers, built in order

1. **See (free, OSS CLI).** `aisec inventory`, **shipped on branch `feat/inventory`.** It reads every client's MCP config, shows which servers are running, lists agent processes, and applies the config rules. Next steps for this layer:
   - parse Codex TOML and Continue YAML (both currently honest skips)
   - VS Code `settings.json` (JSONC) and IDE extensions that ship agents
   - `inventory --watch`: diff against the last snapshot and report a **new server**, a **changed command or version**, or a **new secret in an env var**. This is where `pin`/`verify` naturally lives.
2. **Understand (free, OSS).** Per-server capability map: fs, exec, fetch, msg and data, already computed by `capsOf`. Add the trifecta *across all clients on the machine*, not just within one config file. Wire `scan npm:<pkg>` into each inventoried package, so every installed server gets an SCA verdict.
3. **Govern (paid, the company).** A small agent pushes `inventory --format json` (names and hashes, never env values) to a hosted console:
   - a fleet view: which laptops run which MCP servers, and which are unpinned, broad-fs or exec-capable
   - policy: an allowlist or blocklist of servers and packages, enforced through the CI gate and a local pre-launch check
   - alerts when a manifest hash changes (rug pull) or a malicious package (`MAL-`) appears anywhere in the fleet
   - export to SIEMs (Splunk, Sentinel, and AiSOC's syslog/CEF connectors), so we complement SOC tooling rather than compete with it

## Business model (Claude's call; challenge it)

- **Open-core.** The CLI and every rule stay MIT. The trust story depends on the scanner being inspectable.
- **Team tier** around $8 per developer per month: fleet console, policy, drift alerts, 30-day history.
- **Enterprise:** SSO/SCIM, SIEM export, a self-hosted console, an audit trail of policy changes.
- **Wedge distribution:** vulnrable.com, which already hosts the MCP registry crawl and the `/aisec` page, is top-of-funnel. "Scan your machine" becomes `npx @macchha/aisec inventory`.
- **First buyers:** security teams at companies that rolled out Claude Code or Cursor company-wide and cannot answer "which MCP servers are our engineers running?"

## Next 90 days

| Weeks | Ship |
| --- | --- |
| 1–2 | Merge `inventory`; V1.2 §1 CRITICAL; Codex TOML; `inventory --format json` documented as a stable schema |
| 3–4 | `inventory --watch` with snapshot diffs (local only); `scan npm:<pkg>` |
| 5–6 | Machine-wide trifecta; a "Scan your machine" page on vulnrable.com |
| 7–10 | Console MVP: Cloudflare Workers + D1 (same stack as vulnrable), push API, fleet table, drift alerts |
| 11–12 | Design partners: 3–5 teams on the free beta. Price only after they use it weekly |

## Anti-goals

- **Not a SIEM.** No log ingestion and no alert correlation. AiSOC and others do that; we feed them.
- **No env values or secrets leave the machine, ever.** Names, hashes and findings only.
- **No silent "clean".** A fleet dashboard that shows green for a laptop we could not read would end the company. Every unchecked thing carries over to the console as unchecked.
- **No `probe` until the untrusted-execution decision is made** (sandbox? container? never?).

## Sandboxes: what inventory sees

| Where the agent runs | Seen? | Why |
| --- | --- | --- |
| OS-level sandbox (Claude Code sandbox: macOS Seatbelt or Linux bubblewrap; Codex sandbox) | **Yes** | Still a host process in `ps`; its config still lives in `~` |
| aisec *itself* running inside such a sandbox | **Partly, and says so** | A denied stat or read goes to not-checked (`EACCES`/`EPERM`), never to "absent". A denied `ps` gives running state = unknown |
| Docker, devcontainers, Colima, OrbStack, Docker MCP Toolkit | **The config level only** | `docker ps` + `docker inspect` list every running container. Agent and MCP ones (`mcp/*`, agent names, `vsc-*`) get `CONTAINER_*` and `SECRET_INLINE` checks. Processes and files *inside* are not inspected, which `skipped[]` says. A runtime seen in `ps` but not queryable is reported as a blind spot |
| Full VMs, Codespaces, remote dev hosts | **No** | Different machine. Run aisec there |

Next for containers: podman/nerdctl, and opt-in `docker exec`-free inspection of a container's own MCP configs through `docker cp` / `docker export`.

## Decisions (user, 2026-11-08)

1. **Brand: vulnrable.com.** aisec is the product under it. The console, docs and "scan your machine" page live there.
2. **Package stays `@macchha/aisec`** for now.
3. **Solo.** The 90-day plan is sized for one person. The console MVP reuses the vulnrable stack (Cloudflare Workers + D1) so there is nothing new to operate.

Still open: the `probe` stance (run untrusted servers in a sandbox, or stay static).
