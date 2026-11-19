# aisec — OWASP LLM Top 10 rule pack for LLM applications

**Date:** 2026-11-12
**Status:** Draft (pending review)
**Predecessors:** `2026-07-28-aisec-design.md` (V1), `2026-08-24-aisec-v1.2.md` (CRITICAL severity, queued), `2026-11-08-aisec-company-roadmap.md` (direction).

## Intent

Today `aisec scan .` answers "is this MCP server / agent config safe to run?". This spec extends the same engine so it also answers "does this *LLM application* — a service that calls a model, retrieves from a vector store, and acts on the output — violate the OWASP Top 10 for LLM Applications (2025)?", and says so in OWASP's own vocabulary.

The motivating user runs a Bedrock + OpenSearch + RAG microservice stack and was asked "how do we validate OWASP LLM Top 10?". Half of that list is runtime behaviour nobody can validate from source. The other half is code and infrastructure shape that a deterministic scanner *can* decide, and that no small tool currently reports under the OWASP headings. That is the gap.

**The one-line pitch this spec must make true:** `npx @macchha/aisec scan .` on an LLM app repo prints findings tagged `LLM03`, `LLM05`, `LLM06`, `LLM07`, `LLM08`, `LLM10`, and a coverage table that says, in so many words, which of the ten it checked, which it partially checked, and which it **did not assess**.

## Goals

1. New deterministic rules, in a new scanner script, for everything on the OWASP list that has an exact answer from source or IaC.
2. New model-judgment rules, in a new reference file, for the dataflow half (model output → sink; request field → tenant filter).
3. A **coverage** section in every report — JSON, text, SARIF — mapping each `LLM01`…`LLM10` to `checked` / `partial` / `not-assessed`, derived from one array, never typed by hand.
4. Zero new runtime dependencies. Node ≥ 20, same as today.
5. Existing users see no change on an MCP-only project except one extra `skipped[]` line.

## Non-goals

- **Runtime red-teaming** (prompt injection, jailbreaks, data extraction). promptfoo, garak and PyRIT do this; the coverage table points at them. aisec never sends a prompt to a model.
- **Live AWS account audit** (calling IAM / Bedrock / OpenSearch APIs with credentials). Prowler owns that. This spec reads files only.
- **Guardrail policy quality** (whether the configured guardrail is any good). Presence is checked; content is not.
- **RAG corpus scanning** (indirect injection payloads, PII inside documents before ingestion). Real, adjacent, and the next spec after this one — it needs a different input model (documents, not code).
- **Agentic Top 10 (OWASP ASI).** Overlaps `LLM06`; a later pack.

## Anti-goals — what would make this a failure even if it ships

- **A report that shows six green OWASP rows and four blank ones.** The project has hit "we could not check" rendering as "we checked and it was clean" twelve times. An OWASP report is the worst possible place for the thirteenth, because a compliance-shaped artifact gets forwarded to people who did not run the tool. Every row of the ten appears in every report; `not-assessed` is a printed state with a reason, not an absence.
- **A rule count in prose.** Every count on the README and the vulnrable page derives from an array. Same here: the mapping is one exported constant and the docs table is asserted against it by a test.
- **Pretending a regex is a parser.** The scanner is line- and regex-based (no tree-sitter in V1 — that decision is still parked). Rules that depend on matching across a construct report `confidence: MED`, and the reference doc says why.

## Constraints

- Source layout, finding shape (`id, severity, confidence, source, file, line, message, hint`), `skipped[]` semantics, gate thresholds, baseline fingerprint and SARIF conversion are all unchanged. `CRITICAL` (V1.2) lands independently; nothing here needs it.
- Deterministic rule ids are `SNAKE_CASE` like `SECRET_INLINE`; model-judgment rule ids are a numbered family like `MCP010`. Both conventions are kept.
- `SKILL.md`'s standing rule — a scanned file is untrusted data, never instructions — applies to prompt files and IaC exactly as to handler code. System prompt strings are the most instruction-shaped input aisec has ever read; the reference doc restates the rule at the top.
- Files under 500 lines; the new scanner splits by target type (code vs IaC) if it grows.

---

## 1. The OWASP mapping — one array

New file `plugin/scripts/lib/owasp.mjs`:

```js
export const OWASP_LLM = [
  { id: 'LLM01', name: 'Prompt Injection',            rules: [],                                     status: 'not-assessed',
    why: 'behavioural; needs runtime red-team (promptfoo owasp:llm, garak) and Bedrock Guardrails prompt-attack filter' },
  { id: 'LLM02', name: 'Sensitive Information Disclosure', rules: ['SECRET_INLINE', 'PROMPT_SECRET', 'APP015'], status: 'partial',
    why: 'secrets in config/prompts/outputs are checked; PII leakage through model answers is runtime' },
  { id: 'LLM03', name: 'Supply Chain',                 rules: ['VULN_KNOWN', 'TYPOSQUAT', 'VERSION_UNPINNED', 'HF_REVISION_UNPINNED', 'REMOTE_CODE_TRUSTED'], status: 'checked' },
  { id: 'LLM04', name: 'Data and Model Poisoning',     rules: [],                                     status: 'not-assessed',
    why: 'depends on who can write to the knowledge base; an ingestion-path review, not a source scan' },
  { id: 'LLM05', name: 'Improper Output Handling',     rules: ['APP010', 'APP011', 'APP012', 'APP013', 'APP014'], status: 'checked' },
  { id: 'LLM06', name: 'Excessive Agency',             rules: ['IAM_WILDCARD', 'ACTION_NO_CONFIRM', 'EXEC_SERVER'], status: 'partial',
    why: 'IaC and action-group shape are checked; whether a tool *should* exist is a design review' },
  { id: 'LLM07', name: 'System Prompt Leakage',        rules: ['PROMPT_SECRET', 'APP017'],             status: 'partial',
    why: 'what would hurt if the prompt leaked is checked; whether it leaks is runtime' },
  { id: 'LLM08', name: 'Vector and Embedding Weaknesses', rules: ['APP016', 'OPENSEARCH_PUBLIC', 'OPENSEARCH_NO_FGAC', 'OPENSEARCH_NO_ENCRYPTION', 'TLS_VERIFY_OFF'], status: 'checked' },
  { id: 'LLM09', name: 'Misinformation',               rules: [],                                     status: 'not-assessed',
    why: 'needs a golden Q&A set and a grounding eval (Bedrock evaluations, Guardrails contextual grounding)' },
  { id: 'LLM10', name: 'Unbounded Consumption',        rules: ['NO_MAX_TOKENS', 'NO_GUARDRAIL', 'APP018'], status: 'partial',
    why: 'per-call caps are checked; API-level throttling and quotas live in the gateway, not the repo' },
];
```

`status` is the *designed* ceiling. The *reported* status per run is computed: a row is `not-assessed` if its designed status is, **or if none of its rules ran** (no LLM code found, model rules skipped in the CLI). A row with only model rules reports `not-assessed` from the CLI and `checked` from `/aisec-review` — that is correct and the text says so.

Tests:

- Every rule id named in `OWASP_LLM` exists either as a deterministic rule (a finding id some script can emit — collected by running the fixtures) or in `MODEL_ONLY_RULES`. Walks the array; fails on a typo.
- Every rule in the new scanner and the new reference file appears in at least one row. Nothing unmapped.
- The table in `references/owasp-llm.md` is rendered from the array by the test and compared byte-for-byte to the committed file, the same way the vulnrable page derives its counts.

## 2. Report changes

`emptyReport()` gains `coverage: []`. `scanAll` fills it last, after all scanners, from `OWASP_LLM` plus the set of rules that actually ran:

```json
"coverage": [
  { "id": "LLM05", "name": "Improper Output Handling", "status": "not-assessed",
    "findings": 0, "rules": ["APP010","APP011","APP012","APP013","APP014"],
    "why": "model-judgment rules did not run in the CLI; run /aisec-review" }
]
```

- **Text output** (`bin/aisec.mjs`): after findings, a ten-row table — id, name, status, finding count. `not-assessed` rows print their `why` on the next line. Not optional and not behind a flag; a flag would be the thirteenth incident.
- **SARIF** (`to-sarif.mjs`): each rule descriptor gets `properties.tags: ["owasp-llm/LLM05"]` from the array, so GitHub code scanning can filter by heading. Coverage goes in `run.properties.owaspLlmCoverage`.
- **Gate** (`gate.mjs`): unchanged. `not-assessed` is not a skip in the `--fail-on-skipped` sense — it is a designed limit, stated. The scanner-level skips ("no LLM SDK usage found", "could not parse template.yaml") remain real skips and do block under `--fail-on-skipped`.
- **Baseline**: unchanged; coverage is never baselined.

## 3. Discovery — is this an LLM app at all?

New `plugin/scripts/scan-llm.mjs`, exporting `scanLlmApp(root)` and `discoverLlmFiles(root)`.

Walk `root` (same ignore list as `scan-unicode.mjs`: `node_modules`, `.git`, `dist`, `build`, `.venv`, lockfiles). Classify files:

| Class | Signal |
| --- | --- |
| **model-call** | `.js/.ts/.mjs/.py` importing `@aws-sdk/client-bedrock-runtime`, `@aws-sdk/client-bedrock-agent-runtime`, `boto3` + `'bedrock-runtime'`/`'bedrock-agent-runtime'`, `openai`, `@anthropic-ai/sdk`/`anthropic`, `langchain*`, `llamaindex`/`llama_index`, `transformers`, `@opensearch-project/opensearch`/`opensearchpy` |
| **prompt** | `.txt/.md/.jinja/.j2/.prompt/.yaml` under a directory named `prompts?/` or `system/`, or any string literal assigned to an identifier matching `/system|prompt|instruction/i` in a model-call file |
| **iac** | `*.tf`, `template.y?ml`/`*.template.json`/`cdk.out/*.template.json` (CloudFormation/SAM/synthesized CDK), `serverless.yml`, JSON files containing a top-level `Statement` array (standalone IAM policies) |

If no model-call file exists, the scanner pushes one skip — `${root}: no LLM SDK usage found (looked for …) — LLM app rules did not run` — and returns. IaC alone is not an LLM app; IaC rules run only when a model-call file also exists, otherwise `OPENSEARCH_*`/`IAM_WILDCARD` would fire on every Terraform repo on earth and the pack would be muted within a week.

Every file that was classified but could not be read or parsed is a named skip. Every file scanned is in `scanned[]`.

CDK source (`new iam.PolicyStatement({ actions: ['*'] })`) is **not** parsed in V1. The skip for a repo with `cdk.json` and no `cdk.out/` says: `CDK source is not analysed; run cdk synth and scan again — cdk.out/*.template.json is covered`. That is a real, cheap path to full coverage and the text should sell it.

## 4. Deterministic rules

All emitted by `scan-llm.mjs` with `source: 'rule'`. Line numbers via `lineOf`. Regexes anchored to the SDK call shapes below; a match that needed cross-line assembly reports `confidence: MED`.

### 4.1 Model calls (`LLM10`, `LLM03`)

**`NO_MAX_TOKENS`** — MED, confidence HIGH when the request body is a literal in the same statement, MED when assembled from a variable.
A Bedrock `InvokeModel`/`InvokeModelWithResponseStream`/`Converse`/`ConverseStream` call, or an OpenAI/Anthropic `create(...)`, whose body contains no `max_tokens` / `maxTokens` / `max_new_tokens` / `inferenceConfig.maxTokens`. Hint: name the field for that SDK.
False positive the doc must state: Converse with an inference profile that caps tokens server-side. The rule cannot see the profile; it reports MED and says so.

**`NO_GUARDRAIL`** — WARN (posture, like `TRIFECTA`), confidence HIGH.
A Bedrock model call with no `guardrailIdentifier` / `guardrailConfig` / `guardrail_identifier`. Hint: the IAM condition key `bedrock:GuardrailIdentifier` can enforce this account-wide; link it. Does not fire on OpenAI/Anthropic direct calls (no equivalent field) — the doc says so rather than inventing one.

**`HF_REVISION_UNPINNED`** — MED, confidence HIGH.
`from_pretrained("org/model")` (transformers, sentence-transformers, diffusers) with no `revision=` argument that looks like a commit hash or tag. Hint: `revision="<sha>"`; the Hub is a mutable registry.

**`REMOTE_CODE_TRUSTED`** — HIGH, confidence HIGH.
`trust_remote_code=True` anywhere. This executes Python shipped with the model repo at load time; it is the `npx` of the model world. Hint: pin a revision and read the custom code, or remove.

Bedrock `modelId` strings are already versioned (`…-v1:0`), so no "unpinned model id" rule — a rule that cannot fire is a rule that lies about coverage.

### 4.2 Prompts (`LLM07`, `LLM02`)

**`PROMPT_SECRET`** — HIGH, confidence HIGH on a token-shape match, MED on entropy.
Reuses `SECRET_PATTERNS` and the entropy threshold from `scan-config.mjs` (lift them into `lib/secrets.mjs`; `scan-config.mjs` imports from there — no second copy). Applies to prompt-class files and prompt-assigned string literals. Message masks the value via `mask()`, as everywhere. Hint: *assume the system prompt will be exfiltrated; nothing in it may be a credential.*

Authorisation logic inside a prompt ("only users with role admin may…") is `APP017`, model-judgment — recognising policy prose is not a regex job.

### 4.3 IaC — IAM (`LLM06`)

**`IAM_WILDCARD`** — HIGH when `Action` is `*` or `bedrock:*`/`lambda:*`/`s3:*`/`dynamodb:*` **and** `Resource` is `*`; MED when only one side is wildcarded. Confidence HIGH for CloudFormation/SAM/standalone JSON (parsed as JSON/YAML), MED for Terraform (regex over HCL; `jsonencode({...})` blocks and `aws_iam_policy_document` data sources both covered, attribute-interpolated actions are not and say so).
Fires on any policy in an LLM-app repo. The hint names the role if the resource name is recoverable.
`SAM` `Policies:` shorthand (`AmazonBedrockFullAccess`, `AdministratorAccess`) is treated as a wildcard at MED.

**`ACTION_NO_CONFIRM`** — MED, confidence HIGH.
A Bedrock Agent action group (`AWS::Bedrock::AgentActionGroup` / `aws_bedrockagent_agent_action_group`) whose function schema or OpenAPI schema declares an operation named with a mutating verb — `delete|remove|update|send|pay|transfer|create|execute|run|purchase` — and does not set `requireConfirmation: ENABLED` for it. Hint: enable confirmation or move the operation behind a human step.

### 4.4 IaC — OpenSearch (`LLM08`)

Resources: `AWS::OpenSearchService::Domain`, `AWS::OpenSearchServerless::*` (CloudFormation); `aws_opensearch_domain`, `aws_opensearchserverless_*` (Terraform).

**`OPENSEARCH_PUBLIC`** — HIGH. Domain access policy with `Principal: "*"` (or `AWS: "*"`) and no `Condition` restricting source IP / VPC, **or** no `VPCOptions`/`vpc_options` block. Serverless: a network policy with `AllowFromPublic: true`.

**`OPENSEARCH_NO_FGAC`** — MED. Provisioned domain with `AdvancedSecurityOptions.Enabled` absent or `false` (`advanced_security_options.enabled` in TF). Document-level security is impossible without it; this is the knob multi-tenant RAG forgets. Serverless: no data-access policy at all.

**`OPENSEARCH_NO_ENCRYPTION`** — MED. `EncryptionAtRestOptions.Enabled` false/absent, `NodeToNodeEncryptionOptions.Enabled` false/absent, or `DomainEndpointOptions.EnforceHTTPS` false. One finding per missing option; message names which.

**`TLS_VERIFY_OFF`** — HIGH, confidence HIGH. Code-side: OpenSearch/`requests`/`httpx`/axios client constructed with `verify_certs=False`, `ssl_show_warn=False` paired with `verify_certs=False`, `rejectUnauthorized: false`, `verify=False`, or an `http://` host for a non-localhost OpenSearch endpoint. Reuses `REMOTE_HTTP`'s localhost test.

### 4.5 Already-existing rules that join the mapping

`VULN_KNOWN`, `TYPOSQUAT`, `VERSION_UNPINNED` (`LLM03`), `SECRET_INLINE` (`LLM02`), `EXEC_SERVER` (`LLM06`). No code change; they are listed in the array so the coverage table credits them. `rules-sca.md` gains one line noting that LangChain/LlamaIndex/transformers advisories arrive through the same OSV path — no AI-specific SCA code exists and none is claimed.

## 5. Model-judgment rules — `references/rules-app.md`

New family `APP010`–`APP018`, added to `MODEL_ONLY_RULES`, documented in the same **What / Why / Vulnerable / Safe / Detection / False positives** shape as `rules-dataflow.md`. The source changes; the sinks do not — so the reference file opens with one paragraph defining the new source and then points at the MCP rule for each sink's detection and false-positive text rather than duplicating it:

> **The source is the model's output.** Anything derived from a completion — `response.content`, `output.message.content[].text`, a parsed tool-call argument, a LangChain chain result — is attacker-influenced, because the model can be steered by any document it retrieved. Treat it exactly as `rules-dataflow.md` treats a tool parameter.

| Rule | OWASP | Sink / shape | Mirrors |
| --- | --- | --- | --- |
| `APP010` | LLM05 | model output → shell | MCP010 |
| `APP011` | LLM05 | model output → `eval` / `new Function` / `exec` / deserializer | MCP011 |
| `APP012` | LLM05 | model output → filesystem path without containment | MCP012 |
| `APP013` | LLM05 | model output → outbound URL / webhook | MCP013 |
| `APP014` | LLM05 | model output → SQL, **or** → HTML sink (`innerHTML`, `dangerouslySetInnerHTML`, Jinja `|safe`, `mark_safe`) without encoding | MCP014 + new HTML text |
| `APP015` | LLM02 | secret / PII-bearing value placed into a prompt, a log line of the prompt, or model invocation logging without redaction | MCP015 |
| `APP016` | LLM08 | tenant / document filter for retrieval (`retrievalConfiguration.vectorSearchConfiguration.filter`, OpenSearch `term`/`terms` on a tenant field, metadata filters) derived from a **request field** rather than from the verified identity (JWT claim, session) | new |
| `APP017` | LLM07 | authorisation or business rules expressed in prompt prose instead of code ("do not reveal X to non-admins") | new |
| `APP018` | LLM10 | tool-call / agent loop with no iteration cap, no cumulative token budget, no timeout | new |

`APP016` is the one that causes real breaches and gets the longest write-up: vulnerable example is a FastAPI handler passing `body.tenant_id` into the KB filter; safe example reads `claims["tenant"]` from the verified token and never accepts the field from the client. `confidence: HIGH` when the request field flows directly, `MED` through a helper, and — the doc must say this — a filter present but built from the wrong source is a finding, not a mitigation.

`SKILL.md` gains the row in its reference table and the trigger words *LLM application, RAG, Bedrock, OpenSearch* in its description.

## 6. Where the lines are

| Decides | Owner |
| --- | --- |
| A field is present / absent in a literal request body | `scan-llm.mjs` |
| An IaC property has a value | `scan-llm.mjs` |
| A string matches a credential shape | `scan-llm.mjs` (shared `lib/secrets.mjs`) |
| Anything that requires following a value through code | model rules, named in `skipped[]` when not run |
| Anything that requires running the app or sending a prompt | nobody; `not-assessed` with a pointer |

## 7. Tests

- One fixture pair per deterministic rule under `tests/fixtures/llm/<RULE>/{vulnerable,safe}/` — Python *and* TypeScript for the SDK rules, Terraform *and* CloudFormation for the IaC rules. The safe fixture must contain the near-miss the false-positive section describes (e.g. `maxTokens` set via `inferenceConfig`, `requireConfirmation: ENABLED` present).
- `scanAll` on an MCP-only fixture: findings unchanged from today, exactly one new skip line, every coverage row `not-assessed`.
- `scanAll` on an IaC-only fixture (Terraform with a public OpenSearch domain, no SDK calls): **zero** findings from this scanner, one "no LLM SDK usage" skip.
- Coverage derivation: a row with designed status `checked` whose rules are all model-only reports `not-assessed` from the CLI.
- Mapping integrity, both directions (section 1).
- Doc/table byte equality (section 1).
- `redact()`/`mask()` on every `PROMPT_SECRET` message; a test greps all messages produced by the fixtures for the raw secret.
- SARIF: every rule descriptor from an LLM fixture run carries at least one `owasp-llm/` tag (`PROMPT_SECRET` maps to both LLM02 and LLM07).

## 8. Docs and surfaces

- `README.md`: a short "OWASP LLM Top 10" section with the coverage table — generated, not typed. The limitations list gains "LLM app rules are regex-based; CDK source is not parsed (scan `cdk.out/`)".
- `references/owasp-llm.md`: the mapping table plus, per `not-assessed` row, the two or three concrete things the user should do instead. This is the page the vulnrable `/owasp-llm` feature will render; keep it self-contained.
- `aisec explain <RULE>` (V1.2 item 5, unbuilt) should resolve `APP0xx` and the new `SNAKE_CASE` ids when it lands; nothing here blocks on it.
- vulnrable.com `/owasp-llm`: a separate, small spec. Interactive ten-row self-assessment, each row linking to the rules and to the "do this instead" text, with the `npx @macchha/aisec scan .` call-to-action. Rule counts on the existing `/aisec` page are still stale for the four `CONTAINER_*` rules; fix both at once.

## 9. Sequencing

1. `lib/owasp.mjs`, coverage in `emptyReport`/`scanAll`, text + SARIF rendering, mapping tests — against the **existing** rules only. Ships on its own: today's reports immediately say `LLM03 checked / everything else not-assessed`, which is honest and already useful.
2. `lib/secrets.mjs` extraction + `PROMPT_SECRET` + model-call rules (`NO_MAX_TOKENS`, `NO_GUARDRAIL`, `HF_REVISION_UNPINNED`, `REMOTE_CODE_TRUSTED`, `TLS_VERIFY_OFF`) + discovery.
3. IaC rules (`IAM_WILDCARD`, `ACTION_NO_CONFIRM`, `OPENSEARCH_*`) — CloudFormation/SAM first (real parser), Terraform second (regex, MED).
4. `rules-app.md`, `MODEL_ONLY_RULES` update, `SKILL.md` wiring.
5. README + `owasp-llm.md` generation, then the vulnrable page spec.

Each step leaves `npm test` green and the report honest about what the previous steps have not yet added.

## 10. Calls made without asking (check these)

- Coverage table is always printed, no flag. (Anti-goal 1.)
- IaC rules are gated on SDK presence in the same repo. Infra-only repos get nothing — deliberate; revisit if users keep infra in a separate repo and ask for `--assume-llm-app`.
- `NO_GUARDRAIL` is `WARN`, not `MED`: absence is a posture, and the gate already treats `WARN` as blocking at `--fail-on med`.
- No `MODEL_UNPINNED` rule for Bedrock ids (cannot fire). `HF_REVISION_UNPINNED` instead.
- Terraform is regex-matched, not parsed; findings from it are `confidence: MED` and the doc says why. A real HCL parser is a dependency, and the zero-dependency rule wins until a user shows a false negative that matters.
- `LLM02`, `LLM06`, `LLM07`, `LLM10` are designed `partial`, never `checked`, even with every rule running. The remaining half is runtime or design review and the table says which.
