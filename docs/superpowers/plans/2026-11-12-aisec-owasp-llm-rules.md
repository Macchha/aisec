# OWASP LLM Top 10 Rule Pack Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** `aisec scan .` on an LLM application repo emits findings tagged to OWASP LLM01–LLM10 and prints a ten-row coverage table that names what was checked, partially checked, and not assessed.

**Architecture:** One array (`lib/owasp.mjs`) maps OWASP ids to rule ids and is the sole source for the coverage table, SARIF tags, README table and reference doc. A new deterministic scanner (`scan-llm.mjs`) discovers LLM SDK usage, prompts and IaC, and applies regex/line rules over code and a resource-splitter over IaC. Model-judgment rules `APP010–APP018` live in a new reference file and are listed in `MODEL_ONLY_RULES` so the CLI reports them as not run.

**Tech Stack:** Node ≥ 20 ESM, vitest, zero runtime dependencies. Existing helpers: `lib/findings.mjs` (`finding`, `emptyReport`, `sortFindings`, `lineOf`, `mask`), `lib/entropy.mjs` (`shannonEntropy`), `scan-unicode.mjs` walker pattern.

**Spec:** `docs/superpowers/specs/2026-11-12-aisec-owasp-llm-rules-design.md`

## Global Constraints

- Zero runtime dependencies; `package.json` `dependencies` stays absent.
- Finding shape unchanged: `{ id, severity, confidence, source, file, line, message, hint }`; severities `HIGH|MED|LOW|WARN` (CRITICAL from V1.2 is independent).
- Deterministic rule ids `SNAKE_CASE`; model-judgment ids `APP0NN`.
- Every file classified but unreadable/unparseable → one entry in `skipped[]`. Every file read → `scanned[]`.
- Coverage table printed in every text report, no flag. All ten rows always present.
- Regex matches that needed cross-line assembly, Terraform/YAML slices → `confidence: 'MED'`. JSON-parsed IaC → `'HIGH'`.
- Secrets never printed whole: every message carrying a value goes through `mask()`.
- Reference docs follow the six-section shape enforced by `tests/unit/references.test.mjs` (`## ID — `, What/Why/Vulnerable/Safe/Detection/False positives, ≥2 fenced blocks).
- Files under 500 lines.
- Commit after each task; messages end with `Co-Authored-By: RuFlo <ruv@ruv.net>`.

## Review Focus

1. **Minified or generated JS** (one 500 KB line importing `openai`): regex call-span scanning must finish in bounded time and never throw. → Task 4: file-size cap + "no call spans in a line over 20 000 chars → skip entry" test.
2. **Unbalanced parentheses inside strings/comments** near a model call: span extraction must stop at EOF without crashing, and emit a skip for that file rather than a false finding. → Task 4 test `unbalancedCall`.
3. **Prompt files with placeholders** (`${OPENAI_API_KEY}`, `<your-key>`): `PROMPT_SECRET` must not fire. → Task 6 safe fixture includes both.
4. **CloudFormation intrinsics** (`Enabled: !If [...]`, `Fn::If`) inside `AdvancedSecurityOptions`: scanner cannot evaluate, must report `MED` with "could not evaluate", never "absent". → Task 8 test `intrinsicNotAbsent`.
5. **CRLF line endings** in Terraform and Python fixtures: line numbers and `$`-anchored regexes must still match. → Task 7 and Task 5 each add one CRLF fixture variant.

---

### Task 1: OWASP mapping array and integrity tests

**Files:**
- Create: `plugin/scripts/lib/owasp.mjs`
- Test: `tests/unit/owasp.test.mjs`

**Interfaces:**
- Produces: `export const OWASP_LLM` — array of `{ id, name, rules: string[], status: 'checked'|'partial'|'not-assessed', why?: string }` in LLM01…LLM10 order. **In this task `rules` names only rules that exist today**: LLM02 `['SECRET_INLINE']`, LLM03 `['VULN_KNOWN','TYPOSQUAT','VERSION_UNPINNED']`, LLM06 `['EXEC_SERVER']`; all other rows `rules: []`, `status: 'not-assessed'` with the spec's `why` text. Later tasks append ids as they ship.
- Produces: `export function computeCoverage(ranRules: Iterable<string>, findings: {id}[]) → Array<{ id, name, status, findings: number, rules: string[], why: string }>` — status is `'not-assessed'` when designed status is, **or** when none of `rules` is in `ranRules`; otherwise the designed status. `why` for a demoted row is `'none of its rules ran in this invocation; model-judgment rules run under /aisec-review'`.
- Produces: `export function ruleIdsFromReferences(dir) → Set<string>` — ids from `^## (\S+) — ` headings across `references/*.md`. Lives in the test file, not the lib.

- [ ] **Step 1: Write failing tests**

```js
// tests/unit/owasp.test.mjs
import { OWASP_LLM, computeCoverage } from '../../plugin/scripts/lib/owasp.mjs';
import { MODEL_ONLY_RULES } from '../../plugin/scripts/scan-all.mjs';

it('has exactly LLM01..LLM10 in order', () =>
  expect(OWASP_LLM.map(r => r.id)).toEqual(['LLM01','LLM02','LLM03','LLM04','LLM05','LLM06','LLM07','LLM08','LLM09','LLM10']));
it('every not-assessed row says why', () =>
  OWASP_LLM.filter(r => r.status === 'not-assessed').forEach(r => expect(r.why.length).toBeGreaterThan(20)));
it('every mapped rule is a documented deterministic rule or a model-only rule', () => {
  const known = new Set([...ruleIdsFromReferences(DIR), ...MODEL_ONLY_RULES]);
  for (const r of OWASP_LLM) for (const id of r.rules) expect(known, `${r.id} names unknown rule ${id}`).toContain(id);
});
it('a row whose rules did not run reports not-assessed', () => {
  const c = computeCoverage([], []);
  expect(c.find(r => r.id === 'LLM03').status).toBe('not-assessed');
  expect(c).toHaveLength(10);
});
it('a row whose rules ran reports its designed status and counts findings', () => {
  const c = computeCoverage(['VULN_KNOWN'], [{ id: 'VULN_KNOWN' }, { id: 'VULN_KNOWN' }, { id: 'SECRET_INLINE' }]);
  expect(c.find(r => r.id === 'LLM03')).toMatchObject({ status: 'checked', findings: 2 });
});
```

- [ ] **Step 2: Run** `npx vitest run tests/unit/owasp.test.mjs` — expect FAIL, module not found.
- [ ] **Step 3: Implement `OWASP_LLM` and `computeCoverage` in `plugin/scripts/lib/owasp.mjs`.** Copy `name` and `why` strings from spec §1.
- [ ] **Step 4: Run** the test file — expect PASS.
- [ ] **Step 5: Commit** `feat(aisec): OWASP LLM Top 10 mapping array`

### Task 2: Coverage in every report (JSON, text, SARIF)

**Files:**
- Modify: `plugin/scripts/lib/findings.mjs` (`emptyReport`)
- Modify: `plugin/scripts/scan-all.mjs` (collect ran rules, attach `coverage`)
- Modify: `plugin/scripts/scan-config.mjs`, `plugin/scripts/scan-lockfile.mjs` (export rule-id lists)
- Modify: `bin/aisec.mjs` (`textReport`)
- Modify: `plugin/scripts/to-sarif.mjs` (`ruleFor` tags, `run.properties`)
- Test: `tests/unit/scan-all.test.mjs`, `tests/unit/cli.test.mjs`, `tests/unit/to-sarif.test.mjs`, `tests/unit/sarif-schema.test.mjs`

**Interfaces:**
- Produces: `export const CONFIG_RULES = ['SECRET_INLINE','TYPOSQUAT','VERSION_UNPINNED','FS_BROAD','EXEC_SERVER','REMOTE_HTTP','REMOTE_NOAUTH','TRIFECTA']` in `scan-config.mjs`; `export const SCA_RULES = [...]` (the nine ids) in `scan-lockfile.mjs`.
- Produces: `report.coverage` (array from `computeCoverage`) on every `scanAll` result; `emptyReport()` returns `coverage: []`.
- Produces: in `scanAll`, `ranRules: Set<string>` — `CONFIG_RULES` added iff `configs.length > 0`; `SCA_RULES` added iff `locks.lockfiles.length > 0 && !offline` (`VULN_KNOWN` needs OSV; with `--offline` SCA is not "ran"); nothing else yet.
- Produces: `export function renderCoverage(coverage) → string` in `bin/aisec.mjs`-adjacent module `plugin/scripts/lib/coverage-text.mjs` — header `OWASP LLM Top 10 coverage`, one line per row `  LLM05  Improper Output Handling   not-assessed  (0)`, `why` indented on the next line for `not-assessed`.
- Produces: SARIF `rule.properties.tags` gains `owasp-llm/<id>` for every row that lists the rule (a rule may carry two); `run.properties.owaspLlmCoverage = report.coverage`.

- [ ] **Step 1: Write failing tests**

```js
// scan-all.test.mjs
it('attaches ten coverage rows, all not-assessed, on an empty project', async () => {
  const r = await scanAll(tmp(), { offline: true });
  expect(r.coverage).toHaveLength(10);
  expect(r.coverage.every(c => c.status === 'not-assessed')).toBe(true);
});
it('credits LLM03 as checked when a lockfile was scanned online', ...); // stub fetch as existing SCA tests do
// cli.test.mjs
it('text output always contains the coverage table', ...); // expect stdout toMatch(/OWASP LLM Top 10 coverage/) and /LLM10/
// to-sarif.test.mjs
it('tags rules with their OWASP ids', () => { /* SECRET_INLINE → tags contains 'owasp-llm/LLM02' */ });
it('carries coverage in run.properties', ...);
// sarif-schema.test.mjs: existing schema validation must still pass with the new properties.
```

- [ ] **Step 2: Run** the four files — expect FAIL.
- [ ] **Step 3: Implement.** `emptyReport` adds `coverage: []`. `scanAll` builds `ranRules`, calls `computeCoverage(ranRules, report.findings)` after sorting. `textReport` appends `renderCoverage(report.coverage)` before the summary line. `to-sarif.mjs` imports `OWASP_LLM`, builds a `Map<ruleId, owaspId[]>` once, extends tags.
- [ ] **Step 4: Run** `npm test` — expect PASS (existing JSON-shape tests may need `coverage` added to `toEqual` expectations; update them).
- [ ] **Step 5: Commit** `feat(aisec): OWASP coverage in text, JSON and SARIF reports`

### Task 3: Shared secret classifier

**Files:**
- Create: `plugin/scripts/lib/secrets.mjs`
- Modify: `plugin/scripts/scan-config.mjs:10-20, 45-57` (import, delete local copies)
- Test: `tests/unit/secrets.test.mjs`; `tests/unit/scan-config.test.mjs` unchanged and still green

**Interfaces:**
- Produces: `export const SECRET_PATTERNS` (moved verbatim), `export const PLACEHOLDER_RE` (moved), `export function classifySecret(value: string) → { what: string, confidence: 'HIGH'|'MED' } | null` — `null` for empty, placeholder, or neither pattern nor entropy match; `{what, confidence:'HIGH'}` on a pattern; `{ what: 'high-entropy string', confidence: 'MED' }` when `length ≥ 24 && !includes(' ') && shannonEntropy ≥ 4.2`.

- [ ] **Step 1: Write failing tests** — pattern hit (`sk-ant-` + 30 chars) → HIGH; 32-char hex → MED; `${API_KEY}` → null; `YOUR_KEY_HERE` → null; `''` → null.
- [ ] **Step 2: Run** — FAIL.
- [ ] **Step 3: Implement**, then rewrite the `SECRET_INLINE` block in `scan-config.mjs` to call `classifySecret` (two findings, same messages as before).
- [ ] **Step 4: Run** `npm test` — PASS, including `scan-config.test.mjs` and `fixtures.test.mjs` untouched.
- [ ] **Step 5: Commit** `refactor(aisec): share secret classification between scanners`

### Task 4: `scan-llm.mjs` discovery, call-span extraction, wiring

**Files:**
- Create: `plugin/scripts/scan-llm.mjs`
- Create: `plugin/scripts/lib/callspan.mjs`
- Modify: `plugin/scripts/scan-all.mjs` (import, run after unicode, add `LLM_RULES` to `ranRules` iff `scanned.length > 0`)
- Modify: `plugin/scripts/lib/owasp.mjs` (no rule ids yet — unchanged)
- Test: `tests/unit/scan-llm.test.mjs`, `tests/unit/callspan.test.mjs`, `tests/unit/scan-all.test.mjs`

**Interfaces:**
- Produces: `export function discoverLlmFiles(root) → { modelCall: string[], prompt: string[], iac: string[], skipped: string[] }`. Walk with `SKIP_DIR` from `scan-unicode.mjs` (export it there) plus `cdk.out` **not** skipped. Class rules per spec §3: model-call = ext in `.js .ts .mjs .cjs .py` and text matches `IMPORT_RE` (one regex over the SDK names in spec §3); prompt = ext in `.txt .md .jinja .j2 .prompt .yaml .yml` under a path segment matching `/^(prompts?|system)$/`; iac = `.tf`, `template.yml|yaml`, `*.template.json`, `serverless.yml`, or `.json` whose parsed top level has a `Statement` array. Files > 2 000 000 bytes → skip entry.
- Produces: `export const LLM_RULES = []` (filled by later tasks).
- Produces: `export async function scanLlmApp(root) → report` — if `modelCall.length === 0`: one skip `${root}: no LLM SDK usage found (looked for Bedrock, OpenAI, Anthropic, LangChain, LlamaIndex, transformers, OpenSearch clients) — LLM app rules did not run`, return. Else `scanned` = every file read; rules applied by later tasks. If `cdk.json` exists at root and no `cdk.out/` dir: skip `${root}: CDK source is not analysed; run cdk synth and scan again — cdk.out/*.template.json is covered`.
- Produces: in `lib/callspan.mjs`, `export function callSpans(text, nameRe: RegExp) → Array<{ line: number, text: string, complete: boolean }>` — for each `nameRe` match followed by optional whitespace and `(`, walk forward counting parens, skipping over `'…'`, `"…"`, `` `…` `` string bodies and `//`/`#` line comments; `complete:false` when EOF reached first. Lines longer than 20 000 chars are not scanned; the function returns `{ oversized: true }` entries the caller turns into a skip.

- [ ] **Step 1: Write failing tests**

```js
// callspan.test.mjs
it('extracts a multi-line call body', ...);          // converse(\n modelId…,\n messages…\n) → one span, complete true, line = line of 'converse'
it('ignores parens inside strings', ...);             // converse(x, "a ) b") → complete true, text contains the string
it('marks EOF-truncated calls incomplete', ...);      // converse(  … no close → complete false
it('refuses lines over 20000 chars', ...);
// scan-llm.test.mjs
it('classifies a boto3 bedrock-runtime file as model-call', ...);
it('classifies prompts/system.txt as prompt', ...);
it('classifies a standalone IAM policy json as iac', ...);
it('skips with the SDK message on a repo with only Terraform', async () => { expect(r.findings).toEqual([]); expect(r.skipped[0]).toMatch(/no LLM SDK usage/); });
it('emits the cdk synth hint when cdk.json exists without cdk.out', ...);
// scan-all.test.mjs
it('runs scan-llm and records its skip on an MCP-only project', ...); // skipped has exactly one /LLM app rules did not run/ line; findings unchanged
```

- [ ] **Step 2: Run** — FAIL.
- [ ] **Step 3: Implement** `callspan.mjs`, `scan-llm.mjs` (discovery + skeleton), wire into `scanAll` with try/catch → skip, matching the unicode block.
- [ ] **Step 4: Run** `npm test` — PASS.
- [ ] **Step 5: Commit** `feat(aisec): LLM app discovery and call-span extraction`

### Task 5: Model-call rules — `NO_MAX_TOKENS`, `NO_GUARDRAIL`, `HF_REVISION_UNPINNED`, `REMOTE_CODE_TRUSTED`, `TLS_VERIFY_OFF`

**Files:**
- Modify: `plugin/scripts/scan-llm.mjs`
- Modify: `plugin/scripts/lib/owasp.mjs` (append ids: LLM10 `NO_MAX_TOKENS, NO_GUARDRAIL` status `partial`; LLM03 `+ HF_REVISION_UNPINNED, REMOTE_CODE_TRUSTED` status `checked`; LLM08 `TLS_VERIFY_OFF` status stays `not-assessed`→ change to `partial` with why `'client TLS and IaC posture are checked; retrieval tenant isolation is APP016 under /aisec-review'`)
- Create: `plugin/skills/scanning-mcp-servers/references/rules-llm.md` (sections for these five)
- Create: `tests/fixtures/llm/<RULE>/{vulnerable,safe}/` with `app.py` **and** `app.ts` for each rule (`TLS_VERIFY_OFF` also `client.py` with `verify_certs=False`)
- Modify: `tests/unit/references.test.mjs` (`'rules-llm.md': [...]`)
- Test: `tests/unit/scan-llm.test.mjs`

**Interfaces:**
- Produces: `export function scanLlmText(text, filePath) → finding[]` in `scan-llm.mjs` — pure, used by `scanLlmApp` per model-call file and directly by tests.
- Rule constants (exact values):
  - `BEDROCK_CALL_RE = /\b(?:invoke_model(?:_with_response_stream)?|invokeModel(?:WithResponseStream)?|converse(?:_stream)?|converseStream|InvokeModel(?:Command|WithResponseStreamCommand)?|Converse(?:Command|StreamCommand)?)\b/`
  - `OTHER_CALL_RE = /\b(?:messages\.create|chat\.completions\.create|completions\.create)\b/`
  - `MAX_TOKENS_RE = /\b(?:max_tokens|maxTokens|max_new_tokens|max_completion_tokens)\b/`
  - `GUARDRAIL_RE = /\b(?:guardrailIdentifier|guardrailConfig|guardrail_identifier|guardrailConfiguration|guardrail_config)\b/`
  - `FROM_PRETRAINED_RE = /\.from_pretrained\s*\(/`, `REVISION_RE = /\brevision\s*=\s*['"][0-9a-f]{7,40}['"]/` (hash) or `/\brevision\s*=\s*['"][^'"]+['"]/` (any tag → still OK; only *absent* fires)
  - `REMOTE_CODE_RE = /\btrust_remote_code\s*=\s*True\b/`
  - `TLS_OFF_RE = /\bverify_certs\s*=\s*False\b|\brejectUnauthorized\s*:\s*false\b|\bverify\s*=\s*False\b|\bssl\s*:\s*\{[^}]*rejectUnauthorized\s*:\s*false/`
  - `OPENSEARCH_HTTP_RE = /['"]http:\/\/(?!localhost|127\.0\.0\.1|\[::1\])[^'"]*['"]/` applied only to files whose `IMPORT_RE` match was an OpenSearch client.
- Resolution: for a span lacking `MAX_TOKENS_RE`/`GUARDRAIL_RE`, if the span's argument is a bare identifier (`/^\(\s*\*{0,2}\s*([A-Za-z_]\w*)\s*\)$/` or `(**params)`), search the whole file for `<ident>\s*[=:]` then `MAX_TOKENS_RE` within the following 40 lines; found → no finding; not found → finding at `confidence:'MED'`. Literal body lacking it → `confidence:'HIGH'`.
- Severities: `NO_MAX_TOKENS` MED, `NO_GUARDRAIL` WARN (Bedrock spans only), `HF_REVISION_UNPINNED` MED, `REMOTE_CODE_TRUSTED` HIGH, `TLS_VERIFY_OFF` HIGH. Hints: spec §4.1/§4.4 text.
- `LLM_RULES` gains the five ids.

- [ ] **Step 1: Write failing tests** — one `it` per fixture pair: vulnerable `app.py` and `app.ts` each produce exactly the rule id; safe produces none of it. Plus: `converse(**params)` with `params = {"inferenceConfig": {"maxTokens": 512}}` in the same file → no `NO_MAX_TOKENS`; `converse(**params)` with no such definition → `NO_MAX_TOKENS` at `confidence:'MED'`; `messages.create(...)` without guardrail → no `NO_GUARDRAIL`; CRLF copy of the Python vulnerable fixture → same findings, correct `line`.
- [ ] **Step 2: Run** — FAIL.
- [ ] **Step 3: Implement** the rules in `scanLlmText`, append `LLM_RULES`, update `OWASP_LLM`, write the five `rules-llm.md` sections.
- [ ] **Step 4: Run** `npm test` — PASS (including `owasp.test.mjs` integrity and `references.test.mjs`).
- [ ] **Step 5: Commit** `feat(aisec): model-call rules for LLM03, LLM08, LLM10`

### Task 6: `PROMPT_SECRET`

**Files:**
- Modify: `plugin/scripts/scan-llm.mjs`
- Modify: `plugin/scripts/lib/owasp.mjs` (LLM02 `+PROMPT_SECRET` status `partial` with spec why; LLM07 `['PROMPT_SECRET']` status `partial` with spec why)
- Modify: `references/rules-llm.md` (+1 section)
- Create: `tests/fixtures/llm/PROMPT_SECRET/{vulnerable,safe}/prompts/system.md`, `.../src/agent.py` (prompt literal assigned to `SYSTEM_PROMPT`)
- Test: `tests/unit/scan-llm.test.mjs`

**Interfaces:**
- Produces: `export function scanPromptText(text, filePath, { literalOnly = false }) → finding[]`. Prompt-class files: every line through `classifySecret` on each whitespace-delimited token ≥ 20 chars. Model-call files: only string literals assigned to identifiers matching `PROMPT_IDENT_RE = /\b[A-Za-z_]*(?:system|prompt|instruction)[A-Za-z_]*\s*[=:]\s*(?:f?r?['"`]{1,3})/i`, span found by the triple-quote/backtick/quote that opened it.
- Finding: `id:'PROMPT_SECRET'`, severity HIGH, confidence from `classifySecret`, message `prompt contains a ${what} in plaintext (${mask(v)})`, hint `Assume the system prompt will be exfiltrated; nothing in it may be a credential. Load secrets at runtime and keep them out of model context.`
- `LLM_RULES` gains `PROMPT_SECRET`.

- [ ] **Step 1: Write failing tests** — vulnerable `system.md` with an `AKIA…` token → one HIGH finding, message does not contain the raw token; safe `system.md` with `${OPENAI_API_KEY}` and `<your-key>` → none; `agent.py` with `SYSTEM_PROMPT = """…sk-ant-…"""` → finding with the line of the opening quote; a 40-char hex in a non-prompt identifier in the same file → no finding.
- [ ] **Step 2: Run** — FAIL.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run** `npm test` — PASS.
- [ ] **Step 5: Commit** `feat(aisec): PROMPT_SECRET for LLM02 and LLM07`

### Task 7: IaC resource splitter and IAM rules — `IAM_WILDCARD`, `ACTION_NO_CONFIRM`

**Files:**
- Create: `plugin/scripts/lib/iac.mjs`
- Modify: `plugin/scripts/scan-llm.mjs` (IaC pass — runs only when `modelCall.length > 0`)
- Modify: `plugin/scripts/lib/owasp.mjs` (LLM06 `+IAM_WILDCARD, ACTION_NO_CONFIRM` status `partial` with spec why)
- Modify: `references/rules-llm.md` (+2 sections)
- Create: `tests/fixtures/llm/IAM_WILDCARD/{vulnerable,safe}/{main.tf,template.yaml,policy.json}` + a `src/app.py` Bedrock call in each so the gate opens; `tests/fixtures/llm/ACTION_NO_CONFIRM/{vulnerable,safe}/{main.tf,template.yaml}` + `src/app.py`
- Test: `tests/unit/iac.test.mjs`, `tests/unit/scan-llm.test.mjs`

**Interfaces:**
- Produces: `export function splitResources(text, filePath) → { resources: Array<{ name, type, body, line, format: 'json'|'yaml'|'hcl', value?: object }>, error?: string }`.
  - `.json`: `JSON.parse`; CloudFormation → each `Resources[name]` with `type = Type`, `value = Properties`; standalone policy → one resource `type:'IAM::PolicyDocument'`, `value` = whole doc; `format:'json'`.
  - `.yml/.yaml`: find `^Resources:` line; each child at indent +2 is a resource; `type` from its `Type:` line; `body` = text until the next sibling at the same indent; `format:'yaml'`; no `value`.
  - `.tf`: `/^resource\s+"([^"]+)"\s+"([^"]+)"\s*\{/m` and `/^data\s+"aws_iam_policy_document"\s+"([^"]+)"\s*\{/m`; body by brace counting (strings skipped like `callspan`); `format:'hcl'`.
  - Parse failure → `{ resources: [], error }`; caller pushes `${file}: IaC rules skipped — ${error}`.
- Produces: `export function wildcardPolicy(resource) → { action: boolean, resource: boolean, line } | null` — JSON: walk `Statement[]` for `Effect:'Allow'` with `Action` `*` or matching `/^(bedrock|lambda|s3|dynamodb):\*$/` and/or `Resource` `*`; YAML/HCL: regex `/(?:Action|actions)\s*[:=]\s*\[?\s*["']?(\*|(?:bedrock|lambda|s3|dynamodb):\*)["']?/` and `/(?:Resource|resources)\s*[:=]\s*\[?\s*["']?\*["']?/` within the body; SAM `Policies:` list containing `AdministratorAccess|AmazonBedrockFullAccess|PowerUserAccess` → `{ action:true, resource:true }`.
- `IAM_WILDCARD`: HIGH when both, MED when one; confidence HIGH for json, MED otherwise; message names `resource.name`; hint `Scope Action to the API calls this role makes and Resource to the ARNs it touches; an agent with * can do anything a prompt talks it into.`
- `ACTION_NO_CONFIRM`: resources of type `AWS::Bedrock::AgentActionGroup` / `aws_bedrockagent_agent_action_group`; find function names via `/\b[Nn]ame\s*[:=]\s*["']?(\w+)/g` inside `FunctionSchema`/`function_schema` or `operationId` in an inline OpenAPI payload; `MUTATING_RE = /^(delete|remove|update|send|pay|transfer|create|execute|run|purchase)/i`; fire MED per mutating function whose surrounding 10 lines lack `/[Rr]equire[Cc]onfirmation\s*[:=]\s*["']?ENABLED/`; confidence HIGH json, MED else.
- `LLM_RULES` gains both ids.

- [ ] **Step 1: Write failing tests** — `iac.test.mjs`: three formats each yield the named resources with correct `line`; malformed JSON → `error`; HCL body with `"}"` inside a string does not truncate. `scan-llm.test.mjs`: each fixture pair; IaC-only repo (no `src/app.py`) → zero IaC findings + SDK skip; CRLF `.tf` variant → same findings.
- [ ] **Step 2: Run** — FAIL.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run** `npm test` — PASS.
- [ ] **Step 5: Commit** `feat(aisec): IaC splitter and LLM06 agency rules`

### Task 8: OpenSearch rules — `OPENSEARCH_PUBLIC`, `OPENSEARCH_NO_FGAC`, `OPENSEARCH_NO_ENCRYPTION`

**Files:**
- Modify: `plugin/scripts/scan-llm.mjs`
- Modify: `plugin/scripts/lib/owasp.mjs` (LLM08 `+` three ids, status `checked`)
- Modify: `references/rules-llm.md` (+3 sections)
- Create: `tests/fixtures/llm/OPENSEARCH/{vulnerable,safe}/{main.tf,template.yaml,template.json}` + `src/app.py`; `tests/fixtures/llm/OPENSEARCH/intrinsic/template.yaml`
- Test: `tests/unit/scan-llm.test.mjs`

**Interfaces:**
- Types: `AWS::OpenSearchService::Domain`, `aws_opensearch_domain`, `AWS::OpenSearchServerless::SecurityPolicy`, `aws_opensearchserverless_security_policy`.
- `OPENSEARCH_PUBLIC` HIGH: domain with no `VPCOptions`/`vpc_options` **and** access policy `Principal` `*`/`{AWS:'*'}` with no `Condition`; serverless network policy whose body contains `"AllowFromPublic":true` / `AllowFromPublic = true`.
- `OPENSEARCH_NO_FGAC` MED: domain lacking `AdvancedSecurityOptions.Enabled === true` (`advanced_security_options { enabled = true }`).
- `OPENSEARCH_NO_ENCRYPTION` MED, one finding per missing option, message names it: `EncryptionAtRestOptions.Enabled`, `NodeToNodeEncryptionOptions.Enabled`, `DomainEndpointOptions.EnforceHTTPS` (TF: `encrypt_at_rest.enabled`, `node_to_node_encryption.enabled`, `domain_endpoint_options.enforce_https`).
- Intrinsic handling: in YAML/JSON, if the property value is an object with a key starting `Fn::` or a `!` tag precedes it, emit the rule at `confidence:'MED'` with message suffix `(value is an intrinsic; could not evaluate)` — never treat as absent-at-HIGH, never treat as present.
- `LLM_RULES` gains the three ids.

- [ ] **Step 1: Write failing tests** — vulnerable: all three ids, `OPENSEARCH_NO_ENCRYPTION` ×3; safe: none; `intrinsic/template.yaml` with `Enabled: !If [IsProd, true, false]` → `OPENSEARCH_NO_FGAC` at MED with "could not evaluate"; serverless `AllowFromPublic: true` → `OPENSEARCH_PUBLIC`.
- [ ] **Step 2: Run** — FAIL.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run** `npm test` — PASS.
- [ ] **Step 5: Commit** `feat(aisec): OpenSearch posture rules for LLM08`

### Task 9: Model-judgment rules `APP010–APP018`, skill wiring

**Files:**
- Create: `plugin/skills/scanning-mcp-servers/references/rules-app.md`
- Modify: `plugin/skills/scanning-mcp-servers/SKILL.md` (description trigger words `LLM application, RAG, Bedrock, OpenSearch`; reference-table row; one index line per APP rule)
- Modify: `plugin/scripts/scan-all.mjs` (`MODEL_ONLY_RULES` += `APP010…APP018`)
- Modify: `plugin/scripts/lib/owasp.mjs` (LLM05 `['APP010','APP011','APP012','APP013','APP014']` `checked`; LLM02 `+APP015`; LLM08 `+APP016`; LLM07 `+APP017`; LLM10 `+APP018`)
- Modify: `tests/unit/references.test.mjs` (`'rules-app.md': ['APP010',…,'APP018']`), `tests/unit/skill.test.mjs` (rule count / index assertions, whatever it asserts today), `README.md:98-103` (rule counts — derive: 37 + 11 deterministic + 9 model = 57; "Nineteen of thirty-seven" → "Twenty-eight of fifty-seven")
- Test: existing doc tests

**Interfaces:**
- `rules-app.md` opens with the "source is the model's output" paragraph from spec §5, then nine sections in the six-part shape. APP010–APP014 Detection/False-positive text says `Same sinks as MCP01x; see rules-dataflow.md` **and** adds the new source list (`response.content`, `output.message.content[].text`, parsed tool-call args, chain results). APP014 adds the HTML sink list. APP016 gets the full tenant-filter write-up with the FastAPI vulnerable/safe pair from spec §5. APP017/APP018 full text.
- `MODEL_SKIP` text in `scan-all.mjs` unchanged in shape; now lists 28 ids.

- [ ] **Step 1: Update `references.test.mjs` and `owasp.test.mjs` expectations** (integrity now expects APP ids) — run, FAIL.
- [ ] **Step 2: Write `rules-app.md`, update `SKILL.md`, `MODEL_ONLY_RULES`, `OWASP_LLM`, README counts.**
- [ ] **Step 3: Run** `npm test` — PASS; `scan-all.test.mjs` "names the rules the CLI cannot apply" still green with `APP016` added to its id list.
- [ ] **Step 4: Commit** `feat(aisec): APP010–APP018 model-judgment rules for LLM05/LLM08`

### Task 10: Generated OWASP table — README and `owasp-llm.md`

**Files:**
- Modify: `plugin/scripts/lib/owasp.mjs` (`renderOwaspTable`)
- Create: `plugin/skills/scanning-mcp-servers/references/owasp-llm.md`
- Modify: `README.md` (new `## OWASP LLM Top 10` section after "The CLI covers half the rules"; Known limitations += LLM regex + CDK lines from spec §8)
- Modify: `bin/aisec.mjs` `USAGE` (one line: `aisec scan` now reports OWASP LLM coverage)
- Test: `tests/unit/owasp.test.mjs`

**Interfaces:**
- Produces: `export function renderOwaspTable() → string` — Markdown table `| OWASP | Name | Status | Rules |`, rows from `OWASP_LLM`, rules joined with `, `, `status` as designed. Deterministic, no trailing whitespace, ends with `\n`.
- `owasp-llm.md` = fixed header (`# OWASP LLM Top 10 coverage`, the "not-assessed is a printed state" paragraph) + `<!-- generated -->` + table + `<!-- /generated -->` + per-not-assessed-row "Do this instead" bullets (promptfoo `owasp:llm`, garak, Bedrock Guardrails prompt-attack; ingestion authz review; Bedrock evaluations + contextual grounding).
- README section = three sentences + same generated block.

- [ ] **Step 1: Write failing tests** — `owasp-llm.md` and `README.md` each contain exactly `renderOwaspTable()` between the generated markers (byte equality); `owasp-llm.md` mentions `promptfoo` and `Guardrails`.
- [ ] **Step 2: Run** — FAIL.
- [ ] **Step 3: Implement `renderOwaspTable`, write both docs** (paste the rendered output; the test keeps them honest).
- [ ] **Step 4: Run** `npm test` — PASS.
- [ ] **Step 5: Commit** `docs(aisec): generated OWASP LLM Top 10 coverage table`

### Task 11: End-to-end fixture and CLI run

**Files:**
- Create: `tests/fixtures/llm/rag-app/` — one Python Bedrock+OpenSearch microservice (`src/app.py`, `prompts/system.md`, `template.yaml`, `requirements.txt` with `langchain==0.0.1`) that triggers every deterministic LLM rule once
- Test: `tests/unit/fixtures.test.mjs`, `tests/unit/cli.test.mjs`

- [ ] **Step 1: Write failing tests** — `scanAll(fixture('llm/rag-app'), { offline: true })`: findings include each of the 11 deterministic ids exactly once (`OPENSEARCH_NO_ENCRYPTION` ×3); coverage: LLM03 `checked`, LLM05 `not-assessed` (why mentions `/aisec-review`), LLM06 `partial`, LLM08 `checked`, LLM10 `partial`, LLM01/04/09 `not-assessed` with the spec why. CLI test: `aisec scan tests/fixtures/llm/rag-app --offline --format text` exits 1, stdout contains `OWASP LLM Top 10 coverage` and `LLM01`; `--format sarif` validates against the schema and every rule has an `owasp-llm/` tag.
- [ ] **Step 2: Run** — FAIL.
- [ ] **Step 3: Build the fixture** until the assertions hold; no scanner changes expected — if one is needed, it is a bug in an earlier task, fix it there.
- [ ] **Step 4: Run** `npm test` — PASS.
- [ ] **Step 5: Commit** `test(aisec): end-to-end RAG app fixture for the OWASP pack`

---

## Self-review notes

- Spec §1 → T1/T9/T10; §2 → T2; §3 → T4; §4.1 → T5; §4.2 → T6; §4.3 → T7; §4.4 → T5 (`TLS_VERIFY_OFF`) + T8; §4.5 → T1; §5 → T9; §7 tests → distributed, byte-equality in T10, SDK-gate in T7, demotion in T1/T11; §8 → T9/T10; `aisec explain` and the vulnrable page are out of this plan by spec.
- Names used across tasks: `OWASP_LLM`, `computeCoverage`, `renderOwaspTable`, `LLM_RULES`, `CONFIG_RULES`, `SCA_RULES`, `scanLlmApp`, `scanLlmText`, `scanPromptText`, `discoverLlmFiles`, `callSpans`, `splitResources`, `wildcardPolicy`, `classifySecret`, `renderCoverage`. Each defined once above.
- Spec §4.1 "Converse with an inference profile" false positive → documented in `rules-llm.md` (T5), not testable statically; stated.
