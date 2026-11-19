#!/usr/bin/env node
import { readFileSync, statSync, existsSync } from 'node:fs';
import { join, extname, basename, relative, sep } from 'node:path';
import { isMainModule } from './lib/cli.mjs';
import { emptyReport, sortFindings, finding, mask as maskValue } from './lib/findings.mjs';
import { classifySecret } from './lib/secrets.mjs';
import { hasOversizedLine, callSpans, codeMask } from './lib/callspan.mjs';
import { walkFiles } from './lib/walk.mjs';
import { lineIndex } from './lib/iac.mjs';
import { IAC_RULES, scanLlmIac } from './scan-llm-iac.mjs';

/** Rule ids this scanner owns. */
const CODE_RULES = ['NO_MAX_TOKENS', 'NO_GUARDRAIL', 'HF_REVISION_UNPINNED', 'REMOTE_CODE_TRUSTED', 'TLS_VERIFY_OFF', 'PROMPT_SECRET'];
export const LLM_RULES = [...CODE_RULES, ...IAC_RULES];

const MAX_FILE_BYTES = 2_000_000;
const CODE_EXT = new Set(['.js', '.ts', '.mjs', '.cjs', '.py']);
const PROMPT_EXT = new Set(['.txt', '.md', '.jinja', '.j2', '.prompt', '.yaml', '.yml']);
const PROMPT_DIR_RE = /^(prompts?|system)$/;

// Module specifiers (JS quotes, Python import/from) for the SDKs the rules understand.
// boto3 itself is not an LLM signal; its 'bedrock-runtime' client name is.
const PY_SDK = String.raw`(?:openai|anthropic|langchain\w*|llama_index|transformers|opensearchpy)\b`;
export const IMPORT_RE = new RegExp([
  String.raw`['"](?:@aws-sdk/client-bedrock(?:-agent)?-runtime|openai|@anthropic-ai/(?:sdk|bedrock-sdk|vertex-sdk)|langchain[\w@/-]*|@langchain/[\w-]+|llamaindex|@xenova/transformers|@huggingface/transformers|@opensearch-project/opensearch)(?:\/[\w./-]*)?['"]`,
  String.raw`['"]bedrock(?:-agent)?-runtime['"]`,
  String.raw`^\s*import\s+(?:[\w.]+(?:\s+as\s+\w+)?\s*,\s*)*` + PY_SDK,
  String.raw`^\s*from\s+` + PY_SDK,
].join('|'), 'm');

const BEDROCK_CALL_RE = /\b(?:invoke_model(?:_with_response_stream)?|invokeModel(?:WithResponseStream)?|converse(?:_stream)?|converseStream|InvokeModel(?:Command|WithResponseStreamCommand)?|Converse(?:Command|StreamCommand)?)\b/;
const OTHER_CALL_RE = /\b(?:messages\.create|chat\.completions\.create|completions\.create)\b/;
const MODEL_CALL_RE = new RegExp(`${BEDROCK_CALL_RE.source}|${OTHER_CALL_RE.source}`);
const MAX_TOKENS_RE = /\b(?:max_tokens|maxTokens|max_new_tokens|max_completion_tokens)\b/;
const GUARDRAIL_RE = /\b(?:guardrailIdentifier|guardrailConfig|guardrail_identifier|guardrailConfiguration|guardrail_config)\b/;
const FROM_PRETRAINED_RE = /\bfrom_pretrained\b/;
// `pipeline` is also Redis and others; it is a model load only when its first argument is a string.
const PIPELINE_RE = /\bpipeline\b/;
const STRING_FIRST_ARG_RE = /^\(\s*['"]/;
// Any revision string is accepted (a tag is weaker than a hash but still a choice); only absence fires.
// `:` as well as `=` so the transformers.js options object `{ revision: 'main' }` counts.
const REVISION_RE = /\brevision\s*[=:]\s*['"][^'"]+['"]/;
const LOCAL_MODEL_RE = /^\(\s*['"][./~]/;
const REMOTE_CODE_RE = /\btrust_remote_code\s*(?:=\s*True|:\s*true)\b/g;
// The optional quote after the key lets a dict/JSON-style `{"verify_certs": False}` count.
const TLS_OFF_RE = /\b(?:verify_certs|verify)['"]?\s*[=:]\s*False\b|\brejectUnauthorized['"]?\s*:\s*false\b/g;
const OPENSEARCH_HTTP_RE = /['"]http:\/\/(?!localhost|127\.0\.0\.1|\[::1\])[^'"]*['"]/;
const OPENSEARCH_IMPORT_RE = /\bopensearchpy\b|@opensearch-project\/opensearch/;
const OPENSEARCH_CALL_RE = /\b(?:OpenSearch|AsyncOpenSearch|Client)\b/;
// Names a span's value is built from: `(params)`, `**opts`, `...opts`, `body=body`, `inferenceConfig=cfg`.
const IDENT_ARG_RE = /(?:[=:]|\*\*|\.\.\.|\()\s*([A-Za-z_$][\w$]*)\s*(?=[,)\n\r}]|$)/g;
const NOT_A_NAME = new Set(['True', 'False', 'None', 'true', 'false', 'null', 'undefined']);
const DEFINITION_RE = /\b(?:def|function)\s+/;
// After a JS/TS span's `)`: a body brace, optionally after a return type, makes it a class method definition
// (`async converse(msg) {`, `converse(msg: T): R {`). Read from a bounded slice, so it stays linear.
// The type must start with a name-ish character and stop at `;`/`(`/`)`, so `c ? x.converse(a) : {}` stays a call.
const METHOD_BODY_RE = /^\s*(?::\s*[^\s{=;()][^{=;()]*)?\{/;
// `name =` / `name:` on a line. The lookbehind starts a match only at the head of an identifier run,
// so `a$a$a$…` is one attempt, not one per `$`.
const DEF_NAME_RE = /(?<![\w$])([A-Za-z_$][\w$]*)\s*(?:=(?!=)|:)/g;
const DEF_WINDOW = 40; // lines after a definition that may still set what it holds
const NONE = 0x7fffffff;

const lowerBound = (a, x) => {
  let lo = 0, hi = a.length;
  while (lo < hi) { const mid = (lo + hi) >> 1; if (a[mid] < x) lo = mid + 1; else hi = mid; }
  return lo;
};

// Offset of the first `re` match lying wholly inside [a, b), or -1. One scan of `text`, then a
// binary search per query: testing each span's own text is quadratic when spans nest.
function matchIndex(text, re) {
  const starts = [], ends = [];
  for (const m of text.matchAll(new RegExp(re.source, re.flags.replace('g', '') + 'g'))) {
    starts.push(m.index); ends.push(m.index + m[0].length);
  }
  return (a, b) => { const i = lowerBound(starts, a); return i < starts.length && ends[i] <= b ? starts[i] : -1; };
}

// Range minimum over `vals` (iterative segment tree): min of vals[lo..hi).
function rangeMin(vals) {
  const n = vals.length, t = new Int32Array(2 * n).fill(NONE);
  t.set(vals, n);
  for (let i = n - 1; i > 0; i--) t[i] = Math.min(t[2 * i], t[2 * i + 1]);
  return (lo, hi) => {
    let m = NONE;
    for (lo += n, hi += n; lo < hi; lo >>= 1, hi >>= 1) {
      if (lo & 1) m = Math.min(m, t[lo++]);
      if (hi & 1) m = Math.min(m, t[--hi]);
    }
    return m;
  };
}

/**
 * Where do the names a call's arguments come from say `re`? Only definitions before the call
 * count (a later one cannot be its argument), and the window ends at the call.
 * Returns span => true: some name's definition sets it; false: names exist but none does; null: fully literal.
 * Linear: per name, the earliest line at which any of its definitions sees `re` within DEF_WINDOW
 * lines; a call on line L resolves when one of its names has that line before L.
 * ponytail: one hop, same file; a variable assembled elsewhere reads as unresolved (MED).
 */
function resolver(lines, defs, args, re) {
  const next = new Int32Array(lines.length + 1).fill(NONE); // next[i]: first line >= i where `re` matches
  for (let i = lines.length - 1; i >= 0; i--) next[i] = re.test(lines[i]) ? i : next[i + 1];
  const seen = new Map(); // name -> earliest line its definitions see `re`
  for (const [name, at] of defs) {
    let best = NONE;
    for (const i of at) if (next[i] - i <= DEF_WINDOW && next[i] < best) best = next[i];
    seen.set(name, best);
  }
  const min = rangeMin(Int32Array.from(args.names, n => seen.get(n) ?? NONE));
  return span => {
    const lo = lowerBound(args.at, span.start), hi = lowerBound(args.at, span.end);
    if (lo === hi) return null;
    return min(lo, hi) < span.line - 1;
  };
}

/** Model-call rules over one file's text. Pure: no I/O. */
export function scanLlmText(text, filePath) {
  const lang = extname(filePath) === '.py' ? 'py' : 'js';
  const out = [];
  const lines = text.split('\n');
  const spansOf = re => callSpans(text, re, { lang }).spans;
  const add = (id, severity, line, message, hint, confidence = 'HIGH') =>
    out.push(finding({ id, severity, confidence, file: filePath, line, message, hint }));
  const lineAt = lineIndex(text);
  const defRe = new RegExp(`${DEFINITION_RE.source}(?:${MODEL_CALL_RE.source})\\s*\\(`);
  const defLines = new Map(); // line -> is a `def`/`function` of a model-call name; one test per line
  const isDefLine = n => {
    if (!defLines.has(n)) defLines.set(n, defRe.test(lines[n - 1] ?? ''));
    return defLines.get(n);
  };
  // Every `name =` / `name:` definition and every identifier argument, read once per file.
  const defs = new Map();
  lines.forEach((l, i) => {
    for (const m of l.matchAll(DEF_NAME_RE)) {
      if (!defs.has(m[1])) defs.set(m[1], []);
      const at = defs.get(m[1]);
      if (at[at.length - 1] !== i) at.push(i);
    }
  });
  const args = { at: [], names: [] };
  for (const m of text.matchAll(IDENT_ARG_RE)) {
    if (NOT_A_NAME.has(m[1])) continue;
    args.at.push(m.index + m[0].indexOf(m[1]));
    args.names.push(m[1]);
  }

  // Absence is read only from a complete span; an unclosed one is a truncated file.
  // A `def converse(` / `function converse(` is a definition, not a call.
  const missingFor = re => {
    const present = matchIndex(text, re);
    let resolve = null; // built on first use: most files never need it
    return span => {
      if (!span.complete || present(span.start, span.end) !== -1 || isDefLine(span.line)) return null;
      if (lang === 'js' && METHOD_BODY_RE.test(text.slice(span.end, span.end + 256))) return null;
      resolve ??= resolver(lines, defs, args, re);
      const resolved = resolve(span);
      if (resolved === true) return null;
      return resolved === false ? 'MED' : 'HIGH';
    };
  };

  const noCapOf = missingFor(MAX_TOKENS_RE);
  for (const span of spansOf(MODEL_CALL_RE)) {
    const noCap = noCapOf(span);
    if (noCap) add('NO_MAX_TOKENS', 'MED', span.line, 'Model call sets no output token cap',
      'Set max_tokens / maxTokens (Bedrock Converse: inferenceConfig.maxTokens) so one request cannot generate unbounded output', noCap);
  }
  const noGuardOf = missingFor(GUARDRAIL_RE);
  for (const span of spansOf(BEDROCK_CALL_RE)) {
    const noGuard = noGuardOf(span);
    if (noGuard) add('NO_GUARDRAIL', 'WARN', span.line, 'Bedrock call carries no guardrail',
      'Pass guardrailIdentifier/guardrailVersion (invoke_model) or guardrailConfig (converse) so input and output are filtered', noGuard);
  }
  const loads = [...spansOf(FROM_PRETRAINED_RE), ...spansOf(PIPELINE_RE).filter(s => STRING_FIRST_ARG_RE.test(s.text))];
  const revision = loads.length ? matchIndex(text, REVISION_RE) : null;
  for (const span of loads) {
    if (span.complete && revision(span.start, span.end) === -1 && !LOCAL_MODEL_RE.test(span.text))
      add('HF_REVISION_UNPINNED', 'MED', span.line, 'Hugging Face model loaded without a pinned revision',
        'Pass revision="<commit sha>" so a changed upstream repo cannot swap the weights under you');
  }

  // These two are read from the whole file, outside comments (and strings, except a quoted dict key).
  const mask = codeMask(text, { lang });
  if (mask) {
    const lineHits = (re, ok) => {
      const seen = new Set();
      for (const m of text.matchAll(re)) {
        const i = m.index;
        if (mask.comment[i] || (mask.skip[i] && !(ok && ok(m)))) continue;
        seen.add(lineAt(i));
      }
      return [...seen];
    };
    for (const line of lineHits(REMOTE_CODE_RE))
      add('REMOTE_CODE_TRUSTED', 'HIGH', line, 'trust_remote_code is enabled',
        'Remove trust_remote_code, or pin a reviewed revision: the repo\'s Python runs in your process on load');
    const tlsLines = new Set(lineHits(TLS_OFF_RE, m => /^\w+['"]/.test(m[0])));
    for (const line of tlsLines)
      add('TLS_VERIFY_OFF', 'HIGH', line, 'TLS certificate verification is disabled',
        'Keep certificate verification on; trust a private CA with ca_certs / ca instead of disabling the check');
    if (OPENSEARCH_IMPORT_RE.test(text)) {
      const http = matchIndex(text, OPENSEARCH_HTTP_RE);
      for (const span of spansOf(OPENSEARCH_CALL_RE)) {
        const at = http(span.start, span.end);
        const line = at !== -1 && lineAt(at);
        if (line && !tlsLines.has(line)) {
          tlsLines.add(line);
          add('TLS_VERIFY_OFF', 'HIGH', line, 'OpenSearch client connects over plaintext http to a remote host',
            'Use https and keep certificate verification on; trust a private CA with ca_certs / ca');
        }
      }
    }
  }
  return out;
}

// Any assignment of a string literal; the name is checked after. Matching the keyword inside the name
// (`[A-Za-z_]*prompt[A-Za-z_]*`) backtracks over every prefix and is quadratic on `promptprompt…`.
const PROMPT_IDENT_RE = /\b([A-Za-z_]\w*)(?:\s*:\s*[\w\[\].|]+)?\s*[=:]\s*(?:f?r?['"`]{1,3})/g;
const PROMPT_NAME_RE = /system|prompt|instruction/i;
const TOKEN_EDGE_RE = /^["'`,;:()[\]{}<>]+|["'`,;:()[\]{}<>]+$/g;

// End index of the string literal whose opening quote run `q` starts at `start`, or -1 if unclosed.
function literalEnd(text, start, q) {
  for (let i = start + q.length; i < text.length; i++) {
    if (text[i] === '\\' && q.length === 1) i++;
    else if (text.startsWith(q, i)) return i;
  }
  return -1;
}

// Paths, URLs and hostnames are long and high-entropy without being secrets: only a known token shape counts there.
const PATHISH_RE = /[/\\]|^(?:https?:|file:)|^[\w-]+(?:\.[\w-]+)+$/;

function secretIn(token) {
  const pathish = PATHISH_RE.test(token);
  const whole = classifySecret(token);
  if (whole && !(pathish && whole.confidence === 'MED')) return whole;
  if (!pathish) return null;
  // `https://user:AKIA...@host`, `?key=sk-ant-...`: look at the pieces for an exact token shape.
  for (const part of token.split(/[/\\?&=@:#]/)) {
    const hit = part.length >= 20 && classifySecret(part);
    if (hit && hit.confidence === 'HIGH') return hit;
  }
  return null;
}

/**
 * Secrets in prompt text. Prompt-class files are read whole; for model-call files
 * (`literalOnly`) only string literals assigned to system/prompt/instruction names.
 * Pure: no I/O. ponytail: whitespace tokens only, a key split by spaces is missed;
 * annotations with spaces or commas (`Dict[str, str]`) are not recognised.
 */
export function scanPromptText(text, filePath, { literalOnly = false } = {}) {
  const out = [];
  const scan = (body, firstLine, fixed = false) => body.split('\n').forEach((ln, i) => {
    for (const raw of ln.split(/\s+/)) {
      const token = raw.replace(TOKEN_EDGE_RE, '');
      const hit = token.length >= 20 && secretIn(token);
      if (hit) out.push(finding({
        id: 'PROMPT_SECRET', severity: 'HIGH', confidence: hit.confidence, file: filePath, line: fixed ? firstLine : firstLine + i,
        message: `prompt contains a ${hit.what} in plaintext (${maskValue(token)})`,
        hint: 'Assume the system prompt will be exfiltrated; nothing in it may be a credential. Load secrets at runtime and keep them out of model context.',
      }));
    }
  });
  if (!literalOnly) { scan(text, 1); return out; }
  const lang = extname(filePath) === '.py' ? 'py' : 'js';
  const cm = codeMask(text, { lang });
  const unclosed = new Set(); // a quote style with no close at some offset has none later either
  let upto = 0, line = 1, nl = text.indexOf('\n'); // end of the last literal read; running line count, next newline
  for (const m of text.matchAll(PROMPT_IDENT_RE)) {
    if (m.index < upto || !PROMPT_NAME_RE.test(m[1]) || cm?.comment[m.index]) continue;
    const q = m[0].match(/['"`]+$/)[0];
    if (q.length === 2) continue; // empty string
    const open = m.index + m[0].length - q.length;
    if (unclosed.has(q)) continue;
    const close = literalEnd(text, open, q);
    if (close < 0) { unclosed.add(q); continue; }
    for (; nl >= 0 && nl < open; nl = text.indexOf('\n', nl + 1)) line++;
    upto = close + q.length;
    scan(text.slice(open + q.length, close), line, true);
  }
  return out;
}

function isIacName(name) {
  const ext = extname(name);
  return ext === '.tf' || /^template\.ya?ml$/.test(name) || name.endsWith('.template.json') || name === 'serverless.yml';
}

/** Classify files under `root`. Everything classified but unreadable lands in `skipped`. */
export function discoverLlmFiles(root) {
  const out = { modelCall: [], prompt: [], iac: [], skipped: [] };
  for (const file of walkFiles(root, { skipped: out.skipped })) {
    const name = basename(file);
    const ext = extname(name);
    const dirs = relative(root, file).split(sep).slice(0, -1);
    let kind = null;
    if (CODE_EXT.has(ext)) kind = 'modelCall';
    else if (PROMPT_EXT.has(ext) && dirs.some(d => PROMPT_DIR_RE.test(d))) kind = 'prompt';
    else if (isIacName(name)) kind = 'iac';
    else if (ext === '.json') kind = 'json';
    if (!kind) continue;
    let text;
    try {
      if (statSync(file).size > MAX_FILE_BYTES) {
        out.skipped.push(`${file}: LLM app scan skipped — file larger than 2 MB`);
        continue;
      }
      // Prompts and IaC are classified by name alone; only code and bare .json need content.
      if (kind === 'modelCall' || kind === 'json') text = readFileSync(file, 'utf8');
    } catch (err) {
      out.skipped.push(`${file}: LLM app scan skipped — ${err.message}`);
      continue;
    }
    if (kind === 'json') {
      // A .json that does not parse is just not a policy, not a gap.
      if (text.includes('"Statement"')) {
        try { const st = JSON.parse(text.replace(/^\uFEFF/, ''))?.Statement; if (Array.isArray(st) || (st && typeof st === 'object')) out.iac.push(file); } catch { /* not a policy */ }
      }
    } else if (kind === 'modelCall') {
      if (IMPORT_RE.test(text)) out.modelCall.push(file);
    } else out[kind].push(file);
  }
  return out;
}

export async function scanLlmApp(root) {
  // `ran`: the rules that actually ran over at least one file, for scan-all coverage.
  const report = { ...emptyReport(), ran: [] };
  const found = discoverLlmFiles(root);
  report.skipped.push(...found.skipped);
  if (found.modelCall.length === 0) {
    report.skipped.push(
      `${root}: no LLM SDK usage found (looked for Bedrock, OpenAI, Anthropic, LangChain, LlamaIndex, transformers, OpenSearch clients) — LLM app rules did not run`);
    return report;
  }
  if (existsSync(join(root, 'cdk.json')) && !existsSync(join(root, 'cdk.out'))) {
    report.skipped.push(
      `${root}: CDK source is not analysed; run cdk synth and scan again — cdk.out/*.template.json is covered`);
  }
  const code = new Set(found.modelCall);
  const ran = new Set();
  for (const file of [...found.modelCall, ...found.prompt]) {
    let text;
    try { text = readFileSync(file, 'utf8'); }
    catch (err) { report.skipped.push(`${file}: LLM app scan skipped — ${err.message}`); continue; }
    // "scanned" means rules ran over it; a minified file gets a skip instead.
    if (code.has(file) && hasOversizedLine(text)) {
      report.skipped.push(`${file}: LLM app rules skipped — a line exceeds 20000 characters (minified or generated?)`);
      continue;
    }
    if (code.has(file)) {
      report.findings.push(...scanLlmText(text, file), ...scanPromptText(text, file, { literalOnly: true }));
      CODE_RULES.forEach(r => ran.add(r));
    } else {
      report.findings.push(...scanPromptText(text, file));
      ran.add('PROMPT_SECRET');
    }
    report.scanned.push(file);
  }
  if (found.iac.length === 0) {
    report.skipped.push(
      `${root}: no IaC found (looked for *.tf, template.y?ml, *.template.json, serverless.yml, IAM policy JSON) — IaC rules did not run`);
  }
  const iac = scanLlmIac(found.iac);
  if (iac.scanned.length > 0) IAC_RULES.forEach(r => ran.add(r));
  report.ran = LLM_RULES.filter(r => ran.has(r));
  report.findings.push(...iac.findings);
  report.scanned.push(...iac.scanned);
  report.skipped.push(...iac.skipped);
  report.findings = sortFindings(report.findings);
  return report;
}

async function main() {
  const path = process.argv[2];
  if (!path) { console.error('usage: scan-llm.mjs <project-dir>'); process.exit(2); }
  try { console.log(JSON.stringify(await scanLlmApp(path), null, 2)); }
  catch (err) { console.error(`scan failed: ${err.message}`); process.exit(2); }
}

if (isMainModule(import.meta.url)) main();
