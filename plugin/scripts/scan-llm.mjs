#!/usr/bin/env node
import { readFileSync, readdirSync, statSync, existsSync } from 'node:fs';
import { join, extname, basename, relative, sep } from 'node:path';
import { isMainModule } from './lib/cli.mjs';
import { emptyReport, sortFindings } from './lib/findings.mjs';
import { callSpans } from './lib/callspan.mjs';
import { SKIP_DIR } from './scan-unicode.mjs';

/** Rule ids this scanner owns; later tasks fill it in. */
export const LLM_RULES = [];

const MAX_FILE_BYTES = 2_000_000;
const CODE_EXT = new Set(['.js', '.ts', '.mjs', '.cjs', '.py']);
const PROMPT_EXT = new Set(['.txt', '.md', '.jinja', '.j2', '.prompt', '.yaml', '.yml']);
const PROMPT_DIR_RE = /^(prompts?|system)$/;

// Module specifiers (JS quotes, Python import/from) for the SDKs the rules understand.
// boto3 itself is not an LLM signal; its 'bedrock-runtime' client name is.
export const IMPORT_RE = new RegExp([
  String.raw`['"](?:@aws-sdk/client-bedrock(?:-agent)?-runtime|openai|@anthropic-ai/sdk|langchain[\w@/-]*|@langchain/[\w-]+|llamaindex|@xenova/transformers|@huggingface/transformers|@opensearch-project/opensearch)['"]`,
  String.raw`['"]bedrock(?:-agent)?-runtime['"]`,
  String.raw`^\s*(?:import|from)\s+(?:openai|anthropic|langchain\w*|llama_index|transformers|opensearchpy)\b`,
].join('|'), 'm');

// Broad on purpose: only used to detect minified files until the rules bring their own names.
const CALL_NAME_RE = /\b(?:invoke_?model\w*|converse\w*|create)\b/gi;

function isIacName(name) {
  const ext = extname(name);
  return ext === '.tf' || /^template\.ya?ml$/.test(name) || name.endsWith('.template.json') || name === 'serverless.yml';
}

function* walk(dir) {
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    if (entry.isDirectory()) {
      if (!SKIP_DIR.has(entry.name)) yield* walk(join(dir, entry.name));
    } else yield join(dir, entry.name);
  }
}

/** Classify files under `root`. Everything classified but unreadable lands in `skipped`. */
export function discoverLlmFiles(root) {
  const out = { modelCall: [], prompt: [], iac: [], skipped: [] };
  for (const file of walk(root)) {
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
      try { if (Array.isArray(JSON.parse(text)?.Statement)) out.iac.push(file); } catch { /* not a policy */ }
    } else if (kind === 'modelCall') {
      if (IMPORT_RE.test(text)) out.modelCall.push(file);
    } else out[kind].push(file);
  }
  return out;
}

export async function scanLlmApp(root) {
  const report = emptyReport();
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
  for (const file of [...found.modelCall, ...found.prompt]) {
    let text;
    try { text = readFileSync(file, 'utf8'); }
    catch (err) { report.skipped.push(`${file}: LLM app scan skipped — ${err.message}`); continue; }
    report.scanned.push(file);
    if (found.modelCall.includes(file) && callSpans(text, CALL_NAME_RE).oversized) {
      report.skipped.push(`${file}: LLM app rules skipped — a line exceeds 20000 characters (minified or generated?)`);
    }
  }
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
