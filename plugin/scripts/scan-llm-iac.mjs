import { readFileSync } from 'node:fs';
import { emptyReport, finding } from './lib/findings.mjs';
import { splitResources, wildcardPolicy, lineIndex } from './lib/iac.mjs';

/** Rule ids this scanner owns. */
export const IAC_RULES = ['IAM_WILDCARD', 'ACTION_NO_CONFIRM'];

const confidenceOf = r => r.format === 'json' ? 'HIGH' : 'MED';

function iamWildcard(r, file) {
  const w = wildcardPolicy(r);
  if (!w) return [];
  const both = w.action && w.resource;
  const what = both ? 'Action and Resource' : w.action ? 'Action' : 'Resource';
  return [finding({
    id: 'IAM_WILDCARD', severity: both ? 'HIGH' : 'MED', confidence: confidenceOf(r), file, line: w.line,
    message: `${r.name} grants a wildcard ${what}`,
    hint: 'Scope Action to the API calls this role makes and Resource to the ARNs it touches; an agent with * can do anything a prompt talks it into.',
  })];
}

const ACTION_GROUP_RE = /AgentActionGroup$|^aws_bedrockagent_agent_action_group$/;
const SCHEMA_RE = /FunctionSchema|function_schema/;
const NAME_RE = /\b[Nn]ame["']?\s*[:=]\s*["']?(\w+)/g;
const OPERATION_RE = /\boperationId\\?["']?\s*[:=]\s*\\?["']?(\w+)/g;
const CONFIRM_RE = /[Rr]equire_?[Cc]onfirmation\\?["']?\s*[:=]\s*\\?["']?ENABLED/;
const MUTATING_RE = /^(delete|remove|update|send|pay|transfer|create|execute|run|purchase)/i;
const WINDOW = 10;

function actionNoConfirm(r, file) {
  if (!ACTION_GROUP_RE.test(r.type)) return [];
  const lines = r.body.split('\n');
  const schema = r.body.search(SCHEMA_RE);
  const names = [
    ...(schema === -1 ? [] : [...r.body.slice(schema).matchAll(NAME_RE)].map(m => [m[1], schema + m.index])),
    ...[...r.body.matchAll(OPERATION_RE)].map(m => [m[1], m.index]),
  ];
  const lineAt = lineIndex(r.body);
  const out = [];
  const seen = new Set();
  for (const [name, idx] of names) {
    if (!MUTATING_RE.test(name) || seen.has(idx)) continue;
    seen.add(idx);
    const at = lineAt(idx) - 1;
    if (CONFIRM_RE.test(lines.slice(Math.max(0, at - WINDOW), at + WINDOW + 1).join('\n'))) continue;
    out.push(finding({
      id: 'ACTION_NO_CONFIRM', severity: 'MED', confidence: confidenceOf(r), file,
      line: r.format === 'json' ? r.line : r.line + at,
      message: `Agent action ${name} in ${r.name} changes state without requireConfirmation`,
      hint: 'Set requireConfirmation: ENABLED on state-changing functions so a person approves the call before the agent runs it.',
    }));
  }
  return out;
}

// Per-resource rules: (resource, file) => findings. A new IaC rule is one more entry here.
const RESOURCE_RULES = [iamWildcard, actionNoConfirm];

/** IaC rules over the classified IaC files. Resources are sliced, not parsed, except JSON. */
export function scanLlmIac(files) {
  const report = emptyReport();
  for (const file of files) {
    let text;
    try { text = readFileSync(file, 'utf8'); }
    catch (err) { report.skipped.push(`${file}: LLM app scan skipped — ${err.message}`); continue; }
    const { resources, error } = splitResources(text, file);
    if (error) { report.skipped.push(`${file}: IaC rules skipped — ${error}`); continue; }
    for (const r of resources) for (const rule of RESOURCE_RULES) report.findings.push(...rule(r, file));
    report.scanned.push(file);
  }
  return report;
}
