// OWASP LLM Top 10 mapping. `status` is the designed ceiling for a row; computeCoverage
// demotes it per run when none of the row's rules ran, so a row never reads "checked"
// on the strength of rules that were skipped.
//
// `rules` lists only rules that exist today. Rows the spec marks checked or partial
// with no rules yet are not-assessed here, with the spec's reason, until their rules land.
export const OWASP_LLM = [
  { id: 'LLM01', name: 'Prompt Injection', rules: [], status: 'not-assessed',
    why: 'behavioural; needs runtime red-team (promptfoo owasp:llm, garak) and Bedrock Guardrails prompt-attack filter' },
  { id: 'LLM02', name: 'Sensitive Information Disclosure', rules: ['SECRET_INLINE', 'PROMPT_SECRET', 'APP015'], status: 'partial',
    why: 'secrets in config/prompts/outputs are checked; PII leakage through model answers is runtime' },
  { id: 'LLM03', name: 'Supply Chain', rules: ['VULN_KNOWN', 'TYPOSQUAT', 'VERSION_UNPINNED', 'HF_REVISION_UNPINNED', 'REMOTE_CODE_TRUSTED'], status: 'checked' },
  { id: 'LLM04', name: 'Data and Model Poisoning', rules: [], status: 'not-assessed',
    why: 'depends on who can write to the knowledge base; an ingestion-path review, not a source scan' },
  { id: 'LLM05', name: 'Improper Output Handling', rules: ['APP010', 'APP011', 'APP012', 'APP013', 'APP014'], status: 'checked' },
  { id: 'LLM06', name: 'Excessive Agency', rules: ['EXEC_SERVER', 'IAM_WILDCARD', 'ACTION_NO_CONFIRM'], status: 'partial',
    why: 'IaC and action-group shape are checked; whether a tool *should* exist is a design review' },
  { id: 'LLM07', name: 'System Prompt Leakage', rules: ['PROMPT_SECRET', 'APP017'], status: 'partial',
    why: 'what would hurt if the prompt leaked is checked; whether it leaks is runtime' },
  { id: 'LLM08', name: 'Vector and Embedding Weaknesses', rules: ['TLS_VERIFY_OFF', 'OPENSEARCH_PUBLIC', 'OPENSEARCH_NO_FGAC', 'OPENSEARCH_NO_ENCRYPTION', 'APP016'], status: 'checked',
    why: 'client TLS and IaC posture are checked; retrieval tenant isolation is APP016 under /aisec-review' },
  { id: 'LLM09', name: 'Misinformation', rules: [], status: 'not-assessed',
    why: 'needs a golden Q&A set and a grounding eval (Bedrock evaluations, Guardrails contextual grounding)' },
  { id: 'LLM10', name: 'Unbounded Consumption', rules: ['NO_MAX_TOKENS', 'NO_GUARDRAIL', 'APP018'], status: 'partial',
    why: 'per-call caps are checked; API-level throttling and quotas live in the gateway, not the repo' },
];

const DEMOTED_WHY = 'none of its rules ran in this invocation; model-judgment rules run under /aisec-review';

// Per row, by how many of its rules ran:
//   none  -> not-assessed (DEMOTED_WHY), unless designed not-assessed, which keeps its own why
//   some  -> partial, naming the rules that did not run (a gap must not read as checked)
//   all   -> the designed status and why
export function computeCoverage(ranRules, findings) {
  const ran = new Set(ranRules);
  return OWASP_LLM.map(row => {
    const notRan = row.rules.filter(id => !ran.has(id));
    let { status, why = '' } = row;
    if (status !== 'not-assessed' && notRan.length === row.rules.length) {
      status = 'not-assessed'; why = DEMOTED_WHY;
    } else if (status !== 'not-assessed' && notRan.length > 0) {
      status = 'partial';
      why = `only ${row.rules.length - notRan.length} of ${row.rules.length} rules ran in this invocation; not run: ${notRan.join(', ')}`;
    }
    return {
      id: row.id,
      name: row.name,
      status,
      findings: findings.filter(f => row.rules.includes(f.id)).length,
      rules: [...row.rules],
      why,
    };
  });
}

// Markdown table for the README and references/owasp-llm.md; a test pins both to this output.
// `modelOnly` (MODEL_ONLY_RULES) is a parameter, not an import: scan-all.mjs imports this
// module, so importing it back would be circular.
export function renderOwaspTable(modelOnly = new Set()) {
  const rules = r => r.rules.length ? r.rules.map(id => modelOnly.has(id) ? `${id} (model)` : id).join(', ') : '—';
  return [
    '| OWASP | Name | Designed status | Rules |',
    '|---|---|---|---|',
    ...OWASP_LLM.map(r => `| ${r.id} | ${r.name} | ${r.status} | ${rules(r)} |`),
  ].join('\n') + '\n';
}
