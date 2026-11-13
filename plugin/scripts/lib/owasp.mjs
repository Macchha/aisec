// OWASP LLM Top 10 mapping. `status` is the designed ceiling for a row; computeCoverage
// demotes it per run when none of the row's rules ran, so a row never reads "checked"
// on the strength of rules that were skipped.
//
// `rules` lists only rules that exist today. Rows the spec marks checked or partial
// with no rules yet are not-assessed here, with the spec's reason, until their rules land.
// Rows with no rules yet carry a placeholder why; the spec's wording returns with their rules.
export const OWASP_LLM = [
  { id: 'LLM01', name: 'Prompt Injection', rules: [], status: 'not-assessed',
    why: 'behavioural; needs runtime red-team (promptfoo owasp:llm, garak) and Bedrock Guardrails prompt-attack filter' },
  { id: 'LLM02', name: 'Sensitive Information Disclosure', rules: ['SECRET_INLINE'], status: 'partial',
    why: 'secrets in config/prompts/outputs are checked; PII leakage through model answers is runtime' },
  { id: 'LLM03', name: 'Supply Chain', rules: ['VULN_KNOWN', 'TYPOSQUAT', 'VERSION_UNPINNED'], status: 'checked' },
  { id: 'LLM04', name: 'Data and Model Poisoning', rules: [], status: 'not-assessed',
    why: 'depends on who can write to the knowledge base; an ingestion-path review, not a source scan' },
  { id: 'LLM05', name: 'Improper Output Handling', rules: [], status: 'not-assessed',
    why: 'rules for this row land in a later release; nothing here was assessed' },
  { id: 'LLM06', name: 'Excessive Agency', rules: ['EXEC_SERVER'], status: 'partial',
    why: 'IaC and action-group shape are checked; whether a tool *should* exist is a design review' },
  { id: 'LLM07', name: 'System Prompt Leakage', rules: [], status: 'not-assessed',
    why: 'rules for this row land in a later release; nothing here was assessed' },
  { id: 'LLM08', name: 'Vector and Embedding Weaknesses', rules: [], status: 'not-assessed',
    why: 'rules for this row land in a later release; nothing here was assessed' },
  { id: 'LLM09', name: 'Misinformation', rules: [], status: 'not-assessed',
    why: 'needs a golden Q&A set and a grounding eval (Bedrock evaluations, Guardrails contextual grounding)' },
  { id: 'LLM10', name: 'Unbounded Consumption', rules: [], status: 'not-assessed',
    why: 'rules for this row land in a later release; nothing here was assessed' },
];

const DEMOTED_WHY = 'none of its rules ran in this invocation; model-judgment rules run under /aisec-review';

export function computeCoverage(ranRules, findings) {
  const ran = new Set(ranRules);
  return OWASP_LLM.map(row => {
    const anyRan = row.rules.some(id => ran.has(id));
    const demoted = row.status !== 'not-assessed' && !anyRan;
    return {
      id: row.id,
      name: row.name,
      status: demoted ? 'not-assessed' : row.status,
      findings: findings.filter(f => row.rules.includes(f.id)).length,
      rules: [...row.rules],
      why: demoted ? DEMOTED_WHY : row.why ?? '',
    };
  });
}
