import { describe, it, expect } from 'vitest';
import { readdirSync, readFileSync } from 'node:fs';
import { OWASP_LLM, computeCoverage } from '../../plugin/scripts/lib/owasp.mjs';
import { MODEL_ONLY_RULES } from '../../plugin/scripts/scan-all.mjs';

const DIR = 'plugin/skills/scanning-mcp-servers/references';

// Every rule id the reference docs define, from their `## RULE_ID — title` headings.
function ruleIdsFromReferences(dir) {
  const ids = new Set();
  for (const f of readdirSync(dir).filter(f => f.endsWith('.md'))) {
    for (const m of readFileSync(`${dir}/${f}`, 'utf8').matchAll(/^## (\S+) — /gm)) ids.add(m[1]);
  }
  return ids;
}

describe('OWASP_LLM mapping', () => {
  it('has exactly LLM01..LLM10 in order', () =>
    expect(OWASP_LLM.map(r => r.id)).toEqual(['LLM01','LLM02','LLM03','LLM04','LLM05','LLM06','LLM07','LLM08','LLM09','LLM10']));

  it('every not-assessed row says why', () =>
    OWASP_LLM.filter(r => r.status === 'not-assessed').forEach(r => expect(r.why.length).toBeGreaterThan(20)));

  it('every mapped rule is a documented deterministic rule or a model-only rule', () => {
    const known = new Set([...ruleIdsFromReferences(DIR), ...MODEL_ONLY_RULES]);
    for (const r of OWASP_LLM) for (const id of r.rules) expect(known, `${r.id} names unknown rule ${id}`).toContain(id);
  });
});

describe('computeCoverage', () => {
  it('a row whose rules did not run reports not-assessed', () => {
    const c = computeCoverage([], []);
    expect(c.find(r => r.id === 'LLM03').status).toBe('not-assessed');
    expect(c).toHaveLength(10);
  });

  it('a designed partial row whose rules did not run reports not-assessed with the demotion reason', () => {
    const c = computeCoverage([], []);
    expect(c.find(r => r.id === 'LLM02')).toMatchObject({
      status: 'not-assessed',
      why: 'none of its rules ran in this invocation; model-judgment rules run under /aisec-review',
    });
  });

  it('a row whose rules ran reports its designed status and counts findings', () => {
    const c = computeCoverage(['VULN_KNOWN', 'TYPOSQUAT', 'VERSION_UNPINNED', 'HF_REVISION_UNPINNED', 'REMOTE_CODE_TRUSTED'], [{ id: 'VULN_KNOWN' }, { id: 'VULN_KNOWN' }, { id: 'SECRET_INLINE' }]);
    expect(c.find(r => r.id === 'LLM03')).toMatchObject({ status: 'checked', findings: 2 });
  });

  it('a row with only some of its rules run is partial and names the rest', () => {
    const c = computeCoverage(['TYPOSQUAT', 'VERSION_UNPINNED', 'HF_REVISION_UNPINNED', 'REMOTE_CODE_TRUSTED'], []);
    expect(c.find(r => r.id === 'LLM03')).toMatchObject({
      status: 'partial',
      why: 'only 4 of 5 rules ran in this invocation; not run: VULN_KNOWN',
    });
  });
});
