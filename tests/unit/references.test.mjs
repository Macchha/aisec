import { describe, it, expect } from 'vitest';
import { readFileSync, existsSync } from 'node:fs';

const DIR = 'plugin/skills/scanning-mcp-servers/references';
const read = (f) => readFileSync(`${DIR}/${f}`, 'utf8');

const FILES = {
  'rules-metadata.md':  ['MCP001', 'MCP002', 'MCP003', 'MCP004', 'MCP005'],
  'rules-dataflow.md':  ['MCP010', 'MCP011', 'MCP012', 'MCP013', 'MCP014', 'MCP015'],
  'rules-transport.md': ['MCP020', 'MCP021', 'MCP022', 'MCP023', 'MCP024', 'MCP025'],
  'rules-config.md':    ['SECRET_INLINE', 'TYPOSQUAT', 'VERSION_UNPINNED', 'FS_BROAD',
                         'EXEC_SERVER', 'REMOTE_HTTP', 'REMOTE_NOAUTH', 'TRIFECTA'],
  'rules-llm-code.md':  ['NO_MAX_TOKENS', 'NO_GUARDRAIL', 'HF_REVISION_UNPINNED',
                         'REMOTE_CODE_TRUSTED', 'TLS_VERIFY_OFF', 'PROMPT_SECRET'],
  'rules-llm-iac.md':   ['IAM_WILDCARD', 'ACTION_NO_CONFIRM', 'OPENSEARCH_PUBLIC',
                         'OPENSEARCH_NO_FGAC', 'OPENSEARCH_NO_ENCRYPTION'],
  'rules-app-sinks.md': ['APP010', 'APP011', 'APP012', 'APP013', 'APP014'],
  'rules-app-context.md': ['APP015', 'APP016', 'APP017', 'APP018'],
  'rules-sca.md':       ['VULN_KNOWN', 'DEPRECATED', 'PKG_UNKNOWN', 'PKG_NEW',
                         'PKG_LOWDL', 'INSTALL_SCRIPTS', 'NO_REPO', 'STALE', 'TRUST_BOUNDARY'],
  'rules-container.md': ['CONTAINER_PRIVILEGED', 'CONTAINER_DOCKER_SOCK',
                         'CONTAINER_BROAD_MOUNT', 'CONTAINER_UNPINNED'],
};

describe('reference docs', () => {
  it('includes a threat model', () => {
    expect(existsSync(`${DIR}/threat-model.md`)).toBe(true);
    expect(read('threat-model.md').length).toBeGreaterThan(500);
  });

  for (const [file, ids] of Object.entries(FILES)) {
    describe(file, () => {
      it('exists', () => expect(existsSync(`${DIR}/${file}`)).toBe(true));

      it('documents every rule with a heading', () => {
        const body = read(file);
        for (const id of ids) expect(body, `missing ${id}`).toMatch(new RegExp(`^## ${id} — `, 'm'));
      });

      it('gives each rule all six required sections', () => {
        const body = read(file);
        const sections = body.split(/^## /m).slice(1);
        expect(sections).toHaveLength(ids.length);
        for (const s of sections) {
          const title = s.split('\n')[0];
          for (const h of ['**What it is**', '**Why it matters**', '**Vulnerable example**',
                           '**Safe example**', '**Detection**', '**False positives**']) {
            expect(s, `${title} is missing ${h}`).toContain(h);
          }
        }
      });

      it('gives each rule two fenced code examples', () => {
        for (const s of read(file).split(/^## /m).slice(1)) {
          const fences = (s.match(/^```/gm) ?? []).length;
          expect(fences, `${s.split('\n')[0]} needs two fenced blocks`).toBeGreaterThanOrEqual(4);
        }
      });

      it('contains no placeholder text', () => {
        expect(read(file)).not.toMatch(/\bTBD\b|\bTODO\b|to be written/i);
      });
    });
  }
});

// Final-review fixes to the normative text. Each pins one statement the model or a reader relies on.
describe('final-review doc fixes', () => {
  const section = (file, id) => read(file).split(/^## /m).find(s => s.startsWith(id));

  it('I4: the containedPath examples refuse a dangling symlink at the leaf, and Detection requires it', () => {
    for (const [file, id] of [['rules-dataflow.md', 'MCP012'], ['rules-app-sinks.md', 'APP012']]) {
      const s = section(file, id);
      expect(s, file).toMatch(/import \{ realpathSync, lstatSync \} from 'node:fs'/);
      const enoent = s.slice(s.indexOf("!== 'ENOENT') throw err;"));
      expect(enoent, file).toMatch(/^!== 'ENOENT'\) throw err;\n\s+if \(lstatSync\(lexical, \{ throwIfNoEntry: false \}\)\) throw new Error\('dangling symlink'\);/);
      expect(s.slice(s.indexOf('**Detection**')), file).toMatch(/dangling symlink[\s\S]*without that `lstat` is a finding/);
    }
  });

  it('L1: REMOTE_CODE_TRUSTED and TLS_VERIFY_OFF describe the whole-file detection', () => {
    for (const id of ['REMOTE_CODE_TRUSTED', 'TLS_VERIFY_OFF']) {
      const what = section('rules-llm-code.md', id).split('**Why it matters**')[0];
      expect(what, id).not.toMatch(/\bin a `from_pretrained` or `pipeline` call\.|A call that sets/);
      expect(what, id).toMatch(/anywhere in a\s+model-call file's code/);
    }
  });

  it('L3: names the Bedrock RAG evaluation metrics correctly', () => {
    const t = read('owasp-llm.md');
    expect(t).not.toMatch(/citation correctness/);
    expect(t).toMatch(/citation precision/);
    expect(t).toMatch(/citation coverage/);
  });

  it('M2: says the serverless no-data-access-policy half of OPENSEARCH_NO_FGAC is not covered', () => {
    expect(section('rules-llm-iac.md', 'OPENSEARCH_NO_FGAC')).toMatch(/\*\*False negatives\*\*:[^\n]*data-access policy[^\n]*\*\*not implemented\*\*/);
  });

  it('M5: the spec asks for at least one owasp-llm/ tag per descriptor, not exactly one', () => {
    const spec = readFileSync('docs/superpowers/specs/2026-11-12-aisec-owasp-llm-rules-design.md', 'utf8');
    expect(spec).not.toMatch(/exactly one `owasp-llm\/` tag/);
    expect(spec).toMatch(/at least one `owasp-llm\/` tag/);
  });
});
