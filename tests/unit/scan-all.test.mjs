import { describe, it, expect, afterAll, vi } from 'vitest';
import { mkdtempSync, mkdirSync, writeFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { scanAll, MODEL_ONLY_RULES } from '../../plugin/scripts/scan-all.mjs';
import { scanLlmApp } from '../../plugin/scripts/scan-llm.mjs';

const roots = [];
const tmp = () => { const d = mkdtempSync(join(tmpdir(), 'aisec-cli-')); roots.push(d); return d; };
afterAll(() => { for (const d of roots) rmSync(d, { recursive: true, force: true }); });

function project({ mcp, src, lock, pkg } = {}) {
  const d = tmp();
  if (mcp) writeFileSync(join(d, '.mcp.json'), JSON.stringify(mcp, null, 2));
  if (pkg) writeFileSync(join(d, 'package.json'), JSON.stringify(pkg, null, 2));
  if (lock) writeFileSync(join(d, 'package-lock.json'), JSON.stringify(lock, null, 2));
  if (src) { mkdirSync(join(d, 'src'), { recursive: true }); writeFileSync(join(d, 'src/index.ts'), src); }
  return d;
}

const skipText = (r) => r.skipped.join('\n');

describe('the model layer is always recorded as not run', () => {
  it('names the rules the CLI cannot apply, on an otherwise empty project', async () => {
    const r = await scanAll(tmp(), { offline: true });
    expect(skipText(r)).toMatch(/model/i);
    for (const id of ['MCP001', 'MCP010', 'MCP021', 'APP016']) {
      expect(skipText(r), `${id} should be named as not run`).toContain(id);
    }
  });

  it('says so even when the deterministic scripts found plenty', async () => {
    const d = project({
      mcp: { mcpServers: { files: { command: 'npx', args: ['@modelcontextprotocol/server-filesystem', '~'] } } },
    });
    const r = await scanAll(d, { offline: true });
    expect(r.findings.length).toBeGreaterThan(0);
    expect(skipText(r)).toMatch(/model/i);
  });

  it('points at the plugin, which is where those rules do run', async () => {
    const r = await scanAll(tmp(), { offline: true });
    expect(skipText(r)).toMatch(/aisec-review/);
  });

  it('exports the list so the docs and the code cannot drift', () => {
    expect(MODEL_ONLY_RULES).toContain('MCP001');
    expect(MODEL_ONLY_RULES).toContain('MCP025');
    expect(MODEL_ONLY_RULES).toContain('APP018');
    expect(MODEL_ONLY_RULES.length).toBeGreaterThan(15);
  });
});

describe('merging', () => {
  it('combines findings from every scanner that had an input', async () => {
    const d = project({
      mcp: { mcpServers: { r: { url: 'http://insecure.example/mcp' } } },
      src: 'const d = "hidden​char";\n',
      pkg: { name: 'x', dependencies: {} },
      lock: { lockfileVersion: 3, packages: { 'node_modules/lodash': { version: '4.17.21' } } },
    });
    const r = await scanAll(d, { offline: true });
    const ids = r.findings.map(f => f.id);
    expect(ids).toContain('REMOTE_HTTP');     // config
    expect(ids).toContain('MCP002');          // unicode
    expect(ids).toContain('TRUST_BOUNDARY');  // lockfile
  });

  it('sorts the merged findings by severity', async () => {
    const d = project({
      mcp: { mcpServers: { files: { command: 'npx', args: ['@modelcontextprotocol/server-filesystem', '~'] } } },
      pkg: { name: 'x', dependencies: {} },
      lock: { lockfileVersion: 3, packages: { 'node_modules/a': { version: '1.0.0' } } },
    });
    const r = await scanAll(d, { offline: true });
    const rank = { HIGH: 0, MED: 1, LOW: 2, WARN: 3 };
    const ranks = r.findings.map(f => rank[f.severity]);
    expect(ranks).toEqual([...ranks].sort((a, b) => a - b));
  });

  it('records what each scanner scanned', async () => {
    const d = project({ src: 'const x = 1;\n', pkg: { name: 'x' } });
    const r = await scanAll(d, { offline: true });
    expect(r.scanned.some(p => p.endsWith('index.ts'))).toBe(true);
  });
});

// A missing input is not a clean result. Each scanner must say it had nothing to read.
describe('missing inputs are skipped, never silently clean', () => {
  it('records the absence of an agent config', async () => {
    const r = await scanAll(project({ src: 'const x = 1;\n' }), { offline: true });
    expect(skipText(r)).toMatch(/no agent config|config rules did not run/i);
  });

  it('records the absence of a lockfile', async () => {
    const r = await scanAll(project({ src: 'const x = 1;\n' }), { offline: true });
    expect(skipText(r)).toMatch(/lockfile/i);
  });

  it('records offline mode when it suppressed network checks', async () => {
    const d = project({
      pkg: { name: 'x', dependencies: {} },
      lock: { lockfileVersion: 3, packages: { 'node_modules/a': { version: '1.0.0' } } },
    });
    const r = await scanAll(d, { offline: true });
    expect(skipText(r)).toMatch(/offline/i);
  });
});

describe('report shape', () => {
  it('is the same shape the other tools consume', async () => {
    const r = await scanAll(tmp(), { offline: true });
    expect(Object.keys(r).sort()).toEqual(['coverage', 'findings', 'scanned', 'skipped']);
    expect(Array.isArray(r.findings)).toBe(true);
  });

  it('attaches ten coverage rows, all not-assessed, on an empty project', async () => {
    const r = await scanAll(tmp(), { offline: true });
    expect(r.coverage).toHaveLength(10);
    expect(r.coverage.every(c => c.status === 'not-assessed')).toBe(true);
  });

  // OSV answers every query, with no advisories.
  const osvClean = async (url, init) => {
    if (!String(url).includes('querybatch')) throw new Error(`unexpected fetch ${url}`);
    const { queries } = JSON.parse(init.body);
    return { ok: true, status: 200, json: async () => ({ results: queries.map(() => ({})) }) };
  };
  const llm03App = () => project({
    src: "import OpenAI from 'openai';\n",
    mcp: { mcpServers: {} },
    pkg: { name: 'x', dependencies: {} },
    lock: { lockfileVersion: 3, packages: { 'node_modules/a': { version: '1.0.0' } } },
  });

  it('credits LLM03 as checked when config, a lockfile and a model-call file were all scanned online', async () => {
    vi.stubGlobal('fetch', osvClean);
    try {
      const r = await scanAll(llm03App());
      expect(r.coverage.find(c => c.id === 'LLM03').status).toBe('checked');
    } finally { vi.unstubAllGlobals(); }
  });

  // OSV failures are caught inside scanDependencies; a scan that returned normally is not one that checked.
  it('does not credit VULN_KNOWN when every OSV request fails', async () => {
    vi.stubGlobal('fetch', async () => { throw new Error('ECONNREFUSED (stub)'); });
    try {
      const r = await scanAll(llm03App());
      const row = r.coverage.find(c => c.id === 'LLM03');
      expect(row.status).not.toBe('checked');
      expect(row.why).toMatch(/VULN_KNOWN/);
    } finally { vi.unstubAllGlobals(); }
  });

  it('does not credit VULN_KNOWN for a lockfile that parses to zero packages', async () => {
    const d = project({ mcp: { mcpServers: {} }, src: "import OpenAI from 'openai';\n", pkg: { name: 'x' },
      lock: { lockfileVersion: 3, packages: {} } });
    vi.stubGlobal('fetch', osvClean);
    try {
      const row = (await scanAll(d)).coverage.find(c => c.id === 'LLM03');
      expect(row.status).not.toBe('checked');
      expect(row.why).toMatch(/VULN_KNOWN/);
    } finally { vi.unstubAllGlobals(); }
  });

  it('credits VULN_KNOWN under --offline when a local OSV mirror answered', async () => {
    const db = tmp();
    mkdirSync(join(db, 'npm'));
    writeFileSync(join(db, 'npm', 'GHSA-x.json'), JSON.stringify({ id: 'GHSA-x',
      affected: [{ package: { ecosystem: 'npm', name: 'other' }, versions: ['1.0.0'] }] }));
    vi.stubGlobal('fetch', async () => { throw new Error('offline scan must not fetch'); });
    try {
      const r = await scanAll(llm03App(), { offline: true, osvDb: db });
      expect(r.coverage.find(c => c.id === 'LLM03').status).toBe('checked');
    } finally { vi.unstubAllGlobals(); }
  });

  it('marks LLM03 partial when config ran but SCA did not', async () => {
    const d = project({ mcp: { mcpServers: {} } });
    const r = await scanAll(d, { offline: true });
    const row = r.coverage.find(c => c.id === 'LLM03');
    expect(row.status).toBe('partial');
    expect(row.why).toMatch(/VULN_KNOWN/);
  });

  it('does not credit LLM03 for a lockfile under --offline', async () => {
    const d = project({
      pkg: { name: 'x', dependencies: {} },
      lock: { lockfileVersion: 3, packages: { 'node_modules/a': { version: '1.0.0' } } },
    });
    const r = await scanAll(d, { offline: true });
    expect(r.coverage.find(c => c.id === 'LLM03').status).not.toBe('checked');
  });

  it('rejects a target that does not exist rather than reporting it clean', async () => {
    await expect(scanAll('/nope/not/here', { offline: true })).rejects.toThrow(/not.*exist|ENOENT/i);
  });
});

describe('LLM rules are credited only for the files they ran over', () => {
  it('credits only PROMPT_SECRET when the model-call file was oversized and a prompt file was read', async () => {
    const d = tmp();
    writeFileSync(join(d, 'app.js'), `import openai\nx=1;${'a'.repeat(30_000)}\n`);
    mkdirSync(join(d, 'prompts'));
    writeFileSync(join(d, 'prompts', 'p.md'), 'hi\n');
    const llm = await scanLlmApp(d);
    expect(llm.ran).toEqual(['PROMPT_SECRET']);
    const cov = Object.fromEntries((await scanAll(d, { offline: true })).coverage.map(c => [c.id, c]));
    expect(cov.LLM10.status).toBe('not-assessed');
    expect(cov.LLM07.status).toBe('partial');
  });

  it('does not credit the IaC rules when there is no IaC, and says so', async () => {
    const d = project({ mcp: { mcpServers: {} } });
    writeFileSync(join(d, 'app.py'), 'import openai\nclient.chat.completions.create(model="m", max_tokens=5)\n');
    const r = await scanAll(d, { offline: true });
    expect(skipText(r)).toMatch(/no IaC found .* — IaC rules did not run/);
    const llm06 = r.coverage.find(c => c.id === 'LLM06');
    expect(llm06.status).toBe('partial');
    expect(llm06.why).toMatch(/IAM_WILDCARD/);
    expect(llm06.why).toMatch(/ACTION_NO_CONFIRM/);
  });
});

describe('LLM app scanner', () => {
  it('runs scan-llm and records its skip on an MCP-only project', async () => {
    const d = project({ mcp: { mcpServers: { x: { command: 'node', args: ['s.js'] } } } });
    const before = await scanAll(d, { offline: true });
    const llm = before.skipped.filter(s => /LLM app rules did not run/.test(s));
    expect(llm).toHaveLength(1);
    expect(llm[0]).toMatch(/no LLM SDK usage/);
  });
});
