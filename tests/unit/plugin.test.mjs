import { describe, it, expect } from 'vitest';
import { readFileSync, existsSync, readdirSync } from 'node:fs';

const json = (p) => JSON.parse(readFileSync(p, 'utf8'));

describe('plugin manifest', () => {
  it('declares a name, description and version', () => {
    const m = json('plugin/.claude-plugin/plugin.json');
    expect(m.name).toBe('aisec');
    expect(m.description).toBeTruthy();
    expect(m.version).toMatch(/^\d+\.\d+\.\d+$/);
  });

  it('has a marketplace manifest pointing at this plugin', () => {
    const m = json('.claude-plugin/marketplace.json');
    expect(m.plugins.some(p => p.name === 'aisec')).toBe(true);
  });
});

describe('command', () => {
  const body = () => readFileSync('plugin/commands/aisec-review.md', 'utf8');

  it('exists with description frontmatter', () => {
    expect(existsSync('plugin/commands/aisec-review.md')).toBe(true);
    expect(body().split('---')[1]).toMatch(/description:\s*\S/);
  });

  it('allows the tools the scan needs', () => {
    const fm = body().split('---')[1];
    expect(fm).toMatch(/allowed-tools:/);
    expect(fm).toMatch(/Bash/);
    expect(fm).toMatch(/Read/);
    for (const s of ['scan-config', 'scan-unicode', 'scan-lockfile', 'scan-llm']) expect(fm).toContain(`${s}.mjs`);
  });

  it('delegates to the skill rather than restating the methodology', () => {
    expect(body()).toContain('scanning-mcp-servers');
  });

  it('passes the user argument through', () => {
    expect(body()).toContain('$ARGUMENTS');
  });

  it('documents the --json output option', () => {
    expect(body()).toContain('--json');
  });
});

describe('README', () => {
  it('documents install, usage, and the scan limitations', () => {
    const r = readFileSync('README.md', 'utf8');
    expect(r).toContain('/aisec-review');
    expect(r).toMatch(/not a code audit/i);
    expect(r).toMatch(/install/i);
  });

  // The README said 34 rules for weeks after there were 37, and MCP006/MCP007
  // were never in its tables at all. The rule references are the source of
  // truth; the README is checked against them, not trusted.
  const REFS = 'plugin/skills/scanning-mcp-servers/references';
  const ruleIds = (file) =>
    [...readFileSync(`${REFS}/${file}`, 'utf8').matchAll(/^## ([A-Z][A-Z0-9_]+) /gm)].map((m) => m[1]);
  const refFiles = readdirSync(REFS).filter((f) => /^rules-.*\.md$/.test(f));

  it('lists every rule from the references in a rule table', () => {
    const tableIds = new Set(
      [...readFileSync('README.md', 'utf8').matchAll(/^\| ([A-Z][A-Z0-9_]+) \|/gm)].map((m) => m[1]),
    );
    const all = refFiles.flatMap(ruleIds);
    expect(all.length).toBeGreaterThan(50); // the heading regex still matches
    expect(all.filter((id) => !tableIds.has(id))).toEqual([]);
  });

  it('states the rule count the references actually define', () => {
    const container = ruleIds('rules-container.md').length;
    const project = refFiles.filter((f) => f !== 'rules-container.md').flatMap(ruleIds).length;
    const m = readFileSync('README.md', 'utf8').match(/all (\d+) project rules \(plus (\d+)\s+container/);
    expect(m, 'README install section must state the rule counts').toBeTruthy();
    expect([Number(m[1]), Number(m[2])]).toEqual([project, container]);
  });
});

describe('release', () => {
  it('versions the plugin and the npm package together', () => {
    expect(json('plugin/.claude-plugin/plugin.json').version).toBe(json('package.json').version);
  });
});

describe('published package', () => {
  // npm 11 silently DROPS a bin entry whose path starts with './' — it warns
  // ("script name bin/aisec.mjs was invalid and removed") and publishes anyway.
  // The package installs, `npx aisec` resolves it, and nothing runs. Caught by
  // hand at the publish gate; nothing in the suite was looking.
  it('declares a bin path npm will not reject', () => {
    const bin = json('package.json').bin;
    expect(bin).toBeTruthy();
    for (const target of Object.values(bin)) {
      expect(target.startsWith('./')).toBe(false);
      expect(existsSync(target)).toBe(true);
    }
  });

  it('ships every path the bin and files array depend on', () => {
    const pkg = json('package.json');
    for (const f of pkg.files) expect(existsSync(f.replace(/\/$/, ''))).toBe(true);
    // A bin outside `files` is absent from the tarball however valid it looks here.
    for (const target of Object.values(pkg.bin)) {
      expect(pkg.files.some(f => target.startsWith(f.replace(/\/$/, '')))).toBe(true);
    }
  });
});

describe('runtime dependencies', () => {
  it('has none', () => {
    expect(json('package.json').dependencies ?? {}).toEqual({});
  });
});
