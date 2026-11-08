// Regression tests for the 2026-11-08 pre-publish security review of
// feat/inventory. Each block is one finding; each must fail if its fix regresses.
import { describe, it, expect, vi, afterEach } from 'vitest';
import { mkdtempSync, mkdirSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { inventory, inventoryText, redactArgs } from '../../plugin/scripts/inventory.mjs';
import { redact, printable } from '../../plugin/scripts/lib/findings.mjs';
import { loadRegistryConfig, authFor } from '../../plugin/scripts/lib/regconfig.mjs';
import { lookupPackage } from '../../plugin/scripts/lib/registry.mjs';

const noDocker = () => { throw Object.assign(new Error('x'), { code: 'ENOENT' }); };
const GHP = 'ghp_abcdefghijklmnopqrstuvwxyz0123456789AB';
const LIVE = 'sk-live-abcdefghijklmnopqrstuvwx';
const ANT = 'sk-ant-abcdefghijklmnopqrstuvwxyz0123';
afterEach(() => vi.unstubAllGlobals());

function homeWith(files) {
  const home = mkdtempSync(join(tmpdir(), 'aisec-sr-'));
  for (const [rel, text] of Object.entries(files)) {
    mkdirSync(join(home, rel, '..'), { recursive: true });
    writeFileSync(join(home, rel), typeof text === 'string' ? text : JSON.stringify(text));
  }
  return home;
}

describe('F1: credentials in args, URLs and command lines are masked and flagged', () => {
  const home = homeWith({ '.cursor/mcp.json': { mcpServers: {
    gh: { command: 'npx', args: ['gh-mcp@1.0.0', '--token', 'plainrandomvalue123'] },
    gh2: { command: 'npx', args: ['gh-mcp@1.0.0', `--github-token=${GHP}`] },
    remote: { url: `https://u:pw@api.example.com/mcp?api_key=${LIVE}&page=2` },
  } } });
  const r = inventory({ home, docker: noDocker, procs: [{ pid: 5, cmd: `/usr/local/bin/claude --api-key ${ANT}` }] });
  const out = JSON.stringify(r) + inventoryText(r);

  it('never prints the secret', () => {
    for (const s of [GHP, LIVE, ANT, 'plainrandomvalue123', 'u:pw@']) expect(out, s).not.toContain(s);
  });
  it('keeps the non-secret parts readable', () => {
    expect(out).toContain('api.example.com/mcp');
    expect(out).toContain('page=2');
    expect(out).toContain('--token');
  });
  it('reports each as SECRET_INLINE', () => {
    const hits = r.findings.filter(f => f.id === 'SECRET_INLINE').map(f => f.message.split(' ')[0]).sort();
    expect(hits).toEqual(['gh', 'gh2', 'remote']);
  });
  it('redact() leaves ordinary text alone', () => {
    expect(redact('npx -y @modelcontextprotocol/server-filesystem@1.0.0 /Users/me/proj')).toBe('npx -y @modelcontextprotocol/server-filesystem@1.0.0 /Users/me/proj');
    expect(redactArgs(['--port', '8080'])).toEqual(['--port', '8080']);
  });
});

describe('F2: credentials in a registry URL become an auth header', () => {
  it('strips userinfo from PIP_INDEX_URL and sends it as Basic auth to that host only', async () => {
    const cfg = loadRegistryConfig({ home: homeWith({}), env: { PIP_INDEX_URL: 'https://bob:s3cret%40x@acme.jfrog.io/artifactory/api/pypi/pypi/simple' } });
    expect(cfg.pypi).toBe('https://acme.jfrog.io/artifactory/api/pypi/pypi/');
    expect(JSON.stringify({ ...cfg, auth: null })).not.toContain('s3cret');
    const spy = vi.fn(async () => ({ ok: true, status: 200, json: async () => ({ info: {}, releases: {} }) }));
    vi.stubGlobal('fetch', spy);
    const m = await lookupPackage('requests', 'PyPI', cfg);
    expect(m.lookupError).toBe(false);
    const [url, init] = spy.mock.calls[0];
    expect(url).toBe('https://acme.jfrog.io/artifactory/api/pypi/pypi/pypi/requests/json');
    expect(Buffer.from(init.headers.Authorization.slice(6), 'base64').toString()).toBe('bob:s3cret@x');
    expect(authFor(cfg, 'https://pypi.org/pypi/requests/json')).toBeNull();
  });
});

describe('F3: text output cannot carry terminal escape sequences', () => {
  it('replaces control characters from scanned content', () => {
    const home = homeWith({ '.cursor/mcp.json': { mcpServers: { x: { command: 'npx', args: ['ok@1.0.0', '\x1b]0;pwned\x07\x1b[2J'] } } } });
    const t = inventoryText(inventory({ home, docker: noDocker, procs: [] }));
    expect(t).not.toMatch(/[\x1b\x07]/);
    expect(printable('a\x1b[31mb\tc')).toBe('a?[31mb?c');
  });
});

describe('F4: an oversized project .mcp.json is not parsed', () => {
  it('skips it with a reason instead of reading it into memory', () => {
    const home = homeWith({});
    const proj = join(home, 'repo');
    mkdirSync(proj);
    writeFileSync(join(proj, '.mcp.json'), `{"mcpServers":{"a":{"command":"x"}},"pad":"${'x'.repeat(300_000)}"}`);
    writeFileSync(join(home, '.claude.json'), JSON.stringify({ projects: { [proj]: {} } }));
    const r = inventory({ home, docker: noDocker, procs: [] });
    expect(r.skipped.some(s => s.includes('.mcp.json') && s.includes('exceeds'))).toBe(true);
  });
});

describe('F5: no credentials over cleartext http', () => {
  it('withholds auth from http:// registries except loopback', () => {
    const home = homeWith({ '.npmrc': '//npm.corp/:_authToken=T1\n//localhost:4873/:_authToken=T2\n' });
    const cfg = loadRegistryConfig({ home, env: {} });
    expect(authFor(cfg, 'http://npm.corp/lodash')).toBeNull();
    expect(authFor(cfg, 'https://npm.corp/lodash')).toBe('Bearer T1');
    expect(authFor(cfg, 'http://localhost:4873/lodash')).toBe('Bearer T2');
  });
});
