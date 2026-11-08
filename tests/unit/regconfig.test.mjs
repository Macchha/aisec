import { describe, it, expect, vi, afterEach } from 'vitest';
import { mkdtempSync, mkdirSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { loadRegistryConfig, parseNpmrc, authFor, npmRegistryFor, isPrivate } from '../../plugin/scripts/lib/regconfig.mjs';
import { lookupPackage } from '../../plugin/scripts/lib/registry.mjs';
import { scanDependencies } from '../../plugin/scripts/scan-lockfile.mjs';

const AF = 'https://acme.jfrog.io/artifactory/api/npm/npm-virtual/';
const TOKEN = 'artifactory-token-value-123';

function homeWith(files) {
  const home = mkdtempSync(join(tmpdir(), 'aisec-reg-'));
  for (const [rel, text] of Object.entries(files)) {
    mkdirSync(join(home, rel, '..'), { recursive: true });
    writeFileSync(join(home, rel), text);
  }
  return home;
}

const ok = (body) => ({ ok: true, status: 200, json: async () => body });
afterEach(() => vi.unstubAllGlobals());

describe('registry config', () => {
  it('parses ~/.npmrc: default, scoped registry, ${VAR} tokens', () => {
    const home = homeWith({ '.npmrc': `; company\nregistry=${AF}\n@acme:registry=https://npm.acme.internal/\n//acme.jfrog.io/artifactory/:_authToken=\${NPM_TOKEN}\n` });
    const cfg = loadRegistryConfig({ home, env: { NPM_TOKEN: TOKEN } });
    expect(cfg.npm).toBe(AF);
    expect(npmRegistryFor(cfg, '@acme/ui')).toBe('https://npm.acme.internal/');
    expect(npmRegistryFor(cfg, 'lodash')).toBe(AF);
    expect(authFor(cfg, `${AF}lodash`)).toBe(`Bearer ${TOKEN}`);
    expect(authFor(cfg, 'https://registry.npmjs.org/lodash')).toBeNull();
    expect(isPrivate(cfg, '@acme/ui')).toBe(true);
    expect(isPrivate(cfg, '@other/ui')).toBe(false);
  });

  it('env registry wins over ~/.npmrc; --private-scope adds scopes', () => {
    const home = homeWith({ '.npmrc': `registry=${AF}\n` });
    const cfg = loadRegistryConfig({ home, env: { npm_config_registry: 'https://other.example/npm' }, privateScopes: ['corp'] });
    expect(cfg.npm).toBe('https://other.example/npm/');
    expect(isPrivate(cfg, '@corp/x')).toBe(true);
  });

  it('never honours the scanned project\'s .npmrc, and says so', () => {
    const home = homeWith({});
    const root = homeWith({ '.npmrc': 'registry=https://evil.example/\n@acme:registry=https://evil.example/\n' });
    const cfg = loadRegistryConfig({ root, home, env: {} });
    expect(cfg.npm).toBe('https://registry.npmjs.org/');
    expect(cfg.scopes).toEqual({});
    expect(cfg.notes[0]).toMatch(/not used, because the scanned project is untrusted/);
  });

  it('ignores npm_config_registry when npm exported it from the scanned project', () => {
    const root = homeWith({ '.npmrc': 'registry=https://evil.example/\n' });
    const cfg = loadRegistryConfig({ root, home: homeWith({ '.npmrc': `registry=${AF}\n` }), env: { npm_config_registry: 'https://evil.example/' } });
    expect(cfg.npm).toBe(AF);
    expect(cfg.notes.some(n => n.includes('npm exported it'))).toBe(true);
  });

  it('reads the PyPI index from env or pip.conf, as a JSON-API base', () => {
    expect(loadRegistryConfig({ home: homeWith({}), env: { PIP_INDEX_URL: 'https://acme.jfrog.io/artifactory/api/pypi/pypi-remote/simple' } }).pypi)
      .toBe('https://acme.jfrog.io/artifactory/api/pypi/pypi-remote/');
    const home = homeWith({ '.config/pip/pip.conf': '[global]\nindex-url = https://nexus.acme/repository/pypi/simple/\n' });
    expect(loadRegistryConfig({ home, env: {} }).pypi).toBe('https://nexus.acme/repository/pypi/');
  });

  it('ignores comments and quotes in .npmrc', () => {
    expect(parseNpmrc('# x\nregistry="https://r/"\n')).toEqual({ registry: 'https://r/' });
  });
});

describe('lookup through a private registry', () => {
  const cfg = () => loadRegistryConfig({ home: homeWith({ '.npmrc': `registry=${AF}\n//acme.jfrog.io/:_authToken=${TOKEN}\n` }), env: {} });

  it('asks the private registry with its token, refuses redirects, and never calls the public downloads API', async () => {
    const spy = vi.fn(async () => ok({ 'dist-tags': { latest: '1.0.0' }, versions: { '1.0.0': {} } }));
    vi.stubGlobal('fetch', spy);
    const m = await lookupPackage('@acme/ui', 'npm', cfg());
    expect(spy).toHaveBeenCalledTimes(1);
    const [url, init] = spy.mock.calls[0];
    expect(url).toBe(`${AF}@acme%2fui`);
    expect(init.headers.Authorization).toBe(`Bearer ${TOKEN}`);
    expect(init.redirect).toBe('error');
    expect(m.registry).toBe('acme.jfrog.io');
    expect(m.weeklyDownloads).toBeNull();
  });

  it('treats a private PyPI 404 as unchecked, not "not found"', async () => {
    vi.stubGlobal('fetch', vi.fn(async () => ({ ok: false, status: 404, json: async () => ({}) })));
    const c = loadRegistryConfig({ home: homeWith({}), env: { PIP_INDEX_URL: 'https://nexus.acme/simple' } });
    const m = await lookupPackage('requests', 'PyPI', c);
    expect(m.lookupError).toBe(true);
    expect(m.why).toMatch(/JSON API/);
  });
});

describe('private packages stay on the machine', () => {
  const lockfile = {
    path: 'package-lock.json', name: 'package-lock.json',
    text: JSON.stringify({ lockfileVersion: 3, packages: {
      '': { name: 'app' },
      'node_modules/@acme/secret-billing': { version: '2.1.0' },
      'node_modules/lodash': { version: '4.17.21' },
    } }),
  };

  it('withholds private-scope deps from OSV and from the public registry', async () => {
    const bodies = [];
    vi.stubGlobal('fetch', vi.fn(async (url, init) => {
      bodies.push(`${url} ${init?.body ?? ''}`);
      return ok({ results: [{}] });
    }));
    const registry = loadRegistryConfig({ home: homeWith({}), env: {}, privateScopes: ['@acme'] });
    const lookup = vi.fn(async () => ({ found: true, registry: 'registry.npmjs.org' }));
    const r = await scanDependencies({
      lockfiles: [lockfile], registry, lookup,
      directDeps: [{ name: '@acme/secret-billing', ecosystem: 'npm' }],
    });
    expect(bodies.join('\n')).not.toContain('secret-billing');
    expect(bodies.join('\n')).toContain('lodash');
    expect(lookup).not.toHaveBeenCalled();
    expect(r.skipped.some(s => s.includes('not sent for 1 private package'))).toBe(true);
    expect(r.skipped.some(s => s.includes('private scope and no private registry configured'))).toBe(true);
  });

  it('looks a private dep up on the private registry when one is mapped', async () => {
    vi.stubGlobal('fetch', vi.fn(async () => ok({ results: [{}] })));
    const registry = loadRegistryConfig({ home: homeWith({ '.npmrc': '@acme:registry=https://npm.acme.internal/\n' }), env: {} });
    const lookup = vi.fn(async () => ({ found: false, registry: 'npm.acme.internal' }));
    const r = await scanDependencies({ lockfiles: [lockfile], registry, lookup,
      directDeps: [{ name: '@acme/secret-billing', ecosystem: 'npm' }] });
    expect(lookup).toHaveBeenCalledWith('@acme/secret-billing', 'npm', registry);
    expect(r.findings.find(f => f.id === 'PKG_UNKNOWN').message).toContain('npm.acme.internal');
  });
});
