// `ran` is what scan-all credits for OWASP coverage. A rule is in it only when its lookups
// completed: scanDependencies catches network failures itself and returns normally, so
// "returned" can never stand in for "checked".
import { describe, it, expect, vi, afterEach } from 'vitest';
import { scanDependencies } from '../../plugin/scripts/scan-lockfile.mjs';

afterEach(() => vi.unstubAllGlobals());

const lock = { path: '/p/package-lock.json', name: 'package-lock.json',
  text: JSON.stringify({ packages: { 'node_modules/lodash': { version: '4.17.15' } } }) };
const osvClean = async (url, init) => ({ ok: true, status: 200,
  json: async () => ({ results: JSON.parse(init.body).queries.map(() => ({})) }) });
const meta = (over = {}) => ({
  found: true, lookupError: false, publishedFirst: '2020-01-01T00:00:00Z', publishedLast: new Date().toISOString(),
  repoUrl: 'https://x', deprecated: false, hasInstallScripts: false, weeklyDownloads: 5000, ...over,
});
const REGISTRY = ['PKG_UNKNOWN', 'DEPRECATED', 'PKG_NEW', 'PKG_LOWDL', 'INSTALL_SCRIPTS', 'NO_REPO', 'STALE'];

describe('scanDependencies ran[]', () => {
  it('credits TRUST_BOUNDARY and VULN_KNOWN when OSV answered every package', async () => {
    vi.stubGlobal('fetch', osvClean);
    const r = await scanDependencies({ lockfiles: [lock] });
    expect(r.ran).toEqual(expect.arrayContaining(['TRUST_BOUNDARY', 'VULN_KNOWN']));
  });

  it('does not credit VULN_KNOWN when OSV failed', async () => {
    vi.stubGlobal('fetch', async () => { throw new Error('ECONNREFUSED'); });
    const r = await scanDependencies({ lockfiles: [lock] });
    expect(r.ran).not.toContain('VULN_KNOWN');
  });

  it('does not credit VULN_KNOWN when a lockfile failed to parse, even if another answered', async () => {
    vi.stubGlobal('fetch', osvClean);
    const bad = { path: '/p/bun.lockb', name: 'bun.lockb', text: '' };
    const r = await scanDependencies({ lockfiles: [lock, bad] });
    expect(r.ran).not.toContain('VULN_KNOWN');
  });

  it('credits nothing offline without a mirror', async () => {
    const r = await scanDependencies({ lockfiles: [lock], directDeps: [{ ecosystem: 'npm', name: 'a' }], offline: true });
    expect(r.ran).toEqual(['TRUST_BOUNDARY']);
  });

  it('credits the registry rules when every lookup completed', async () => {
    const r = await scanDependencies({ directDeps: [{ ecosystem: 'npm', name: 'a' }], lookup: async () => meta() });
    expect(r.ran).toEqual(REGISTRY);
  });

  it('does not credit the registry rules when a lookup failed', async () => {
    const r = await scanDependencies({
      directDeps: [{ ecosystem: 'npm', name: 'a' }, { ecosystem: 'npm', name: 'b' }],
      lookup: async (n) => n === 'b' ? meta({ lookupError: true }) : meta(),
    });
    expect(r.ran).toEqual([]);
  });

  it('withholds PKG_LOWDL and INSTALL_SCRIPTS when the registry gave no data for them', async () => {
    const r = await scanDependencies({
      directDeps: [{ ecosystem: 'PyPI', name: 'a' }],
      lookup: async () => meta({ weeklyDownloads: null, hasInstallScripts: null }),
    });
    expect(r.ran).toEqual(REGISTRY.filter(id => id !== 'PKG_LOWDL' && id !== 'INSTALL_SCRIPTS'));
  });
});
