import { describe, it, expect, vi, afterEach, beforeAll } from 'vitest';
import { mkdtempSync, mkdirSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { compareSemver, comparePep440, queryLocal } from '../../plugin/scripts/lib/osvlocal.mjs';
import { scanDependencies } from '../../plugin/scripts/scan-lockfile.mjs';

let db;
const rec = (eco, v) => writeFileSync(join(db, eco, `${v.id}.json`), JSON.stringify(v, null, 2));

beforeAll(() => {
  db = mkdtempSync(join(tmpdir(), 'aisec-osv-'));
  mkdirSync(join(db, 'npm')); mkdirSync(join(db, 'PyPI'));
  rec('npm', { id: 'GHSA-lodash', aliases: ['CVE-2021-23337'], summary: 'Command injection',
    database_specific: { severity: 'HIGH' },
    affected: [{ package: { ecosystem: 'npm', name: 'lodash' }, ranges: [{ type: 'SEMVER', events: [{ introduced: '0' }, { fixed: '4.17.21' }] }] }] });
  rec('npm', { id: 'MAL-2025-1', summary: 'Malicious code in evil-pkg',
    affected: [{ package: { ecosystem: 'npm', name: 'evil-pkg' }, versions: ['1.0.0'] }] });
  rec('npm', { id: 'GHSA-gone', withdrawn: '2024-01-01T00:00:00Z',
    affected: [{ package: { ecosystem: 'npm', name: 'lodash' }, versions: ['4.17.20'] }] });
  rec('npm', { id: 'GHSA-last', affected: [{ package: { ecosystem: 'npm', name: 'left-pad' },
    ranges: [{ type: 'SEMVER', events: [{ introduced: '1.0.0' }, { last_affected: '1.2.0' }] }] }] });
  rec('PyPI', { id: 'PYSEC-1', affected: [{ package: { ecosystem: 'PyPI', name: 'Requests_Lib' },
    ranges: [{ type: 'ECOSYSTEM', events: [{ introduced: '0' }, { fixed: '2.1.0' }] }], versions: ['1.0', '2.0.0'] }] });
  rec('PyPI', { id: 'PYSEC-2', affected: [{ package: { ecosystem: 'PyPI', name: 'nolist' },
    ranges: [{ type: 'ECOSYSTEM', events: [{ introduced: '0' }, { fixed: '3.0' }] }] }] });
});
afterEach(() => vi.unstubAllGlobals());

const dep = (ecosystem, name, version) => ({ ecosystem, name, version });
const ids = (r, d) => r.map.get(`${d.ecosystem}/${d.name}@${d.version}`);

describe('compareSemver', () => {
  it('orders releases, prereleases and OSV "0"', () => {
    expect(compareSemver('1.2.3', '1.10.0')).toBeLessThan(0);
    expect(compareSemver('1.0.0-alpha', '1.0.0')).toBeLessThan(0);
    expect(compareSemver('1.0.0-alpha.2', '1.0.0-alpha.10')).toBeLessThan(0);
    expect(compareSemver('1.0.0-alpha', '1.0.0-1')).toBeGreaterThan(0);
    expect(compareSemver('0', '0.0.1')).toBeLessThan(0);
    expect(compareSemver('not-a-version', '1.0.0')).toBeNull();
    expect(compareSemver('13.0', '13.0.0')).toBe(0);
  });
});

describe('comparePep440', () => {
  it('orders dev < pre < final < post, ignores trailing zeros, honours epochs', () => {
    const order = ['1.0.dev1', '1.0a1', '1.0b2', '1.0rc1', '1.0', '1.0.post1', '1.0.1', '1!0.1'];
    for (let i = 1; i < order.length; i++) expect(comparePep440(order[i - 1], order[i]), `${order[i - 1]} < ${order[i]}`).toBeLessThan(0);
    expect(comparePep440('3.2', '3.2.0')).toBe(0);
    expect(comparePep440('2.0.0-rc.1', '2.0.0rc1')).toBe(0);
    expect(comparePep440('garbage!', '1.0')).toBeNull();
  });
});

describe('queryLocal', () => {
  it('evaluates SEMVER ranges at their boundaries', () => {
    const a = dep('npm', 'lodash', '4.17.20'), b = dep('npm', 'lodash', '4.17.21');
    const r = queryLocal([a, b], db);
    expect(ids(r, a)).toEqual(['GHSA-lodash']);   // withdrawn GHSA-gone ignored
    expect(ids(r, b)).toEqual([]);                // fixed = clean, and answered
    expect(r.unknown.size).toBe(0);
    expect(r.details.get('GHSA-lodash')).toMatchObject({ cveId: 'CVE-2021-23337', severity: 'HIGH' });
  });

  it('handles last_affected as inclusive', () => {
    const r = queryLocal([dep('npm', 'left-pad', '1.2.0'), dep('npm', 'left-pad', '1.2.1')], db);
    expect(ids(r, dep('npm', 'left-pad', '1.2.0'))).toEqual(['GHSA-last']);
    expect(ids(r, dep('npm', 'left-pad', '1.2.1'))).toEqual([]);
  });

  it('matches enumerated versions, floors MAL- at CRITICAL', () => {
    const d = dep('npm', 'evil-pkg', '1.0.0');
    const r = queryLocal([d], db);
    expect(ids(r, d)).toEqual(['MAL-2025-1']);
    expect(r.details.get('MAL-2025-1').severity).toBe('CRITICAL');
  });

  it('normalises PyPI names and trusts the enumerated list for ECOSYSTEM ranges', () => {
    const hit = dep('PyPI', 'requests-lib', '2.0.0'), miss = dep('PyPI', 'requests-lib', '2.1.0');
    const r = queryLocal([hit, miss], db);
    expect(ids(r, hit)).toEqual(['PYSEC-1']);
    expect(ids(r, miss)).toEqual([]);
  });

  it('evaluates PyPI ECOSYSTEM ranges with PEP 440 ordering when no list is given', () => {
    const r = queryLocal([dep('PyPI', 'nolist', '2.0'), dep('PyPI', 'nolist', '3.0.0')], db);
    expect(ids(r, dep('PyPI', 'nolist', '2.0'))).toEqual(['PYSEC-2']);
    expect(ids(r, dep('PyPI', 'nolist', '3.0.0'))).toEqual([]);
    expect(r.unknown.size).toBe(0);
  });

  it('matches PyPI versions by meaning, not by string (3.2.0 == 3.2)', () => {
    rec('PyPI', { id: 'PYSEC-3', affected: [{ package: { ecosystem: 'PyPI', name: 'django' }, versions: ['3.2'] }] });
    const d = dep('PyPI', 'Django', '3.2.0');
    expect(ids(queryLocal([d], db), d)).toEqual(['PYSEC-3']);
  });

  it('reports a version it cannot order as unknown, never clean', () => {
    const d = dep('PyPI', 'nolist', 'not a version!');
    expect(queryLocal([d], db).unknown.has('PyPI/nolist@not a version!')).toBe(true);
  });

  it('reports a missing ecosystem directory as unchecked', () => {
    const empty = mkdtempSync(join(tmpdir(), 'aisec-osv-empty-'));
    const r = queryLocal([dep('npm', 'lodash', '4.17.20')], empty);
    expect(r.unknown.has('npm/lodash@4.17.20')).toBe(true);
    expect(r.errors[0]).toMatch(/no npm data in OSV mirror/);
  });

  it('says when the mirror is stale', () => {
    const r = queryLocal([dep('npm', 'lodash', '4.17.20')], db, { now: Date.now() + 30 * 86_400_000 });
    expect(r.notes[0]).toMatch(/last synced 30 days ago/);
  });
});

describe('scanDependencies with --osv-db', () => {
  it('runs vulnerability matching offline, with no network at all', async () => {
    const fetchSpy = vi.fn(async () => { throw new Error('network used'); });
    vi.stubGlobal('fetch', fetchSpy);
    const lockfile = { path: 'package-lock.json', name: 'package-lock.json', text: JSON.stringify({
      lockfileVersion: 3, packages: { '': {}, 'node_modules/evil-pkg': { version: '1.0.0' }, 'node_modules/lodash': { version: '4.17.20' } } }) };
    const r = await scanDependencies({ lockfiles: [lockfile], offline: true, osvDb: db });
    expect(fetchSpy).not.toHaveBeenCalled();
    const vulns = r.findings.filter(f => f.id === 'VULN_KNOWN').map(f => f.message);
    expect(vulns.some(m => m.includes('MAL-2025-1'))).toBe(true);
    expect(vulns.some(m => m.includes('CVE-2021-23337 (GHSA-lodash)'))).toBe(true);
    expect(r.skipped.some(s => s.includes('vulnerability lookup skipped'))).toBe(false);
  });
});
