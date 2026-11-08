// Vulnerability matching against a local OSV mirror, so nothing about the
// dependency tree leaves the network. The mirror is OSV's own per-ecosystem
// dump, unzipped as-is:
//
//   curl -fsSLO https://osv-vulnerabilities.storage.googleapis.com/npm/all.zip
//   unzip -oq all.zip -d <dir>/npm        (same for PyPI → <dir>/PyPI)
//
// Same contract as queryBatch: { map, unknown, errors } — a dep we could not
// decide is `unknown`, never clean — plus `details` (id → vulnDetail) and
// `notes` (coverage caveats such as mirror age).
import { readdirSync, readFileSync, statSync } from 'node:fs';
import { join } from 'node:path';
import { depKey, vulnDetail } from './osv.mjs';

const STALE_DAYS = 7;
const DAY = 86_400_000;

// PEP 503 normalisation; npm names are already canonical.
const norm = (eco, n) => (eco === 'PyPI' ? n.toLowerCase().replace(/[-_.]+/g, '-') : n);

// Minor/patch optional: OSV's npm ECOSYSTEM ranges include bounds like "13.0".
const SEMVER_RE = /^v?(\d+)(?:\.(\d+))?(?:\.(\d+))?(?:-([0-9A-Za-z.-]+))?(?:\+.*)?$/;

// semver 2.0.0 precedence. null = not a version we can order.
export function compareSemver(a, b) {
  if (a === '0') return b === '0' ? 0 : -1; // OSV's "from the beginning"
  if (b === '0') return 1;
  const x = SEMVER_RE.exec(a), y = SEMVER_RE.exec(b);
  if (!x || !y) return null;
  for (let i = 1; i <= 3; i++) if (+(x[i] ?? 0) !== +(y[i] ?? 0)) return +(x[i] ?? 0) - +(y[i] ?? 0);
  if (!x[4] || !y[4]) return x[4] ? -1 : y[4] ? 1 : 0; // a release outranks its prereleases
  const p = x[4].split('.'), q = y[4].split('.');
  for (let i = 0; i < Math.max(p.length, q.length); i++) {
    if (p[i] === undefined) return -1;
    if (q[i] === undefined) return 1;
    const pn = /^\d+$/.test(p[i]), qn = /^\d+$/.test(q[i]);
    if (pn && qn && +p[i] !== +q[i]) return +p[i] - +q[i];
    if (pn !== qn) return pn ? -1 : 1;
    if (!pn && p[i] !== q[i]) return p[i] < q[i] ? -1 : 1;
  }
  return 0;
}

const PEP440_RE = /^v?(?:(\d+)!)?(\d+(?:\.\d+)*)(?:[-_.]?(a|alpha|b|beta|c|rc|pre|preview)[-_.]?(\d*))?(?:-(\d+)|[-_.]?(?:post|rev|r)[-_.]?(\d*))?(?:[-_.]?dev[-_.]?(\d*))?(?:\+[a-z0-9.]+)?$/;
const PRE = { a: 0, alpha: 0, b: 1, beta: 1, c: 2, rc: 2, pre: 2, preview: 2 };

// PEP 440 sort key: epoch, release (trailing zeros insignificant, so 3.2 == 3.2.0),
// then pre < final < post, with dev releases first within each.
function pepKey(v) {
  const m = PEP440_RE.exec(String(v).trim().toLowerCase());
  if (!m) return null;
  const [, epoch, rel, pre, preN, postA, postB, dev] = m;
  const post = postA ?? postB;
  const release = rel.split('.').map(Number);
  while (release.length > 1 && release[release.length - 1] === 0) release.pop();
  return {
    epoch: +(epoch ?? 0), release,
    pre: pre ? [PRE[pre], +(preN || 0)] : (post === undefined && dev !== undefined ? [-Infinity, 0] : [Infinity, 0]),
    post: post === undefined ? -Infinity : +(post || 0),
    dev: dev === undefined ? Infinity : +(dev || 0),
  };
}

export function comparePep440(a, b) {
  const x = pepKey(a), y = pepKey(b);
  if (!x || !y) return null;
  if (x.epoch !== y.epoch) return x.epoch - y.epoch;
  for (let i = 0; i < Math.max(x.release.length, y.release.length); i++) {
    const d = (x.release[i] ?? 0) - (y.release[i] ?? 0);
    if (d) return d;
  }
  for (const [p, q] of [[x.pre[0], y.pre[0]], [x.pre[1], y.pre[1]], [x.post, y.post], [x.dev, y.dev]]) {
    if (p !== q) return p < q ? -1 : 1;
  }
  return 0;
}

const cmpFor = (eco) => (eco === 'PyPI' ? comparePep440 : compareSemver);

// OSV range evaluation (spec: "Evaluation"). true/false, or null if undecidable.
function inRange(range, version, cmp) {
  const events = (range.events ?? []).map(e => {
    const [kind, v] = Object.entries(e)[0] ?? [];
    return { kind, v: String(v) };
  });
  if (cmp(version, '0') === null) return null;
  if (events.some(e => cmp(e.v, '0') === null)) return null;
  events.sort((a, b) => cmp(a.v, b.v));
  let affected = false;
  for (const e of events) {
    const c = cmp(version, e.v);
    if (e.kind === 'introduced' && c >= 0) affected = true;
    else if (e.kind === 'fixed' && c >= 0) affected = false;
    else if (e.kind === 'last_affected' && c > 0) affected = false;
  }
  return affected;
}

// Does this `affected[]` entry cover `version`? true/false/null(undecidable).
export function affects(entry, eco, version) {
  const cmp = cmpFor(eco);
  // Equality by version semantics, not by string: PyPI's "3.2.0" is "3.2".
  if (Array.isArray(entry.versions) && entry.versions.some(x => x === version || cmp(String(x), version) === 0)) return true;
  let undecided = false;
  for (const r of entry.ranges ?? []) {
    if (r.type === 'GIT') continue; // commit ranges; the enumerated versions cover them
    // SEMVER is semver for every ecosystem; ECOSYSTEM is semver for npm, PEP 440 for PyPI.
    const hit = inRange(r, version, r.type === 'SEMVER' ? compareSemver : cmp);
    if (hit) return true;
    if (hit === null) undecided = true;
  }
  return undecided ? null : false;
}

export function queryLocal(deps, dir, { now = Date.now() } = {}) {
  const map = new Map(), unknown = new Set(), errors = [], notes = [], details = new Map();
  const byEco = new Map();
  for (const d of deps) {
    if (!d?.name || !d?.version || !d?.ecosystem) { unknown.add(depKey(d ?? {})); continue; }
    if (!byEco.has(d.ecosystem)) byEco.set(d.ecosystem, []);
    byEco.get(d.ecosystem).push(d);
  }

  for (const [eco, list] of byEco) {
    const ecoDir = join(dir, eco);
    let files;
    try { files = readdirSync(ecoDir).filter(f => f.endsWith('.json')); }
    catch (err) {
      for (const d of list) unknown.add(depKey(d));
      errors.push(`no ${eco} data in OSV mirror ${dir} (${err.code ?? err.message}) — ${list.length} ${eco} package(s) not checked`);
      continue;
    }
    if (files.length === 0) {
      for (const d of list) unknown.add(depKey(d));
      errors.push(`OSV mirror ${ecoDir} is empty — ${list.length} ${eco} package(s) not checked`);
      continue;
    }
    // A mirror is only as current as its last sync. Advisories published since
    // then are invisible, and the report has to say so.
    const age = Math.floor((now - statSync(ecoDir).mtimeMs) / DAY);
    if (age > STALE_DAYS) notes.push(`OSV mirror for ${eco} was last synced ${age} days ago — advisories published since then were not checked`);

    const wanted = new Map(); // normalised name → deps
    for (const d of list) {
      const k = norm(eco, d.name);
      if (!wanted.has(k)) wanted.set(k, []);
      wanted.get(k).push(d);
      map.set(depKey(d), []); // answered unless proven otherwise below
    }

    // ponytail: parses every record each run (seconds for ~100k files); a
    // prebuilt name index is the upgrade when that gets slow.
    for (const f of files) {
      let text;
      try { text = readFileSync(join(ecoDir, f), 'utf8'); } catch { errors.push(`${f}: unreadable mirror record`); continue; }
      // Cheap prefilter: only parse records naming a package we have.
      const names = [...text.matchAll(/"name"\s*:\s*"([^"]+)"/g)].map(m => norm(eco, m[1]));
      if (!names.some(n => wanted.has(n))) continue;
      let v;
      try { v = JSON.parse(text); } catch { errors.push(`${f}: malformed mirror record`); continue; }
      if (v.withdrawn) continue;
      for (const entry of v.affected ?? []) {
        if (entry?.package?.ecosystem !== eco) continue;
        for (const d of wanted.get(norm(eco, String(entry.package.name ?? ''))) ?? []) {
          const hit = affects(entry, eco, d.version);
          const key = depKey(d);
          if (hit === null) {
            unknown.add(key);
            errors.push(`${v.id}: cannot evaluate its version ranges for ${key}`);
          } else if (hit && !map.get(key).includes(v.id)) {
            map.get(key).push(v.id);
            details.set(v.id, vulnDetail(v, v.id));
          }
        }
      }
    }
  }
  return { map, unknown, errors, notes, details };
}
