import { readFileSync, readdirSync, existsSync } from 'node:fs';
import { join } from 'node:path';
import { LOCKFILE_NAMES } from './lockparse.mjs';

// Manifest and lockfile discovery for scan-lockfile.mjs (split out to keep that file under 500 lines).

// Lockfiles we cannot parse but must not pretend we did not see. The regex catches the
// `*.lock` / `*-lock.json` family; these four are named because they match no pattern.
const EXTRA_LOCKFILE_NAMES = new Set(['bun.lockb', 'bun.lock', 'go.sum', 'go.mod', 'gradle.lockfile']);
const LOCKFILE_SHAPE_RE = /\.lock$|-lock\.(json|yaml)$/;

// PEP 508: the requirement name is the leading run before any extras, specifier or marker.
const PEP508_NAME_RE = /^([A-Za-z0-9][A-Za-z0-9._-]*)/;

/**
 * Collect the lockfiles under `root`.
 * Returns `{lockfiles, skipped}`. A file we cannot read is skipped, never fatal —
 * one odd entry (a *directory* named `package-lock.json`) must not abort the scan.
 */
export function collectLockfiles(root) {
  const lockfiles = [];
  const skipped = [];
  for (const name of LOCKFILE_NAMES) {
    const path = join(root, name);
    if (!existsSync(path)) continue;
    try {
      lockfiles.push({ path, name, text: readFileSync(path, 'utf8') });
    } catch (err) {
      skipped.push(`${path}: could not be read — dependency scan skipped for this file (${err.message})`);
    }
  }
  // Surface lockfiles we cannot parse so they are reported as skipped, not ignored.
  let entries = [];
  try { entries = readdirSync(root, { withFileTypes: true }); }
  catch (err) {
    skipped.push(`${root}: directory listing failed — unrecognized lockfiles were not surveyed (${err.message})`);
  }
  for (const entry of entries) {
    if (!entry.isFile() || LOCKFILE_NAMES.includes(entry.name)) continue;
    if (!LOCKFILE_SHAPE_RE.test(entry.name) && !EXTRA_LOCKFILE_NAMES.has(entry.name)) continue;
    lockfiles.push({ path: join(root, entry.name), name: entry.name, text: '' });
  }
  return { lockfiles, skipped };
}

/** Body of a single TOML table, as raw lines. Good enough for the two keys we read. */
function tomlSection(text, header) {
  const out = [];
  let inSection = false;
  for (const raw of text.split('\n')) {
    const t = raw.trim();
    if (t.startsWith('[')) { inSection = t.replace(/\s*#.*$/, '').trim() === header; continue; }
    if (inSection) out.push(raw);
  }
  return out.join('\n');
}

/**
 * The contents of an inline/multi-line TOML array assigned to `key`, or null.
 * The closing bracket is found with quote and comment awareness: PEP 508 extras put a
 * literal `]` inside a string (`"httpx[http2]==0.27.0"`), and a naive indexOf stops there,
 * silently dropping every dependency after the first one that declares an extra.
 */
function tomlArray(body, key) {
  const m = body.match(new RegExp(`^\\s*${key}\\s*=\\s*\\[`, 'm'));
  if (!m) return null;
  const start = m.index + m[0].length;
  let quote = null;
  for (let i = start; i < body.length; i++) {
    const ch = body[i];
    if (quote) { if (ch === quote) quote = null; continue; }
    if (ch === '"' || ch === "'") { quote = ch; continue; }
    if (ch === '#') { while (i < body.length && body[i] !== '\n') i++; continue; }
    if (ch === ']') return body.slice(start, i);
  }
  return null;
}

const quotedStrings = (s) => [...s.matchAll(/["']([^"']+)["']/g)].map(m => m[1]);
const pep508Name = (req) => (String(req).trim().match(PEP508_NAME_RE) ?? [])[1] ?? null;

/**
 * Direct dependency names from `requirements.txt`, including specifiers `parseLockfile`
 * ignores — registry metadata checks need only a name, not a resolved version.
 */
function requirementNames(text) {
  const names = [];
  const notes = [];
  for (const raw of text.split('\n')) {
    const line = raw.split(/\s+#/)[0].trim();
    if (!line || line.startsWith('#')) continue;
    if (line.startsWith('-')) { notes.push(line); continue; }
    if (line.includes('://')) { notes.push(line); continue; }
    const name = pep508Name(line);
    if (name) names.push(name);
  }
  return { names, notes };
}

/**
 * Collect direct dependencies under `root` across npm and PyPI.
 * Returns `{deps, scanned, skipped}`. Every manifest section left uncollected is named in
 * `skipped` — the registry rules are the only checks these packages get, so a section read
 * in silence is a check that silently never ran.
 */
export function collectDirectDeps(root) {
  const deps = [];
  const scanned = [];
  const skipped = [];
  const seen = new Set();
  const push = (ecosystem, name) => {
    if (!name) return;
    const key = `${ecosystem}/${name}`;
    if (seen.has(key)) return;
    seen.add(key);
    deps.push({ ecosystem, name });
  };

  const pkgPath = join(root, 'package.json');
  if (existsSync(pkgPath)) {
    let pkg = null;
    try {
      pkg = JSON.parse(readFileSync(pkgPath, 'utf8'));
      scanned.push(pkgPath);
    } catch (err) {
      skipped.push(`${pkgPath}: manifest unreadable — no direct npm dependencies were checked (${err.message})`);
    }
    if (pkg && typeof pkg === 'object') {
      // optionalDependencies are installed by default by npm; omitting them left a real
      // supply-chain vector entirely unscanned.
      for (const section of ['dependencies', 'optionalDependencies']) {
        const v = pkg[section];
        if (v && typeof v === 'object') for (const name of Object.keys(v)) push('npm', name);
      }
      const uncollected = ['devDependencies', 'peerDependencies']
        .filter(s => pkg[s] && typeof pkg[s] === 'object' && Object.keys(pkg[s]).length > 0);
      if (uncollected.length > 0) {
        skipped.push(`${pkgPath}: ${uncollected.join(' and ')} were not collected — ` +
          `registry metadata checks did not cover those sections`);
      }
    }
  }

  const pyPath = join(root, 'pyproject.toml');
  if (existsSync(pyPath)) {
    let text = null;
    try { text = readFileSync(pyPath, 'utf8'); scanned.push(pyPath); }
    catch (err) {
      skipped.push(`${pyPath}: manifest unreadable — no direct PyPI dependencies were checked (${err.message})`);
    }
    if (text !== null) {
      const frag = tomlArray(tomlSection(text, '[project]'), 'dependencies');
      if (frag === null) {
        skipped.push(`${pyPath}: no [project] dependencies array found — ` +
          `direct PyPI dependencies were not collected from this manifest`);
      } else {
        for (const req of quotedStrings(frag)) push('PyPI', pep508Name(req));
      }
      if (/^\s*\[project\.optional-dependencies\]/m.test(text)) {
        skipped.push(`${pyPath}: [project.optional-dependencies] was not collected — ` +
          `those extras received no registry metadata checks`);
      }
      if (/^\s*\[tool\.poetry\.dependencies\]/m.test(text)) {
        skipped.push(`${pyPath}: [tool.poetry.dependencies] was not collected — ` +
          `poetry-style direct dependencies received no registry metadata checks`);
      }
    }
  }

  const reqPath = join(root, 'requirements.txt');
  if (existsSync(reqPath)) {
    try {
      const { names, notes } = requirementNames(readFileSync(reqPath, 'utf8'));
      scanned.push(reqPath);
      for (const n of names) push('PyPI', n);
      for (const n of notes) {
        skipped.push(`${reqPath}: "${n}" was not resolved — ` +
          `included files, editable installs and direct URLs are not followed`);
      }
    } catch (err) {
      skipped.push(`${reqPath}: could not be read — no direct PyPI dependencies were checked (${err.message})`);
    }
  }

  if (scanned.length === 0) {
    skipped.push('no package.json, pyproject.toml or requirements.txt found — ' +
      'registry metadata checks did not run for any direct dependency');
  }
  return { deps, scanned, skipped };
}
