// Which registry each dependency lookup goes to, and which packages must never
// leave the machine. Read from the *user's* npm/pip config, the same files a
// company points at Artifactory / Nexus / CodeArtifact.
//
// The scanned project's own .npmrc is deliberately NOT honoured: aisec scans
// untrusted code, and a hostile .npmrc could redirect every lookup to a server
// that collects internal package names and answers "clean" for everything.
import { readFileSync } from 'node:fs';
import { homedir, platform } from 'node:os';
import { join } from 'node:path';

export const PUBLIC_NPM = 'https://registry.npmjs.org/';
export const PUBLIC_PYPI = 'https://pypi.org/';

const slash = (u) => (u.endsWith('/') ? u : `${u}/`);
const readOr = (p) => { try { return readFileSync(p, 'utf8'); } catch { return null; } };
// npm expands ${VAR} in .npmrc values; tokens are usually `${NPM_TOKEN}`.
const expand = (v, env) => v.replace(/\$\{([^}]+)\}/g, (_, k) => env[k] ?? '');

export function parseNpmrc(text, env = {}) {
  const out = {};
  for (const raw of String(text).split(/\r?\n/)) {
    const line = raw.trim();
    if (!line || line.startsWith(';') || line.startsWith('#')) continue;
    const i = line.indexOf('=');
    if (i < 0) continue;
    out[line.slice(0, i).trim()] = expand(line.slice(i + 1).trim().replace(/^"(.*)"$/, '$1'), env);
  }
  return out;
}

// pip.conf / pip.ini: only [global] index-url is used.
function pipIndex(text) {
  let section = '';
  for (const raw of String(text).split(/\r?\n/)) {
    const line = raw.trim();
    const s = line.match(/^\[(.+)\]$/);
    if (s) { section = s[1].trim(); continue; }
    const kv = line.match(/^index[-_]url\s*[=:]\s*(\S+)/);
    if (kv && section === 'global') return kv[1];
  }
  return null;
}

function validUrl(u) {
  try { const p = new URL(u); return p.protocol === 'https:' || p.protocol === 'http:'; } catch { return false; }
}

export function loadRegistryConfig({ root = null, home = homedir(), env = process.env, privateScopes = [] } = {}) {
  const notes = [];
  const npmrc = parseNpmrc(readOr(join(home, '.npmrc')) ?? '', env);
  const proj = root ? parseNpmrc(readOr(join(root, '.npmrc')) ?? '', {}) : {};
  let envReg = env.npm_config_registry ?? env.NPM_CONFIG_REGISTRY ?? null;
  // `npx aisec` run inside the project exports the project's .npmrc as
  // npm_config_registry — the untrusted value arriving by a side door.
  if (envReg && proj.registry && slash(envReg) === slash(proj.registry)) {
    notes.push('npm_config_registry matches the scanned project\'s .npmrc (npm exported it) — ignored');
    envReg = null;
  }
  const reg = envReg ?? npmrc.registry ?? PUBLIC_NPM;

  const scopes = {};
  for (const [k, v] of Object.entries(npmrc)) {
    const m = k.match(/^(@[^:]+):registry$/);
    if (m && validUrl(v)) scopes[m[1]] = slash(v);
  }
  const auth = {};
  for (const [k, v] of Object.entries(npmrc)) {
    const m = k.match(/^(\/\/.+\/):(_authToken|_auth)$/);
    if (m && v) auth[m[1]] = m[2] === '_authToken' ? `Bearer ${v}` : `Basic ${v}`;
  }

  let pypi = env.PIP_INDEX_URL ?? env.UV_DEFAULT_INDEX ?? env.UV_INDEX_URL ?? null;
  if (!pypi) {
    const files = platform() === 'win32'
      ? [join(home, 'AppData/Roaming/pip/pip.ini'), join(home, 'pip/pip.ini')]
      : [join(home, 'Library/Application Support/pip/pip.conf'), join(home, '.config/pip/pip.conf'), join(home, '.pip/pip.conf')];
    for (const f of files) { const t = readOr(f); if (t && (pypi = pipIndex(t))) break; }
  }

  if (root) {
    const redirects = Object.keys(proj).filter(k => k === 'registry' || k.endsWith(':registry'));
    if (redirects.length) {
      notes.push(`${join(root, '.npmrc')}: sets ${redirects.join(', ')} — not used, because the scanned project is untrusted; ` +
        'put the registry in ~/.npmrc or npm_config_registry to use it');
    }
  }

  // `https://user:pass@host/…` (the usual Artifactory pip setup) cannot be fetched —
  // fetch rejects URLs with credentials — and the password must not ride along in
  // the URL into error messages. Move it into the auth table, keyed to that path.
  const takeCreds = (u) => {
    const p = new URL(u);
    if (!p.username) return u;
    // Keyed to the base lookups use (a PyPI index's /simple is not on the JSON API path).
    const key = `//${p.host}${slash(p.pathname.replace(/\/simple\/?$/, ''))}`;
    auth[key] ??= `Basic ${Buffer.from(`${decodeURIComponent(p.username)}:${decodeURIComponent(p.password)}`).toString('base64')}`;
    p.username = ''; p.password = '';
    return p.href;
  };
  for (const s of Object.keys(scopes)) scopes[s] = takeCreds(scopes[s]);

  const cfg = {
    npm: validUrl(reg) ? slash(takeCreds(reg)) : PUBLIC_NPM,
    scopes,
    auth,
    pypi: pypi && validUrl(pypi) ? slash(takeCreds(pypi).replace(/\/simple\/?$/, '')) : PUBLIC_PYPI,
    // Scopes whose names must not reach any public service: every scope mapped to
    // a non-public registry, plus anything named with --private-scope.
    privateScopes: new Set([
      ...Object.entries(scopes).filter(([, u]) => u !== PUBLIC_NPM).map(([s]) => s),
      ...privateScopes.map(s => (s.startsWith('@') ? s : `@${s}`)),
    ]),
    notes,
  };
  if (!validUrl(reg)) notes.push(`npm registry setting is not an http(s) URL — using ${PUBLIC_NPM}`);
  return cfg;
}

export const isPrivate = (cfg, name) =>
  !!cfg && typeof name === 'string' && name.startsWith('@') && cfg.privateScopes.has(name.split('/')[0]);

// Registry base for one npm package: its scope's registry, else the default.
export function npmRegistryFor(cfg, name) {
  if (!cfg) return PUBLIC_NPM;
  const scope = name.startsWith('@') ? name.split('/')[0] : null;
  return (scope && cfg.scopes[scope]) || cfg.npm;
}

// npm's nerf-dart rule: the longest `//host/path/` key that prefixes the URL
// (protocol stripped). Tokens never go to any other host.
export function authFor(cfg, url) {
  if (!cfg) return null;
  // Never in cleartext, except to this machine.
  const { protocol, hostname } = new URL(url);
  if (protocol !== 'https:' && !['localhost', '127.0.0.1', '[::1]'].includes(hostname)) return null;
  const bare = url.replace(/^https?:/, '');
  let best = null;
  for (const k of Object.keys(cfg.auth)) if (bare.startsWith(k) && (!best || k.length > best.length)) best = k;
  return best ? cfg.auth[best] : null;
}
