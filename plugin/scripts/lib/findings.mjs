export const SEVERITIES = ['HIGH', 'MED', 'LOW', 'WARN'];
export const CONFIDENCES = ['HIGH', 'MED', 'LOW'];
export const SOURCES = ['rule', 'model'];

const SEV_RANK = { HIGH: 0, MED: 1, LOW: 2, WARN: 3 };
const CONF_RANK = { HIGH: 0, MED: 1, LOW: 2 };

export function finding({ id, severity, confidence = 'HIGH', source = 'rule', file, line = null, message, hint }) {
  if (!SEVERITIES.includes(severity)) throw new Error(`bad severity: ${severity}`);
  if (!CONFIDENCES.includes(confidence)) throw new Error(`bad confidence: ${confidence}`);
  if (!SOURCES.includes(source)) throw new Error(`bad source: ${source}`);
  return { id, severity, confidence, source, file, line, message, hint };
}

export function sortFindings(list) {
  return [...list].sort((a, b) =>
    SEV_RANK[a.severity] - SEV_RANK[b.severity] ||
    CONF_RANK[a.confidence] - CONF_RANK[b.confidence] ||
    a.id.localeCompare(b.id));
}

export function emptyReport() {
  return { findings: [], scanned: [], skipped: [], coverage: [] };
}

// Secrets must never be printed whole, not even in an error path.
export function mask(v) {
  const s = String(v);
  return s.length > 4 ? `${s.slice(0, 4)}…(${s.length} chars)` : `…(${s.length} chars)`;
}

// Credentials embedded in free text — command lines, args, URLs — masked in
// place. Known token shapes anywhere; values of secret-named flags, query
// parameters, and URL userinfo regardless of shape.
const TOKEN_RE = /\b(?:sk-ant-[A-Za-z0-9_-]{20,}|sk-[A-Za-z0-9_-]{20,}|gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{22,}|AKIA[0-9A-Z]{16}|xox[baprs]-[A-Za-z0-9-]{10,}|AIza[0-9A-Za-z_-]{35})/g;
const SECRET_NAME = '[\\w-]*(?:key|token|secret|passw(?:or)?d|auth|credential|sig)[\\w-]*';
const FLAG_RE = new RegExp(`(--?${SECRET_NAME}[= ])("[^"]*"|'[^']*'|\\S+)`, 'gi');
const QUERY_RE = new RegExp(`([?&]${SECRET_NAME}=)([^&#\\s]+)`, 'gi');
const USERINFO_RE = /(\b[a-z][a-z0-9+.-]*:\/\/)[^/@\s:]+:[^/@\s]+@/gi;

export function redact(v) {
  return String(v)
    .replace(USERINFO_RE, '$1…@')
    .replace(QUERY_RE, (_, k, val) => `${k}${mask(val)}`)
    .replace(FLAG_RE, (_, k, val) => `${k}${mask(val)}`)
    .replace(TOKEN_RE, (t) => mask(t));
}

// Control characters (ANSI/OSC escapes) in data printed to a terminal can
// rewrite the screen or the window title. Text output passes through this.
export const printable = (s) => String(s).replace(/[\x00-\x09\x0b-\x1f\x7f-\x9f]/g, '?');

export function lineOf(text, needle) {
  const lines = text.split('\n');
  for (let i = 0; i < lines.length; i++) if (lines[i].includes(needle)) return i + 1;
  return null;
}

// Locates a JSON *property*, not just the quoted text. `lineOf(text, '"a"')` matches
// the first line containing `"a"` anywhere — including inside `"args"` — so short or
// generic server keys ("a", "db") were attributed to the wrong line.
export function lineOfKey(text, key) {
  const re = new RegExp(`"${key.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}"\\s*:`);
  const lines = text.split('\n');
  for (let i = 0; i < lines.length; i++) if (re.test(lines[i])) return i + 1;
  return null;
}
