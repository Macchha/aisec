// IaC resource slicing without a parser (zero dependencies). JSON is parsed; YAML and HCL are
// cut into per-resource text by indent / brace counting, so what rules read from them is regex
// over a slice, which is why their findings carry MED confidence.

/** Line lookup: `at(index)` is the 1-based line of `index`. */
export function lineIndex(text) {
  const starts = [0];
  for (let k = text.indexOf('\n'); k !== -1; k = text.indexOf('\n', k + 1)) starts.push(k + 1);
  return idx => {
    let lo = 0, hi = starts.length - 1;
    while (lo < hi) {
      const mid = (lo + hi + 1) >> 1;
      if (starts[mid] <= idx) lo = mid; else hi = mid - 1;
    }
    return lo + 1;
  };
}

const MAX_NEST = 100;

// Index after the string whose opening quote is just before `i`. `${...}` interpolations may hold quotes.
function skipString(text, i, depth) {
  if (depth > MAX_NEST) throw new Error('HCL string interpolation nested too deeply');
  for (; i < text.length; i++) {
    const c = text[i];
    if (c === '\\') i++;
    else if (c === '"') return i + 1;
    else if (c === '\n') return i; // a stray quote cannot eat the file
    else if ((c === '$' || c === '%') && text[i + 1] === '{') {
      if (text[i - 1] === c && c === '$') continue; // `$${` is a literal
      i = skipInterp(text, i + 2, depth + 1) - 1;
    }
  }
  return i;
}

function skipInterp(text, i, depth) {
  let braces = 1;
  while (i < text.length) {
    const c = text[i];
    if (c === '"') i = skipString(text, i + 1, depth);
    else {
      if (c === '{') braces++;
      else if (c === '}' && --braces === 0) return i + 1;
      i++;
    }
  }
  return i;
}

const HEREDOC_RE = /<<-?([A-Za-z_]\w*)[ \t]*\r?\n/y;

// Index of the `}` closing the `{` at `open`, or -1. Strings, comments and heredocs are skipped.
export function hclEnd(text, open) {
  let depth = 0;
  for (let i = open; i < text.length;) {
    const c = text[i];
    if (c === '"') i = skipString(text, i + 1, 0);
    else if (c === '#' || (c === '/' && text[i + 1] === '/')) {
      const nl = text.indexOf('\n', i);
      i = nl === -1 ? text.length : nl;
    } else if (c === '/' && text[i + 1] === '*') {
      const e = text.indexOf('*/', i + 2);
      i = e === -1 ? text.length : e + 2;
    } else if (c === '<' && text[i + 1] === '<' && (HEREDOC_RE.lastIndex = i, HEREDOC_RE.test(text))) {
      const tag = text.slice(i + 2).match(/^-?([A-Za-z_]\w*)/)[1];
      let p = HEREDOC_RE.lastIndex;
      for (;;) {
        const nl = text.indexOf('\n', p);
        const line = text.slice(p, nl === -1 ? text.length : nl).trim();
        if (line === tag || nl === -1) { p = nl === -1 ? text.length : nl; break; }
        p = nl + 1;
      }
      i = p;
    } else {
      if (c === '{') depth++;
      else if (c === '}' && --depth === 0) return i;
      i++;
    }
  }
  return -1;
}

// `resource "type" "name" {` and `data "aws_iam_policy_document" "name" {` at line start.
const HCL_HEAD_RE = /^(?:resource[ \t]+"([^"\n]+)"|data[ \t]+"(aws_iam_policy_document)")[ \t]+"([^"\n]+)"[ \t]*\{/gm;

function splitHcl(text) {
  const at = lineIndex(text);
  const resources = [];
  HCL_HEAD_RE.lastIndex = 0;
  for (let m; (m = HCL_HEAD_RE.exec(text));) {
    const end = hclEnd(text, m.index + m[0].length - 1);
    const name = m[3];
    if (end === -1) throw new Error(`unbalanced braces in ${m[1] ?? 'data'} "${name}"`);
    resources.push({
      name, type: m[1] ?? `data.${m[2]}`, body: text.slice(m.index, end + 1),
      line: at(m.index), format: 'hcl',
    });
    HCL_HEAD_RE.lastIndex = end + 1;
  }
  return resources;
}

const YAML_KEY_RE = /^[ \t]*(?:([\w.-]+)|"([^"]+)"|'([^']+)'):[ \t]*(?:#.*)?$/;
const YAML_RESOURCES_RE = /^([ \t]*)Resources:[ \t]*(?:#.*)?$/;
const YAML_TYPE_RE = /^[ \t]*Type:[ \t]*["']?([\w:.]+)/;
const indentOf = s => s.length - s.trimStart().length;
const blank = s => /^[ \t]*(?:#.*)?$/.test(s);

// serverless.yml keeps its role statements under `provider:` (`iam.role.statements`, older `iamRoleStatements`),
// outside `Resources:`; the block becomes one synthetic IAM resource so the wildcard rule sees it.
function splitProviderIam(lines) {
  const at = lines.findIndex(l => /^provider:[ \t]*(?:#.*)?$/.test(l));
  if (at === -1) return [];
  let end = at + 1;
  while (end < lines.length && (blank(lines[end]) || indentOf(lines[end]) > 0)) end++;
  const body = lines.slice(at, end).join('\n');
  if (!/\b(?:iam|iamRoleStatements):/.test(body)) return [];
  return [{ name: 'provider.iam', type: 'Serverless::IAM::Provider', body, line: at + 1, format: 'yaml' }];
}

// ponytail: the first resource's indent is taken as the children's; flow-style maps are not sliced.
function splitYaml(text) {
  const lines = text.split('\n').map(l => l.replace(/\r$/, ''));
  const resources = splitProviderIam(lines);
  const head = lines.findIndex(l => YAML_RESOURCES_RE.test(l));
  if (head === -1) return resources;
  const base = indentOf(lines[head]);
  let child = -1, cur = null;
  const close = end => {
    if (!cur) return;
    const inner = lines.slice(cur.at + 1, end);
    const first = inner.find(l => !blank(l));
    const typeLine = first && inner.find(l => !blank(l) && indentOf(l) === indentOf(first) && YAML_TYPE_RE.test(l));
    resources.push({
      name: cur.name, type: typeLine ? YAML_TYPE_RE.exec(typeLine)[1] : '', body: lines.slice(cur.at, end).join('\n'),
      line: cur.at + 1, format: 'yaml',
    });
    cur = null;
  };
  let i = head + 1;
  for (; i < lines.length; i++) {
    const l = lines[i];
    if (blank(l)) continue;
    const ind = indentOf(l);
    if (ind <= base) break;
    if (child === -1) child = ind;
    if (ind === child) {
      close(i);
      const k = YAML_KEY_RE.exec(l);
      if (k) cur = { name: k[1] ?? k[2] ?? k[3], at: i };
    }
  }
  close(i);
  return resources;
}

function splitJson(text) {
  const doc = JSON.parse(text.replace(/^\uFEFF/, ''));
  const at = lineIndex(text);
  if (doc?.Resources && typeof doc.Resources === 'object') {
    const resources = [];
    let from = Math.max(0, text.indexOf('"Resources"'));
    for (const [name, r] of Object.entries(doc.Resources)) {
      const found = text.indexOf(JSON.stringify(name), from);
      if (found !== -1) from = found;
      const props = r?.Properties ?? {};
      resources.push({
        name, type: String(r?.Type ?? ''), body: JSON.stringify(props, null, 2),
        line: at(found === -1 ? from : found), format: 'json', value: props,
      });
    }
    return resources;
  }
  if (doc?.Statement) {
    const i = text.indexOf('"Statement"');
    return [{ name: 'policy', type: 'IAM::PolicyDocument', body: JSON.stringify(doc, null, 2), line: at(Math.max(0, i)), format: 'json', value: doc }];
  }
  return [];
}

/** Cut one IaC file into resources. A file that cannot be sliced yields `error`, never a throw. */
export function splitResources(text, filePath) {
  try {
    if (/\.json$/i.test(filePath)) return { resources: splitJson(text) };
    if (/\.tf$/i.test(filePath)) return { resources: splitHcl(text) };
    return { resources: splitYaml(text) };
  } catch (err) {
    return { resources: [], error: err instanceof RangeError ? 'nesting too deep to read' : err.message };
  }
}

const STATEMENT_KEY_RE = /\bStatement\\?["']?[ \t]*[:=]/g;

// Statement extents [start, end) in policy text. A `Statement:` followed by a newline is a YAML block (one
// `- ` item each); one followed by `[`/`{` is a flow/JSON/HCL list whose `{...}` elements are cut with hclEnd.
// Each key resumes after what it consumed, so the walk is linear. Throws on HCL nesting too deep.
export function statementSpans(text) {
  const spans = [];
  STATEMENT_KEY_RE.lastIndex = 0;
  for (let m; (m = STATEMENT_KEY_RE.exec(text));) {
    let p = STATEMENT_KEY_RE.lastIndex;
    while (text[p] === ' ' || text[p] === '\t') p++;
    const c = text[p];
    if (c === '{') {
      const e = hclEnd(text, p);
      if (e === -1) break;
      spans.push([p, e + 1]); STATEMENT_KEY_RE.lastIndex = e + 1;
    } else if (c === '[') {
      let q = p + 1;
      while (q < text.length && text[q] !== ']') {
        if (text[q] !== '{') { q++; continue; }
        const e = hclEnd(text, q);
        if (e === -1) { q = text.length; break; }
        spans.push([q, e + 1]); q = e + 1;
      }
      STATEMENT_KEY_RE.lastIndex = q;
    } else if (c === '\n' || c === '\r') {
      let ls = text.indexOf('\n', p) + 1, base = -1, start = -1, mapping = null;
      const push = end => { if (start !== -1) spans.push([start, end]); start = -1; };
      for (; ls > 0 && ls < text.length;) {
        let nl = text.indexOf('\n', ls);
        if (nl === -1) nl = text.length;
        let i = ls;
        while (i < nl && (text[i] === ' ' || text[i] === '\t' || text[i] === '\r')) i++;
        if (i < nl) {
          if (base === -1) base = i - ls;
          const ind = i - ls;
          if (ind < base) break;
          if (mapping === null) mapping = text[i] !== '-'; // one statement written as a mapping, not a list
          if (mapping) { if (start === -1) start = ls; }
          else if (ind === base && text[i] === '-') { push(ls); start = ls; }
          else if (ind === base) break;
        }
        ls = nl + 1;
      }
      push(Math.min(ls > 0 ? ls : text.length, text.length));
      STATEMENT_KEY_RE.lastIndex = Math.max(STATEMENT_KEY_RE.lastIndex, Math.min(ls, text.length));
    }
  }
  return spans;
}

const IAM_TYPE_RE = /IAM::|Serverless::Function$|^aws_iam_|^data\.aws_iam_policy_document$/;
// iam:* and sts:* extend the spec's service list: they are the privilege-escalation wildcards.
const WILD_SERVICE_RE = /^(?:bedrock|lambda|s3|dynamodb|iam|sts):\*$/;
const MANAGED_RE = /\b(?:AdministratorAccess|AmazonBedrockFullAccess|PowerUserAccess)(?![\w-])/;
// Keys whose value is walked element by element; the optional quote lets heredoc JSON (`"Action": "*"`) match.
const ACTION_KEY_RE = /\b(?:Action|actions)["']?\s*[:=]/g;
const RESOURCE_KEY_RE = /\b(?:Resource|resources)["']?\s*[:=]/g;
const TOKEN_RE = /^["']?([^"'\s,\]}#]*)/;
const isWildAction = t => t === '*' || WILD_SERVICE_RE.test(t);
const isWildResource = t => t === '*';
export const COMMENT_LINE_RE = /^[ \t]*(?:#|\/\/).*$/gm;
const DENY_RE = /\beffect["']?\s*[:=]\s*["']?Deny/gi;
const STATEMENT_RE = /\bstatement\s*\{/g;
const DENY_ONE_RE = new RegExp(DENY_RE.source, 'i');
const ALLOW_RE = /\bAllow\b/i;
const MAX_DEPTH = 50;

// Index of the first `keyRe` key whose value holds a wildcard element, or -1. A value is a scalar, a
// `[...]` flow list or a `- ` block list; `!Ref`, `!Sub` and `Fn::` values yield no token, so no match.
// Each key resumes after the list it consumed, so the walk is linear.
function firstWildcard(body, keyRe, isWild) {
  keyRe.lastIndex = 0;
  let closeGone = false;
  for (let m; (m = keyRe.exec(body));) {
    let p = keyRe.lastIndex;
    let lineStart = -1; // start of the line the value begins on, when it begins below the key
    while (p < body.length && /\s/.test(body[p])) { if (body[p] === '\n') lineStart = p + 1; p++; }
    const first = body[p];
    const elements = []; // [token, index]
    let end = p;
    if (first === '[') {
      const close = closeGone ? -1 : body.indexOf(']', p);
      if (close === -1) closeGone = true;
      end = close === -1 ? p + 1 : close;
      let at = p + 1;
      for (const part of body.slice(p + 1, end).split(',')) {
        const lead = part.length - part.trimStart().length;
        elements.push([TOKEN_RE.exec(part.trimStart())[1], at + lead]);
        at += part.length + 1;
      }
    } else if (first === '-' && lineStart !== -1) {
      // A block list starts on the line after the key; it ends at the first line not a `- ` at the same
      // indent, so a sibling `- Action:` one level up keeps its own key.
      const indent = p - lineStart;
      for (let ls = lineStart; ls < body.length;) {
        let nl = body.indexOf('\n', ls);
        if (nl === -1) nl = body.length;
        let i = ls;
        while (i < nl && /[ \t\r]/.test(body[i])) i++;
        if (i >= nl) { ls = nl + 1; continue; }
        if (i - ls !== indent || body[i] !== '-') break;
        i++;
        while (body[i] === ' ' || body[i] === '\t') i++;
        elements.push([TOKEN_RE.exec(body.slice(i, nl))[1], i]);
        end = nl;
        ls = nl + 1;
      }
    } else {
      elements.push([TOKEN_RE.exec(body.slice(p, p + 64))[1], p]);
      end = p + 1;
    }
    const hit = elements.find(([t]) => t && isWild(t));
    if (hit) return m.index;
    keyRe.lastIndex = Math.max(end, keyRe.lastIndex);
  }
  return -1;
}

const count = (re, s) => [...s.matchAll(re)].length;
const lineOffset = (body, i) => body.slice(0, i).split('\n').length - 1;

function statements(v, out = [], depth = 0) {
  if (!v || typeof v !== 'object' || depth > MAX_DEPTH) return out;
  if (!Array.isArray(v) && v.Statement) out.push(...[].concat(v.Statement).filter(s => s && typeof s === 'object'));
  for (const x of Object.values(v)) statements(x, out, depth + 1);
  return out;
}

// Statement extents in YAML/HCL policy text: `Statement:` values, else HCL `statement {` blocks. Empty when
// none can be cut (serverless `statements:`, a policy too deeply nested), and the caller reads the whole body.
function policyStatements(body, format) {
  let spans;
  try { spans = statementSpans(body); } catch { return []; }
  if (spans.length || format !== 'hcl') return spans;
  STATEMENT_RE.lastIndex = 0;
  for (let m; (m = STATEMENT_RE.exec(body));) {
    let e;
    try { e = hclEnd(body, m.index + m[0].length - 1); } catch { return []; }
    if (e === -1) return [];
    spans.push([m.index, e + 1]);
    STATEMENT_RE.lastIndex = e + 1;
  }
  return spans;
}

/** `{ action, resource, line }` when the resource grants a wildcard, else null. */
export function wildcardPolicy(resource) {
  if (!IAM_TYPE_RE.test(resource.type)) return null;
  const { format, line } = resource;
  let body = resource.body;
  let hit = null;
  if (format === 'json') {
    for (const s of statements(resource.value)) {
      if (s.Effect !== 'Allow') continue;
      const action = [].concat(s.Action ?? []).some(a => a === '*' || (typeof a === 'string' && WILD_SERVICE_RE.test(a)));
      const res = [].concat(s.Resource ?? []).includes('*');
      if ((action || res) && (!hit || (action && res))) hit = { action, resource: res, line };
    }
  } else {
    body = body.replace(COMMENT_LINE_RE, m => ' '.repeat(m.length));
    const spans = policyStatements(body, format);
    if (spans.length) {
      // Per statement, so "both" means one statement grants both, as in the JSON branch.
      let at = -1;
      for (const [s, e] of spans) {
        const st = body.slice(s, e);
        if (DENY_ONE_RE.test(st)) continue;
        const a = firstWildcard(st, ACTION_KEY_RE, isWildAction), r = firstWildcard(st, RESOURCE_KEY_RE, isWildResource);
        if (a === -1 && r === -1) continue;
        if (!hit || (a !== -1 && r !== -1)) {
          hit = { action: a !== -1, resource: r !== -1 };
          at = s + Math.min(...[a, r].filter(i => i !== -1));
        }
        if (hit.action && hit.resource) break;
      }
      if (hit) hit.line = line + lineOffset(body, at);
    } else {
      const a = firstWildcard(body, ACTION_KEY_RE, isWildAction), r = firstWildcard(body, RESOURCE_KEY_RE, isWildResource);
      // HCL statements default to Allow, so a Deny only cancels when every statement block is one.
      const blocks = format === 'hcl' ? count(STATEMENT_RE, body) : 0;
      const denies = count(DENY_RE, body);
      const denyOnly = blocks > 0 ? denies >= blocks : denies > 0 && !ALLOW_RE.test(body);
      if ((a !== -1 || r !== -1) && !denyOnly) {
        const first = Math.min(...[a, r].filter(i => i !== -1));
        hit = { action: a !== -1, resource: r !== -1, line: line + lineOffset(body, first) };
      }
    }
  }
  if (!hit && MANAGED_RE.test(body)) {
    const m = MANAGED_RE.exec(body);
    hit = { action: true, resource: true, line: format === 'json' ? line : line + lineOffset(body, m.index) };
  }
  return hit;
}
