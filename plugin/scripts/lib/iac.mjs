// IaC resource slicing without a parser (zero dependencies). JSON is parsed; YAML and HCL are
// cut into per-resource text by indent / brace counting, so what rules read from them is regex
// over a slice, which is why their findings carry MED confidence.

/** Line lookup: `at(index)` is the 1-based line of `index`. */
function lineIndex(text) {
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
function hclEnd(text, open) {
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

// ponytail: the first resource's indent is taken as the children's; flow-style maps are not sliced.
function splitYaml(text) {
  const lines = text.split('\n').map(l => l.replace(/\r$/, ''));
  const head = lines.findIndex(l => YAML_RESOURCES_RE.test(l));
  if (head === -1) return [];
  const base = indentOf(lines[head]);
  const resources = [];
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

const IAM_TYPE_RE = /IAM::|Serverless::Function$|^aws_iam_|^data\.aws_iam_policy_document$/;
const WILD_SERVICE_RE = /^(?:bedrock|lambda|s3|dynamodb):\*$/;
const MANAGED_RE = /\b(?:AdministratorAccess|AmazonBedrockFullAccess|PowerUserAccess)(?![\w-])/;
// `Action: !Ref X` or an `Fn::` mapping puts something other than a quote or `*` after the key, so no match.
// Every quantifier is separated from the next by a required character: no backtracking blow-up.
const ACTION_RE = /\b(?:Action|actions)\s*[:=]\s*(?:\[\s*|-\s*)?["']?(?:\*|(?:bedrock|lambda|s3|dynamodb):\*)["']?(?![\w:/*-])/;
const RESOURCE_RE = /\b(?:Resource|resources)\s*[:=]\s*(?:\[\s*|-\s*)?["']?\*["']?(?![\w:/*-])/;
const COMMENT_LINE_RE = /^[ \t]*(?:#|\/\/).*$/gm;
const DENY_RE = /\beffect\s*[:=]\s*["']?Deny/i;
const ALLOW_RE = /\bAllow\b/i;
const MAX_DEPTH = 50;

function statements(v, out = [], depth = 0) {
  if (!v || typeof v !== 'object' || depth > MAX_DEPTH) return out;
  if (!Array.isArray(v) && v.Statement) out.push(...[].concat(v.Statement).filter(s => s && typeof s === 'object'));
  for (const x of Object.values(v)) statements(x, out, depth + 1);
  return out;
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
    const a = ACTION_RE.exec(body), r = RESOURCE_RE.exec(body);
    const denyOnly = DENY_RE.test(body) && !ALLOW_RE.test(body);
    if ((a || r) && !denyOnly) {
      const first = Math.min(...[a, r].filter(Boolean).map(m => m.index));
      hit = { action: !!a, resource: !!r, line: line + body.slice(0, first).split('\n').length - 1 };
    }
  }
  if (!hit && MANAGED_RE.test(body)) {
    const m = MANAGED_RE.exec(body);
    hit = { action: true, resource: true, line: format === 'json' ? line : line + body.slice(0, m.index).split('\n').length - 1 };
  }
  return hit;
}
