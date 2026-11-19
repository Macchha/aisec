import { readFileSync } from 'node:fs';
import { emptyReport, finding } from './lib/findings.mjs';
import { splitResources, wildcardPolicy, lineIndex, hclEnd, COMMENT_LINE_RE } from './lib/iac.mjs';

/** Rule ids this scanner owns. */
export const IAC_RULES = ['IAM_WILDCARD', 'ACTION_NO_CONFIRM', 'OPENSEARCH_PUBLIC', 'OPENSEARCH_NO_FGAC', 'OPENSEARCH_NO_ENCRYPTION'];

const confidenceOf = r => r.format === 'json' ? 'HIGH' : 'MED';

function iamWildcard(r, file) {
  const w = wildcardPolicy(r);
  if (!w) return [];
  const both = w.action && w.resource;
  const what = both ? 'Action and Resource' : w.action ? 'Action' : 'Resource';
  return [finding({
    id: 'IAM_WILDCARD', severity: both ? 'HIGH' : 'MED', confidence: confidenceOf(r), file, line: w.line,
    message: `${r.name} grants a wildcard ${what}`,
    hint: 'Scope Action to the API calls this role makes and Resource to the ARNs it touches; an agent with * can do anything a prompt talks it into.',
  })];
}

const ACTION_GROUP_RE = /AgentActionGroup$|^aws_bedrockagent_agent_action_group$/;
const SCHEMA_RE = /FunctionSchema|function_schema/;
const NAME_RE = /\b[Nn]ame["']?\s*[:=]\s*["']?(\w+)/g;
const OPERATION_RE = /\boperationId\\?["']?\s*[:=]\s*\\?["']?(\w+)/g;
const CONFIRM_RE = /[Rr]equire_?[Cc]onfirmation\\?["']?\s*[:=]\s*\\?["']?ENABLED/;
const MUTATING_RE = /^(delete|remove|update|send|pay|transfer|create|execute|run|purchase)/i;
const WINDOW = 10;
// The window is also clamped to this many characters each side: on a one-line body (an HCL
// payload string) ten lines is the whole file, once per operation.
const WINDOW_CHARS = 1000;

function actionNoConfirm(r, file) {
  if (!ACTION_GROUP_RE.test(r.type)) return [];
  const starts = [0];
  for (let k = r.body.indexOf('\n'); k !== -1; k = r.body.indexOf('\n', k + 1)) starts.push(k + 1);
  const schema = r.body.search(SCHEMA_RE);
  const names = [
    ...(schema === -1 ? [] : [...r.body.slice(schema).matchAll(NAME_RE)].map(m => [m[1], schema + m.index])),
    ...[...r.body.matchAll(OPERATION_RE)].map(m => [m[1], m.index]),
  ];
  const lineAt = lineIndex(r.body);
  const out = [];
  const seen = new Set();
  for (const [name, idx] of names) {
    if (!MUTATING_RE.test(name) || seen.has(idx)) continue;
    seen.add(idx);
    const at = lineAt(idx) - 1;
    const from = Math.max(starts[Math.max(0, at - WINDOW)], idx - WINDOW_CHARS);
    const to = Math.min(starts[at + WINDOW + 1] ?? r.body.length, idx + WINDOW_CHARS);
    if (CONFIRM_RE.test(r.body.slice(from, to))) continue;
    out.push(finding({
      id: 'ACTION_NO_CONFIRM', severity: 'MED', confidence: confidenceOf(r), file,
      line: r.format === 'json' ? r.line : r.line + at,
      message: `Agent action ${name} in ${r.name} changes state without requireConfirmation`,
      hint: 'Set requireConfirmation: ENABLED on state-changing functions so a person approves the call before the agent runs it.',
    }));
  }
  return out;
}

// OpenSearch. JSON is decided from the parsed value (HIGH); YAML and HCL from the resource text (MED).
// An option whose value is an intrinsic (`Fn::`, `!Tag`, `var.x`, `${...}`) is 'unknown': the rule still
// fires at MED with a "could not evaluate" suffix, never as absent-at-HIGH and never as present.
const DOMAIN_RE = /^AWS::(?:OpenSearchService|Elasticsearch)::Domain$|^aws_(?:opensearch|elasticsearch)_domain$/;
const DOMAIN_POLICY_RE = /^aws_(?:opensearch|elasticsearch)_domain_policy$/;
const SERVERLESS_RE = /^AWS::OpenSearchServerless::SecurityPolicy$|^aws_opensearchserverless_security_policy$/;
const UNKNOWN = ' (value is an intrinsic; could not evaluate)';
const isIntrinsic = v => !!v && typeof v === 'object' && Object.keys(v).some(k => k.startsWith('Fn::') || k === 'Ref');
const uncommented = s => { const h = s.indexOf('#'), j = s.indexOf('//'); return s.slice(0, h === -1 ? s.length : h).slice(0, j === -1 ? s.length : j).trim(); };
// Text values that are not literals: YAML tags, flow maps, Terraform references and interpolations.
const exprLike = v => /^(?:!|\{|var\.|local\.|data\.|module\.|each\.|count\.|self\.)|\$\{|^[\w.]+\(/.test(v);
const verdict = v => exprLike(v) ? 'unknown' : /^["']?true["']?$/i.test(v) ? 'true' : 'false';

// 'true' | 'false' | 'absent' | 'unknown' for `parent.child`, plus the line offset of what decided it.
function option(r, [yParent, yChild, hParent, hChild]) {
  if (r.format === 'json') {
    const p = r.value?.[yParent];
    if (p == null) return { state: 'absent', off: 0 };
    if (isIntrinsic(p)) return { state: 'unknown', off: 0 };
    const v = p[yChild];
    if (v === undefined) return { state: 'absent', off: 0 };
    return { state: isIntrinsic(v) ? 'unknown' : v === true || v === 'true' ? 'true' : 'false', off: 0 };
  }
  return r.format === 'hcl' ? hclOption(r.body, hParent, hChild) : yamlOption(r.body, yParent, yChild);
}

function yamlOption(body, parent, child) {
  const lines = body.split('\n');
  const head = new RegExp(`^([ \\t]*)${parent}:(.*)$`), kid = new RegExp(`^([ \\t]*)${child}:(.*)$`);
  const at = lines.findIndex(l => head.test(l));
  if (at === -1) return { state: 'absent', off: 0 };
  const pInd = head.exec(lines[at])[1].length, rest = uncommented(head.exec(lines[at])[2]);
  if (rest.startsWith('!')) return { state: 'unknown', off: at };
  if (rest.startsWith('{')) {
    const m = new RegExp(`\\b${child}\\s*:\\s*([^,}]*)`).exec(rest);
    return { state: m ? verdict(m[1].trim()) : 'absent', off: at };
  }
  if (rest) return { state: 'absent', off: at };
  let first = -1;
  for (let i = at + 1; i < lines.length; i++) {
    const l = lines[i];
    if (!l.trim() || l.trim().startsWith('#')) continue;
    const ind = l.length - l.trimStart().length;
    if (ind <= pInd) break;
    if (first === -1) { first = ind; if (/^(?:!|Fn::)/.test(l.trim())) return { state: 'unknown', off: i }; }
    const m = ind === first && kid.exec(l);
    if (!m) continue;
    const v = uncommented(m[2]);
    if (v) return { state: verdict(v), off: i };
    const next = lines.slice(i + 1).find(x => x.trim() && !x.trim().startsWith('#'));
    return { state: next && /^(?:!|Fn::)/.test(next.trim()) && next.length - next.trimStart().length > ind ? 'unknown' : 'absent', off: i };
  }
  return { state: 'absent', off: at };
}

function hclOption(raw, parent, child) {
  const body = raw.replace(COMMENT_LINE_RE, m => ' '.repeat(m.length));
  const m = new RegExp(`\\b${parent}\\s*\\{`).exec(body);
  if (!m) return { state: 'absent', off: 0 };
  const open = m.index + m[0].length - 1;
  let end;
  try { end = hclEnd(body, open); } catch { end = -1; }
  const lineAt = lineIndex(body);
  if (end === -1) return { state: 'unknown', off: lineAt(m.index) - 1 };
  const kid = new RegExp(`\\b${child}\\s*=[ \\t]*([^\\n]*)`).exec(body.slice(open + 1, end));
  if (!kid) return { state: 'absent', off: lineAt(m.index) - 1 };
  return { state: verdict(uncommented(kid[1])), off: lineAt(open + 1 + kid.index) - 1 };
}

function opensearchFinding(r, file, id, severity, state, off, message, hint) {
  if (state === 'true') return [];
  const unknown = state === 'unknown';
  return [finding({
    id, severity, confidence: unknown ? 'MED' : confidenceOf(r), file, line: r.line + (state === 'absent' ? 0 : off),
    message: message + (unknown ? UNKNOWN : ''), hint,
  })];
}

function opensearchNoFgac(r, file) {
  if (!DOMAIN_RE.test(r.type)) return [];
  const { state, off } = option(r, ['AdvancedSecurityOptions', 'Enabled', 'advanced_security_options', 'enabled']);
  return opensearchFinding(r, file, 'OPENSEARCH_NO_FGAC', 'MED', state, off,
    `${r.name} does not enable fine-grained access control (${r.format === 'hcl' ? 'advanced_security_options.enabled' : 'AdvancedSecurityOptions.Enabled'})`,
    'Enable fine-grained access control so index and document access is checked per role, not just by the domain policy.');
}

const ENCRYPTION_OPTIONS = [
  ['EncryptionAtRestOptions', 'Enabled', 'encrypt_at_rest', 'enabled'],
  ['NodeToNodeEncryptionOptions', 'Enabled', 'node_to_node_encryption', 'enabled'],
  ['DomainEndpointOptions', 'EnforceHTTPS', 'domain_endpoint_options', 'enforce_https'],
];

function opensearchNoEncryption(r, file) {
  if (!DOMAIN_RE.test(r.type)) return [];
  return ENCRYPTION_OPTIONS.flatMap(o => {
    const { state, off } = option(r, o);
    const name = r.format === 'hcl' ? `${o[2]}.${o[3]}` : `${o[0]}.${o[1]}`;
    return opensearchFinding(r, file, 'OPENSEARCH_NO_ENCRYPTION', 'MED', state, off,
      `${r.name} does not enable ${name}`,
      'Turn on encryption at rest, node-to-node encryption and HTTPS enforcement; the vector index holds your embedded documents.');
  });
}

const VPC_RE = /\b(?:VPCOptions|vpc_options)\b/;
const PRINCIPAL_RE = /\bPrincipal\\?["']?\s*[:=][\s{\[-]*(?:\\?["']?AWS\\?["']?\s*[:=][\s\[-]*)?\\?["']\*/;
const CONDITION_RE = /\b[Cc]ondition\b/;
const EFFECT_ALLOW_RE = /\bEffect\\?["']?\s*[:=]\s*\\?["']?Allow\b/;
const STATEMENT_KEY_RE = /\bStatement\\?["']?[ \t]*[:=]/g;
const NETWORK_TYPE_RE = /\b[Tt]ype["']?\s*[:=]\s*["']?network\b/;
const PUBLIC_NETWORK_RE = /\bAllowFromPublic\\?["']?\s*[:=]\s*true\b/;
const NOT_LITERAL = '(?:!|var\\.|local\\.|data\\.|module\\.|each\\.|count\\.|self\\.|file\\(|templatefile\\(|\\$\\{|Fn::|\\{\\s*"?(?:Fn::|Ref"?\\s*:))';
const POLICY_VALUE_RE = new RegExp(`\\b(?:AccessPolicies|access_policies)["']?\\s*[:=]\\s*${NOT_LITERAL}`);
const NETWORK_POLICY_VALUE_RE = new RegExp(`\\b(?:Policy|policy)["']?\\s*[:=]\\s*${NOT_LITERAL}`);

// Blank a trailing `# ...` / `// ...` comment on each line (length kept, so indexes still line up).
function stripComments(text) {
  return text.replace(COMMENT_LINE_RE, m => ' '.repeat(m.length)).split('\n').map(l => {
    for (let i = 0; i < l.length; i++) {
      if ((l[i] === '#' || (l[i] === '/' && l[i + 1] === '/')) && (i === 0 || l[i - 1] === ' ' || l[i - 1] === '\t')) return l.slice(0, i) + ' '.repeat(l.length - i);
    }
    return l;
  }).join('\n');
}

// Statement extents [start, end) in policy text. A `Statement:` followed by a newline is a YAML block (one
// `- ` item each); one followed by `[`/`{` is a flow/JSON/HCL list whose `{...}` elements are cut with hclEnd.
// Each key resumes after what it consumed, so the walk is linear. Throws on HCL nesting too deep.
function statementSpans(text) {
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

const isWildcardPrincipal = p => p === '*' || [].concat(p?.AWS ?? []).includes('*');
const hasCondition = s => Object.keys(s).some(k => k.toLowerCase() === 'condition');

// `{ off }` for the first Allow statement open to everyone with no Condition, `{ unknown, off }` when the
// policy is built by an intrinsic and could not be read, `null` when it is fine.
function openPolicy(r, clean) {
  if (r.format === 'json') {
    let pol = r.value?.AccessPolicies;
    if (typeof pol === 'string') { try { pol = JSON.parse(pol); } catch { return { unknown: true, off: 0 }; } }
    if (pol == null) return null;
    if (isIntrinsic(pol) || isIntrinsic(pol.Statement)) return { unknown: true, off: 0 };
    const hit = [].concat(pol.Statement ?? []).some(s => s && typeof s === 'object' && s.Effect === 'Allow' && isWildcardPrincipal(s.Principal) && !hasCondition(s));
    return hit ? { off: 0 } : null;
  }
  const lineAt = lineIndex(clean);
  let spans;
  try { spans = statementSpans(clean); } catch { spans = []; }
  for (const [a, b] of spans) {
    const st = clean.slice(a, b);
    if (EFFECT_ALLOW_RE.test(st) && PRINCIPAL_RE.test(st) && !CONDITION_RE.test(st)) return { off: lineAt(a + st.search(/\S/)) - 1 };
  }
  const u = POLICY_VALUE_RE.exec(clean);
  return u ? { unknown: true, off: lineAt(u.index) - 1 } : null;
}

const publicFinding = (r, file, what, hint, unknown, off) => finding({
  id: 'OPENSEARCH_PUBLIC', severity: 'HIGH', confidence: unknown ? 'MED' : confidenceOf(r), file, line: r.line + off,
  message: `${what}${unknown ? UNKNOWN : ''}`, hint,
});
const OPEN_HINT = 'Put the domain in a VPC, or restrict the policy to named principals or add a Condition.';
const hasVpc = (r, clean) => r.format === 'json' ? r.value?.VPCOptions != null : VPC_RE.test(clean);

// Serverless network policies, domains, and (in the same .tf file) separate domain-policy resources.
function opensearchPublic(r, file, ctx) {
  if (DOMAIN_POLICY_RE.test(r.type)) {
    const domain = ctx?.domains.get(/\baws_(?:opensearch|elasticsearch)_domain\.[\w-]+/.exec(stripComments(r.body))?.[0]);
    if (!domain || hasVpc(domain, stripComments(domain.body))) return [];
    const o = openPolicy(r, stripComments(r.body));
    return o ? [publicFinding(r, file, `${r.name} (policy for domain ${domain.name}) allows Principal * with no Condition and the domain is outside a VPC`, OPEN_HINT, o.unknown, 0)] : [];
  }
  const isDomain = DOMAIN_RE.test(r.type);
  if (!isDomain && !SERVERLESS_RE.test(r.type)) return [];
  if (!isDomain) {
    if (r.format === 'json' && typeof r.value?.Type === 'string' && r.value.Type !== 'network') return [];
    const clean = r.format === 'json' ? r.body : stripComments(r.body);
    if (r.format !== 'json' && !NETWORK_TYPE_RE.test(clean)) return [];
    const lineAt = lineIndex(clean), off = i => r.format === 'json' ? 0 : lineAt(i) - 1;
    const m = PUBLIC_NETWORK_RE.exec(clean);
    if (m) return [publicFinding(r, file, `${r.name} has a network policy with AllowFromPublic: true`, 'Restrict the collection to VPC endpoints (SourceVPCEs) instead of the public internet.', false, off(m.index))];
    const u = NETWORK_POLICY_VALUE_RE.exec(clean);
    return u ? [publicFinding(r, file, `${r.name} has a network policy whose value could not be read`, 'Restrict the collection to VPC endpoints.', true, off(u.index))] : [];
  }
  const clean = r.format === 'json' ? '' : stripComments(r.body);
  if (hasVpc(r, clean)) return [];
  const o = openPolicy(r, clean);
  return o ? [publicFinding(r, file, `${r.name} is outside a VPC and ${o.unknown ? 'its access policy could not be read' : 'its access policy allows Principal * with no Condition'}`, OPEN_HINT, o.unknown, o.off)] : [];
}

// Per-resource rules: (resource, file) => findings. A new IaC rule is one more entry here.
const RESOURCE_RULES = [iamWildcard, actionNoConfirm, opensearchPublic, opensearchNoFgac, opensearchNoEncryption];

/** IaC rules over the classified IaC files. Resources are sliced, not parsed, except JSON. */
export function scanLlmIac(files) {
  const report = emptyReport();
  for (const file of files) {
    let text;
    try { text = readFileSync(file, 'utf8'); }
    catch (err) { report.skipped.push(`${file}: LLM app scan skipped — ${err.message}`); continue; }
    const { resources, error } = splitResources(text, file);
    if (error) { report.skipped.push(`${file}: IaC rules skipped — ${error}`); continue; }
    const ctx = { domains: new Map(resources.filter(r => DOMAIN_RE.test(r.type)).map(r => [`${r.type}.${r.name}`, r])) };
    for (const r of resources) for (const rule of RESOURCE_RULES) report.findings.push(...rule(r, file, ctx));
    report.scanned.push(file);
  }
  return report;
}
