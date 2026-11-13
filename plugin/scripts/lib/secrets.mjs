import { shannonEntropy } from './entropy.mjs';

export const SECRET_PATTERNS = [
  { re: /^sk-ant-[A-Za-z0-9_-]{20,}$/, what: 'Anthropic API key' },
  { re: /^sk-[A-Za-z0-9_-]{20,}$/, what: 'OpenAI-style API key' },
  { re: /^(ghp|gho|ghu|ghs)_[A-Za-z0-9]{36,}$/, what: 'GitHub token' },
  { re: /^github_pat_[A-Za-z0-9_]{22,}$/, what: 'GitHub fine-grained token' },
  { re: /^AKIA[0-9A-Z]{16}$/, what: 'AWS access key ID' },
  { re: /^xox[baprs]-[A-Za-z0-9-]{10,}$/, what: 'Slack token' },
  { re: /^AIza[0-9A-Za-z_-]{35}$/, what: 'Google API key' },
];
export const PLACEHOLDER_RE = /^\$|^<|YOUR|CHANGE|EXAMPLE|XXXX/i;

// Known token shapes are HIGH; a long spaceless string with high entropy is
// only MED, since it may be a hash or an ID rather than a credential.
export function classifySecret(value) {
  if (!value || PLACEHOLDER_RE.test(value)) return null;
  const hit = SECRET_PATTERNS.find(p => p.re.test(value));
  if (hit) return { what: hit.what, confidence: 'HIGH' };
  if (value.length >= 24 && !value.includes(' ') && shannonEntropy(value) >= 4.2) {
    return { what: 'high-entropy string', confidence: 'MED' };
  }
  return null;
}
