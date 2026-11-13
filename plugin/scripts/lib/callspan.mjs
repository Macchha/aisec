// A call's argument list, extracted by paren counting. Rules need the whole
// statement (`converse(\n modelId…,\n messages…\n)`), which a per-line regex never sees.
const MAX_LINE = 20_000;

/**
 * For each `nameRe` match followed by `(`, return the text up to the balancing `)`.
 * `complete:false` means EOF came first — the rule must not read absence from it.
 * `oversized` means a line is past 20 000 chars (minified/generated): nothing is
 * scanned, and the caller records the skip.
 */
export function callSpans(text, nameRe) {
  if (text.split('\n').some(l => l.length > MAX_LINE)) return { spans: [], oversized: true };
  const re = new RegExp(nameRe.source, nameRe.flags.includes('g') ? nameRe.flags : nameRe.flags + 'g');
  const spans = [];
  for (const m of text.matchAll(re)) {
    let i = m.index + m[0].length;
    while (text[i] === ' ' || text[i] === '\t' || text[i] === '\n' || text[i] === '\r') i++;
    if (text[i] !== '(') continue;
    const start = i;
    const end = balanced(text, i);
    spans.push({
      line: text.slice(0, m.index).split('\n').length,
      text: text.slice(start, end === -1 ? text.length : end + 1),
      complete: end !== -1,
    });
  }
  return { spans, oversized: false };
}

// Index of the `)` closing the `(` at `open`, or -1 at EOF.
function balanced(text, open) {
  let depth = 0;
  for (let i = open; i < text.length; i++) {
    const c = text[i];
    if (c === '(') depth++;
    else if (c === ')') { if (--depth === 0) return i; }
    else if (c === '"' || c === "'" || c === '`') {
      const triple = c !== '`' && text.startsWith(c.repeat(3), i);
      i = skipString(text, i, triple ? c.repeat(3) : c);
    } else if (c === '#' || (c === '/' && text[i + 1] === '/')) {
      const nl = text.indexOf('\n', i);
      if (nl === -1) return -1;
      i = nl;
    }
  }
  return -1;
}

// Index of the last char of the string opened at `i`. Quotes other than backtick
// and triple end at a newline, so one stray apostrophe cannot swallow the file.
function skipString(text, i, q) {
  let j = i + q.length;
  for (; j < text.length; j++) {
    if (text[j] === '\\') j++;
    else if (text.startsWith(q, j)) return j + q.length - 1;
    else if (text[j] === '\n' && q.length === 1 && q !== '`') return j;
  }
  return text.length;
}
