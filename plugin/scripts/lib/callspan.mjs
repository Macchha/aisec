// A call's argument list, extracted by paren counting. Rules need the whole
// statement (`converse(\n modelId…,\n messages…\n)`), which a per-line regex never sees.
const MAX_LINE = 20_000;

export function hasOversizedLine(text, max = MAX_LINE) {
  let from = 0;
  for (;;) {
    const nl = text.indexOf('\n', from);
    if (nl === -1) return text.length - from > max;
    if (nl - from > max) return true;
    from = nl + 1;
  }
}

/**
 * For each `nameRe` match followed by `(`, return the text up to the balancing `)`.
 * `lang` is 'js' or 'py' and picks the comment/string syntax. A match inside a string
 * or comment is ignored. `complete:false` means EOF came first — the rule must not
 * read absence from it. `oversized` means a line is past 20 000 chars (minified or
 * generated): nothing is scanned, and the caller records the skip. `start`/`end` are the
 * span text's offsets in `text` ([start, end)), so callers can test presence without rescanning it.
 */
export function callSpans(text, nameRe, { lang = 'js' } = {}) {
  if (hasOversizedLine(text)) return { spans: [], oversized: true };
  const { skip, close } = lex(text, lang);
  const lineStarts = [0];
  for (let k = text.indexOf('\n'); k !== -1; k = text.indexOf('\n', k + 1)) lineStarts.push(k + 1);
  const re = new RegExp(nameRe.source, nameRe.flags.includes('g') ? nameRe.flags : nameRe.flags + 'g');
  const spans = [];
  for (const m of text.matchAll(re)) {
    if (skip[m.index]) continue;
    let i = m.index + m[0].length;
    while (/\s/.test(text[i] ?? '')) i++;
    if (text[i] !== '(' || skip[i]) continue;
    const c = close.get(i);
    const end = c === undefined ? text.length : c + 1;
    spans.push({ line: lineOf(lineStarts, m.index), text: text.slice(i, end), complete: c !== undefined, start: i, end });
  }
  return { spans, oversized: false };
}

/**
 * Per-character masks: `skip[i]` is 1 inside a string or comment, `comment[i]` inside a comment only.
 * null when a line is oversized (nothing is lexed, as with callSpans).
 */
export function codeMask(text, { lang = 'js' } = {}) {
  if (hasOversizedLine(text)) return null;
  const { skip, comment } = lex(text, lang);
  return { skip, comment };
}

function lineOf(starts, idx) {
  let lo = 0, hi = starts.length - 1;
  while (lo < hi) {
    const mid = (lo + hi + 1) >> 1;
    if (starts[mid] <= idx) lo = mid; else hi = mid - 1;
  }
  return lo + 1;
}

// One linear pass (plus the line table above). `skip[i]` is 1 inside a string or comment; `close` maps each
// code-level `(` to its matching `)` (absent = unclosed at EOF).
// ponytail: regex literals (/'/) are not lexed; upgrade if a real file derails on one.
function lex(text, lang) {
  const n = text.length;
  const skip = new Uint8Array(n);
  const comment = new Uint8Array(n);
  const close = new Map();
  const parens = [];
  const exprs = []; // js template `${` resume points: brace depth at entry
  let braces = 0;
  const mark = (a, b) => skip.fill(1, a, Math.min(b, n));
  const markComment = (a, b) => { mark(a, b); comment.fill(1, a, Math.min(b, n)); };
  const py = lang === 'py';

  // Skip a quoted string opened at i with delimiter q; returns index after it.
  const quoted = (i, q) => {
    let j = i + q.length;
    for (; j < n; j++) {
      if (text[j] === '\\') j++;
      else if (text.startsWith(q, j)) { j += q.length; break; }
      else if (text[j] === '\n' && q.length === 1) break; // stray quote cannot eat the file
    }
    mark(i, j);
    return Math.min(j, n);
  };
  // Template literal text from i until `${` (returns index of code resume) or the closing backtick.
  const template = (i) => {
    let j = i;
    for (; j < n; j++) {
      if (text[j] === '\\') j++;
      else if (text[j] === '`') { mark(i, j + 1); return j + 1; }
      else if (text[j] === '$' && text[j + 1] === '{') { mark(i, j + 2); exprs.push(braces); braces++; return j + 2; }
    }
    mark(i, n);
    return n;
  };

  for (let i = 0; i < n;) {
    const c = text[i];
    if (c === '(') { parens.push(i); i++; }
    else if (c === ')') { const o = parens.pop(); if (o !== undefined) close.set(o, i); i++; }
    else if (c === '"' || c === "'") {
      i = quoted(i, py && text.startsWith(c.repeat(3), i) ? c.repeat(3) : c);
    } else if (!py && c === '`') { mark(i, i + 1); i = template(i + 1); }
    else if (!py && c === '{') { braces++; i++; }
    else if (!py && c === '}') {
      braces--;
      if (exprs.length && exprs[exprs.length - 1] === braces) { exprs.pop(); mark(i, i + 1); i = template(i + 1); }
      else i++;
    } else if (py ? c === '#' : c === '/' && text[i + 1] === '/') {
      const nl = text.indexOf('\n', i);
      const e = nl === -1 ? n : nl;
      markComment(i, e); i = e;
    } else if (!py && c === '/' && text[i + 1] === '*') {
      const e = text.indexOf('*/', i + 2);
      const stop = e === -1 ? n : e + 2;
      markComment(i, stop); i = stop;
    } else i++;
  }
  return { skip, comment, close };
}
