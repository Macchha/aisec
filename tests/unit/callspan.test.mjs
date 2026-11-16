import { describe, it, expect } from 'vitest';
import { callSpans } from '../../plugin/scripts/lib/callspan.mjs';

const re = /\bconverse\b/;

describe('callSpans', () => {
  it('extracts a multi-line call body', () => {
    const { spans } = callSpans('x = 1\nawait client.converse(\n  modelId: m,\n  messages: [a(b)]\n);\nz()', re);
    expect(spans).toHaveLength(1);
    expect(spans[0]).toMatchObject({ line: 2, complete: true });
    expect(spans[0].text).toBe('(\n  modelId: m,\n  messages: [a(b)]\n)');
  });

  it('ignores parens inside strings and comments', () => {
    const a = callSpans('converse(x, "a ) b")', re).spans[0];
    expect(a.complete).toBe(true);
    expect(a.text).toContain('"a ) b"');
    const b = callSpans('converse(x, # )\n y)', re, { lang: 'py' }).spans[0];
    expect(b.text).toBe('converse(x, # )\n y)'.slice('converse'.length));
  });

  it('marks EOF-truncated calls incomplete without throwing', () => {
    const { spans } = callSpans('converse(\n  modelId: m,\n  messages: [', re);
    expect(spans).toHaveLength(1);
    expect(spans[0].complete).toBe(false);
  });

  it('refuses lines over 20000 chars', () => {
    const r = callSpans(`converse(${'a'.repeat(20_001)})`, re);
    expect(r).toEqual({ spans: [], oversized: true });
  });

  it('ignores a name not followed by a paren', () => {
    expect(callSpans('const converse = 1', re).spans).toEqual([]);
  });

  it('handles // comments, backtick strings, escapes (js)', () => {
    expect(callSpans('converse(a, // )\n b)', re).spans[0].text).toBe('(a, // )\n b)');
    expect(callSpans('converse(`x ) ${f(`y)`)} z`, 1)', re).spans[0].text).toBe('(`x ) ${f(`y)`)} z`, 1)');
    expect(callSpans('converse("a \\" ) b")', re).spans[0].text).toBe('("a \\" ) b")');
  });

  it('handles triple-quoted strings and treats // as code in python', () => {
    const t = 'converse("""a ) b""", x // y)';
    expect(callSpans(t, re, { lang: 'py' }).spans[0]).toMatchObject({ text: t.slice(8), complete: true });
  });

  it('treats #x as code in js', () => {
    expect(callSpans('converse(this.#x)', re).spans[0].text).toBe('(this.#x)');
  });

  it('ignores names inside comments and strings', () => {
    expect(callSpans('# client.converse(x)\n', re, { lang: 'py' }).spans).toEqual([]);
    expect(callSpans('const s = "converse(";', re).spans).toEqual([]);
    expect(callSpans('/* converse(x) */ // converse(y)', re).spans).toEqual([]);
  });

  it('reports lines across multi-line strings', () => {
    expect(callSpans('const a = `\n\n`;\nconverse(x)', re).spans[0].line).toBe(4);
  });
});
