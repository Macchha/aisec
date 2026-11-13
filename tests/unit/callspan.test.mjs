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
    const b = callSpans('converse(x, # )\n y)', re).spans[0];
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
});
