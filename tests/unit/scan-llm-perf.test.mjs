// scan-llm reads untrusted repos: every rule must stay linear on hostile input. Each shape
// here was super-linear once (final review, probes p1/p2); 2 MB is the per-file cap.
import { describe, it, expect, afterAll } from 'vitest';
import { mkdtempSync, writeFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { scanLlmText, scanPromptText } from '../../plugin/scripts/scan-llm.mjs';
import { scanLlmIac } from '../../plugin/scripts/scan-llm-iac.mjs';

const roots = [];
afterAll(() => { for (const d of roots) rmSync(d, { recursive: true, force: true }); });
const MB2 = 2_000_000;
const fill = (head, unit, tail = '') => head + unit.repeat(Math.floor((MB2 - head.length - tail.length) / unit.length)) + tail;
const timed = fn => { const t = performance.now(); const r = fn(); return [performance.now() - t, r]; };

describe('linear on 2 MB of hostile input', () => {
  it('C2: alternating `req = 1` / `client.converse(req)`', () => {
    const [ms, fs] = timed(() => scanLlmText(fill('import openai\n', 'req = 1\nclient.converse(req)\n'), 'a.py'));
    expect(fs.length).toBeGreaterThan(0);
    expect(ms).toBeLessThan(1000);
  });

  it('I3: `prompt` repeated across lines just under the 20 000-char cap', () => {
    const s = 'import openai\n' + Array.from({ length: 101 }, () => 'prompt'.repeat(3300)).join('\n');
    const [ms] = timed(() => scanPromptText(s, 'a.py', { literalOnly: true }));
    expect(ms).toBeLessThan(1000);
  });

  it('I6: a TLS_VERIFY_OFF hit on every line', () => {
    const [ms, fs] = timed(() => scanLlmText(fill('import openai\n', 'requests.get(u, verify=False)\n'), 'a.py'));
    expect(fs.filter(f => f.id === 'TLS_VERIFY_OFF').length).toBeGreaterThan(60_000);
    expect(ms).toBeLessThan(1000);
  });

  it('I7: deeply nested `converse(`', () => {
    const n = Math.floor((MB2 - 14) / 19);
    const [ms] = timed(() => scanLlmText('import openai\n' + 'client.converse(\n'.repeat(n) + ')\n'.repeat(n), 'a.py'));
    expect(ms).toBeLessThan(1000);
  });

  it('I7: nested calls, each with an identifier argument', () => {
    const n = Math.floor((MB2 - 14) / 22);
    const [ms] = timed(() => scanLlmText('import openai\n' + 'client.converse(a, \n'.repeat(n) + ')\n'.repeat(n), 'a.py'));
    expect(ms).toBeLessThan(1000);
  });

  it('I7: nested, unclosed OpenSearch( and from_pretrained( spans', () => {
    const [a] = timed(() => scanLlmText(fill('from opensearchpy import OpenSearch\n', 'OpenSearch("http://h",\n'), 'a.py'));
    const [b] = timed(() => scanLlmText(fill('from transformers import AutoModel\n', 'AutoModel.from_pretrained(\n'), 'a.py'));
    expect(a).toBeLessThan(1000);
    expect(b).toBeLessThan(1000);
  });

  it('M3: a single-line HCL action group with many operationIds', () => {
    const d = mkdtempSync(join(tmpdir(), 'aisec-perf-')); roots.push(d);
    const f = join(d, 'm.tf');
    const head = 'resource "aws_bedrockagent_agent_action_group" "g" { api_schema { payload = "{';
    let ops = '', i = 0;
    while (ops.length < MB2 - 200) ops += `\\"operationId\\":\\"deleteX${i++}\\",`;
    writeFileSync(f, `${head}${ops}}" } }\n`);
    const [ms, r] = timed(() => scanLlmIac([f]));
    expect(r.findings.length).toBe(i);
    expect(ms).toBeLessThan(1000);
  });
});

// The resolution rewrite (C2/I7) must keep the old one-hop semantics exactly.
describe('identifier resolution semantics', () => {
  const conf = (t, id = 'NO_MAX_TOKENS') => scanLlmText(t, 'a.py').find(f => f.id === id)?.confidence ?? 'none';
  const pad = n => 'x = 0\n'.repeat(n);

  it('a definition whose cap is within 40 lines resolves', () => {
    expect(conf(`import openai\nreq = {\n${pad(39)}'max_tokens': 5}\nc.converse(req)\n`)).toBe('none');
  });

  it('a cap more than 40 lines below the definition does not', () => {
    expect(conf(`import openai\nreq = {\n${pad(41)}'max_tokens': 5}\nc.converse(req)\n`)).toBe('MED');
  });

  it('the window stops at the call: a cap after it does not count', () => {
    expect(conf("import openai\nreq = {}\nc.converse(req)\nmax_tokens = 5\n")).toBe('MED');
  });

  it('a later definition of the name does not count', () => {
    expect(conf("import openai\nc.converse(req)\nreq = {'max_tokens': 5}\n")).toBe('MED');
  });

  it('any one of several names may resolve, including in a nested call', () => {
    expect(conf("import openai\ncfg = {'max_tokens': 5}\nc.converse(a, f(cfg))\n")).toBe('none');
  });

  it('`==` is a comparison, not a definition', () => {
    expect(conf("import openai\nif req == {'max_tokens': 5}: pass\nc.converse(req)\n")).toBe('MED');
  });

  it('the cap literally inside a nested call still counts as present', () => {
    expect(conf("import openai\nc.converse(modelId='m', inferenceConfig=dict(max_tokens=5))\n")).toBe('none');
  });
});
