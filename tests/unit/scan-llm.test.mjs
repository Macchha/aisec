import { describe, it, expect, afterAll } from 'vitest';
import { mkdtempSync, mkdirSync, writeFileSync, rmSync, chmodSync, readFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, dirname } from 'node:path';
import { discoverLlmFiles, scanLlmApp, scanLlmText, LLM_RULES } from '../../plugin/scripts/scan-llm.mjs';

const roots = [];
const locked = [];
afterAll(() => { for (const p of locked) chmodSync(p, 0o755); for (const d of roots) rmSync(d, { recursive: true, force: true }); });
function repo(files) {
  const d = mkdtempSync(join(tmpdir(), 'aisec-llm-')); roots.push(d);
  for (const [p, body] of Object.entries(files)) {
    mkdirSync(dirname(join(d, p)), { recursive: true });
    writeFileSync(join(d, p), body);
  }
  return d;
}
const BEDROCK = "import boto3\nc = boto3.client('bedrock-runtime')\n";

describe('discoverLlmFiles', () => {
  it('classifies a boto3 bedrock-runtime file as model-call', () => {
    const d = repo({ 'app.py': BEDROCK, 'plain.py': 'import boto3\ns3 = boto3.client("s3")\n' });
    expect(discoverLlmFiles(d).modelCall).toEqual([join(d, 'app.py')]);
  });

  it('classifies JS/TS SDK imports as model-call', () => {
    const d = repo({ 'a.ts': "import OpenAI from 'openai';", 'b.js': "const a = require('@anthropic-ai/sdk')", 'c.js': "import x from 'left-pad'" });
    expect(discoverLlmFiles(d).modelCall.sort()).toEqual([join(d, 'a.ts'), join(d, 'b.js')]);
  });

  it('classifies prompts/system.txt as prompt, not a README elsewhere', () => {
    const d = repo({ 'prompts/system.txt': 'You are', 'README.md': 'hi', 'docs/x.md': 'hi' });
    expect(discoverLlmFiles(d).prompt).toEqual([join(d, 'prompts/system.txt')]);
  });

  it('classifies a standalone IAM policy json as iac, and ignores other json', () => {
    const d = repo({
      'policy.json': JSON.stringify({ Version: '2012-10-17', Statement: [{ Effect: 'Allow' }] }),
      'package.json': '{"name":"x"}', 'broken.json': '{nope',
      'main.tf': '', 'cdk.out/Stack.template.json': '{}', 'serverless.yml': '',
    });
    const iac = discoverLlmFiles(d).iac.map(f => f.slice(d.length + 1)).sort();
    expect(iac).toEqual(['cdk.out/Stack.template.json', 'main.tf', 'policy.json', 'serverless.yml']);
    expect(discoverLlmFiles(d).skipped).toEqual([]);
  });

  it('skips files over 2 MB by name', () => {
    const d = repo({ 'big.py': BEDROCK + '#'.repeat(2_000_001) });
    const r = discoverLlmFiles(d);
    expect(r.modelCall).toEqual([]);
    expect(r.skipped[0]).toMatch(/big\.py.*larger than 2 MB/);
  });
});

describe('discovery edge cases', () => {
  it('does not discover files under node_modules', () => {
    const d = repo({ 'node_modules/x.py': BEDROCK, 'app.py': BEDROCK });
    expect(discoverLlmFiles(d).modelCall).toEqual([join(d, 'app.py')]);
  });

  it('matches subpath and multi-name imports', () => {
    const d = repo({
      'a.ts': "import { zodResponseFormat } from 'openai/helpers/zod';",
      'b.ts': "import B from '@anthropic-ai/bedrock-sdk'",
      'c.py': 'import os, openai\n',
    });
    expect(discoverLlmFiles(d).modelCall).toHaveLength(3);
  });

  it('accepts a BOM-prefixed policy json', () => {
    const d = repo({ 'p.json': '\uFEFF' + JSON.stringify({ Statement: [] }) });
    expect(discoverLlmFiles(d).iac).toEqual([join(d, 'p.json')]);
  });

  it('records an unreadable directory and still scans its siblings', () => {
    const d = repo({ 'app.py': BEDROCK, 'locked/x.py': BEDROCK });
    chmodSync(join(d, 'locked'), 0o000); locked.push(join(d, 'locked'));
    const r = discoverLlmFiles(d);
    expect(r.modelCall).toEqual([join(d, 'app.py')]);
    expect(r.skipped).toHaveLength(1);
    expect(r.skipped[0]).toMatch(/locked: not readable/);
  });

  it('records an unreadable file in skipped', () => {
    const d = repo({ 'app.py': BEDROCK, 'bad.py': BEDROCK });
    chmodSync(join(d, 'bad.py'), 0o000); locked.push(join(d, 'bad.py'));
    const r = discoverLlmFiles(d);
    expect(r.modelCall).toEqual([join(d, 'app.py')]);
    expect(r.skipped[0]).toMatch(/bad\.py: LLM app scan skipped/);
  });
});

describe('scanLlmApp', () => {
  it('owns the model-call rule ids', () => {
    expect(LLM_RULES).toEqual(['NO_MAX_TOKENS', 'NO_GUARDRAIL', 'HF_REVISION_UNPINNED', 'REMOTE_CODE_TRUSTED', 'TLS_VERIFY_OFF']);
  });

  it('skips with the SDK message on a repo with only Terraform', async () => {
    const r = await scanLlmApp(repo({ 'main.tf': 'resource "x" "y" {}' }));
    expect(r.findings).toEqual([]);
    expect(r.scanned).toEqual([]);
    expect(r.skipped).toHaveLength(1);
    expect(r.skipped[0]).toMatch(/no LLM SDK usage/);
  });

  it('records scanned files for an LLM app', async () => {
    const d = repo({ 'app.py': BEDROCK, 'prompts/a.txt': 'x' });
    const r = await scanLlmApp(d);
    expect(r.scanned.sort()).toEqual([join(d, 'app.py'), join(d, 'prompts/a.txt')]);
    expect(r.skipped).toEqual([]);
  });

  it('emits the cdk synth hint when cdk.json exists without cdk.out', async () => {
    const r = await scanLlmApp(repo({ 'app.py': BEDROCK, 'cdk.json': '{}' }));
    expect(r.skipped.join('\n')).toMatch(/run cdk synth and scan again/);
    const withOut = await scanLlmApp(repo({ 'app.py': BEDROCK, 'cdk.json': '{}', 'cdk.out/a.template.json': '{}' }));
    expect(withOut.skipped).toEqual([]);
  });

  it('turns an oversized line into a skip without throwing', async () => {
    const d = repo({ 'min.js': `import O from 'openai';\nO.create(${'a'.repeat(20_001)})\n` });
    const r = await scanLlmApp(d);
    expect(r.scanned).toEqual([]);
    expect(r.skipped).toEqual([`${join(d, 'min.js')}: LLM app rules skipped — a line exceeds 20000 characters (minified or generated?)`]);
  });
});

describe('model-call rules', () => {
  const FX = join(process.cwd(), 'tests/fixtures/llm');
  const scanFx = (rule, kind, name) => {
    const f = join(FX, rule, kind, name);
    return scanLlmText(readFileSync(f, 'utf8'), f);
  };
  const ids = fs => fs.map(f => f.id);
  const RULES = {
    NO_MAX_TOKENS: ['app.py', 'app.ts'], NO_GUARDRAIL: ['app.py', 'app.ts'],
    HF_REVISION_UNPINNED: ['app.py', 'app.ts'], REMOTE_CODE_TRUSTED: ['app.py', 'app.ts'],
    TLS_VERIFY_OFF: ['app.py', 'app.ts', 'client.py'],
  };

  for (const [rule, files] of Object.entries(RULES)) {
    for (const name of files) {
      it(`${rule} fires on vulnerable/${name} and not on safe/${name}`, () => {
        expect(ids(scanFx(rule, 'vulnerable', name))).toContain(rule);
        expect(ids(scanFx(rule, 'safe', name))).not.toContain(rule);
      });
    }
  }

  it('converse(**params) with maxTokens defined in the file is not NO_MAX_TOKENS', () => {
    const t = "import boto3\nparams = {'inferenceConfig': {'maxTokens': 512}}\nc.converse(**params)\n";
    expect(ids(scanLlmText(t, 'a.py'))).not.toContain('NO_MAX_TOKENS');
  });

  it('converse(**params) with no definition is NO_MAX_TOKENS at MED confidence', () => {
    const f = scanLlmText("import boto3\nc.converse(**params)\n", 'a.py').find(x => x.id === 'NO_MAX_TOKENS');
    expect(f).toMatchObject({ confidence: 'MED', line: 2 });
  });

  it('a literal body lacking the cap is HIGH confidence', () => {
    const f = scanLlmText("import boto3\nc.converse(modelId='m')\n", 'a.py').find(x => x.id === 'NO_MAX_TOKENS');
    expect(f.confidence).toBe('HIGH');
  });

  it('messages.create without a guardrail is not NO_GUARDRAIL', () => {
    expect(ids(scanLlmText("import anthropic\nc.messages.create(model='m')\n", 'a.py'))).not.toContain('NO_GUARDRAIL');
  });

  it('ignores a call that only appears in a comment or string', () => {
    const t = "import boto3\n# c.converse(modelId='m')\ns = \"c.converse(x)\"\n";
    expect(scanLlmText(t, 'a.py')).toEqual([]);
  });

  it('OpenSearch plaintext http fires only for an OpenSearch client file', () => {
    const call = "c = OpenSearch(hosts=['http://search.example.com:9200'])\n";
    expect(ids(scanLlmText('from opensearchpy import OpenSearch\n' + call, 'a.py'))).toContain('TLS_VERIFY_OFF');
    expect(ids(scanLlmText('import anthropic\n' + call, 'a.py'))).not.toContain('TLS_VERIFY_OFF');
  });

  it('a CRLF copy gives the same ids and lines as the LF original', () => {
    const lf = scanFx('NO_MAX_TOKENS', 'vulnerable', 'app.py');
    const crlf = scanFx('NO_MAX_TOKENS', 'vulnerable', 'crlf.py');
    expect(crlf.map(f => [f.id, f.line])).toEqual(lf.map(f => [f.id, f.line]));
    expect(lf.find(f => f.id === 'NO_MAX_TOKENS').line).toBe(5);
  });

  it('scanLlmApp reports the findings for a model-call file', async () => {
    const d = repo({ 'a.py': BEDROCK + "c.converse(modelId='m')\n" });
    expect((await scanLlmApp(d)).findings.map(f => f.id)).toContain('NO_MAX_TOKENS');
  });
});
