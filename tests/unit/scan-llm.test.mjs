import { describe, it, expect, afterAll } from 'vitest';
import { mkdtempSync, mkdirSync, writeFileSync, rmSync, chmodSync, readFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, dirname } from 'node:path';
import { spawnSync } from 'node:child_process';
import { discoverLlmFiles, scanLlmApp, scanLlmText, scanPromptText, LLM_RULES } from '../../plugin/scripts/scan-llm.mjs';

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
    expect(LLM_RULES).toEqual(['NO_MAX_TOKENS', 'NO_GUARDRAIL', 'HF_REVISION_UNPINNED', 'REMOTE_CODE_TRUSTED', 'TLS_VERIFY_OFF', 'PROMPT_SECRET', 'IAM_WILDCARD', 'ACTION_NO_CONFIRM', 'OPENSEARCH_PUBLIC', 'OPENSEARCH_NO_FGAC', 'OPENSEARCH_NO_ENCRYPTION']);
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
    // No IaC in this repo, so the IaC rules did not run, and the report says so.
    expect(r.skipped).toEqual([`${d}: no IaC found (looked for *.tf, template.y?ml, *.template.json, serverless.yml, IAM policy JSON) — IaC rules did not run`]);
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
    expect(r.skipped[0]).toBe(`${join(d, 'min.js')}: LLM app rules skipped — a line exceeds 20000 characters (minified or generated?)`);
    expect(r.skipped.slice(1)).toEqual([expect.stringMatching(/no IaC found/)]);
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

describe('model-call rules, fix round 1', () => {
  const run = (t, f = 'a.py') => scanLlmText(t, f);
  const find = (fs, id) => fs.find(x => x.id === id);
  const BR = 'import boto3\n';

  it('r.pipeline() is not a Hugging Face load; pipeline("task", ...) is', () => {
    expect(run(BR + 'p = r.pipeline()\n').map(f => f.id)).not.toContain('HF_REVISION_UNPINNED');
    expect(run("from transformers import pipeline\np = pipeline('fill-mask', model='x')\n").map(f => f.id)).toContain('HF_REVISION_UNPINNED');
  });

  it('a spread or identifier-valued kwarg makes the finding MED, not HIGH', () => {
    for (const call of ["c.converse(modelId='m', **opts)", "c.converse(modelId='m', inferenceConfig=cfg)"]) {
      const fs = run(BR + call + '\n');
      expect(find(fs, 'NO_MAX_TOKENS').confidence).toBe('MED');
      expect(find(fs, 'NO_GUARDRAIL').confidence).toBe('MED');
    }
    const js = run("const r = client.converse({ modelId: 'm', ...opts });\n", 'a.ts');
    expect(find(js, 'NO_MAX_TOKENS').confidence).toBe('MED');
    expect(find(js, 'NO_GUARDRAIL').confidence).toBe('MED');
  });

  it('body=ident does not resolve against its own call or a later unrelated max_tokens', () => {
    const fs = run(BR + "c.invoke_model(body=body)\nm.messages.create(max_tokens=5)\n");
    expect(fs.find(f => f.id === 'NO_MAX_TOKENS' && f.line === 2)).toMatchObject({ confidence: 'MED' });
    expect(fs.find(f => f.id === 'NO_GUARDRAIL')).toMatchObject({ confidence: 'MED' });
  });

  it('body=ident resolves to a definition before the call', () => {
    const fs = run(BR + "body = json.dumps({'max_tokens': 5})\nc.invoke_model(body=body)\n");
    expect(fs.map(f => f.id)).not.toContain('NO_MAX_TOKENS');
  });

  it('TLS off is found through a variable, a dict key, and not in a comment', () => {
    expect(run("import https from 'https';\nimport OpenAI from 'openai';\nconst o = { rejectUnauthorized: false };\nnew https.Agent(o);\n", 'a.ts')
      .map(f => f.id)).toContain('TLS_VERIFY_OFF');
    const py = run('from opensearchpy import OpenSearch\ncfg = {"verify_certs": False}\nOpenSearch(**cfg)\n');
    expect(find(py, 'TLS_VERIFY_OFF').line).toBe(2);
    expect(run('from opensearchpy import OpenSearch\n# verify_certs=False\nx = "verify=False"\n').map(f => f.id)).not.toContain('TLS_VERIFY_OFF');
  });

  it('a def or function definition is not a call, a wrapper call still is', () => {
    expect(run(BR + 'def converse(self, msg):\n    pass\n').map(f => f.id)).toEqual([]);
    expect(run("import OpenAI from 'openai';\nfunction converse(msg) {}\n", 'a.ts').map(f => f.id)).toEqual([]);
    expect(run(BR + 'self.converse(msg)\n').map(f => f.id)).toContain('NO_MAX_TOKENS');
  });

  it('a JS/TS class method definition is not a call; a call inside it still is', () => {
    const JS = "import OpenAI from 'openai';\nclass A {\n";
    expect(run(JS + '  async converse(msg) {\n    return 1;\n  }\n}\n', 'a.ts')).toEqual([]);
    expect(run(JS + '  converse(msg: Msg): Promise<Reply> {\n    return 1;\n  }\n}\n', 'a.ts')).toEqual([]);
    const call = run(JS + '  async converse(msg) {\n    return this.client.converse({ modelId: m });\n  }\n}\n', 'a.ts');
    expect(call.filter(f => f.id === 'NO_MAX_TOKENS').map(f => f.line)).toEqual([4]);
    const ternary = run("import OpenAI from 'openai';\nconst r = ok ? c.converse(req) : {};\nif (x) c.converse(req); else {}\n", 'a.ts');
    expect(ternary.filter(f => f.id === 'NO_MAX_TOKENS').map(f => f.line)).toEqual([2, 3]);
  });

  it('trust_remote_code in a comment inside the call does not fire', () => {
    const t = "from transformers import AutoModel\nAutoModel.from_pretrained('o/m', revision='abc1234',\n    # trust_remote_code=True\n)\n";
    expect(run(t).map(f => f.id)).not.toContain('REMOTE_CODE_TRUSTED');
  });
});

describe('PROMPT_SECRET', () => {
  const FX = join(process.cwd(), 'tests/fixtures/llm/PROMPT_SECRET');
  const scanDir = kind => scanLlmApp(join(FX, kind));
  const only = r => r.findings.filter(f => f.id === 'PROMPT_SECRET');

  it('is an owned rule', () => expect(LLM_RULES).toContain('PROMPT_SECRET'));

  it('vulnerable fixture: prompt file and prompt literal each fire, the hex checksum does not', async () => {
    const r = await scanDir('vulnerable');
    const hits = only(r);
    expect(hits.map(f => [f.file.split('/').slice(-2).join('/'), f.line, f.severity, f.confidence]).sort()).toEqual([
      ['prompts/system.md', 2, 'HIGH', 'HIGH'],
      ['src/agent.py', 3, 'HIGH', 'HIGH'],
    ]);
    expect(r.scanned.some(f => f.endsWith('prompts/system.md'))).toBe(true);
    for (const f of r.findings) {
      expect(f.message).not.toContain('AKIAFAKEFAKEFAKEFAKE');
      expect(f.message).not.toContain('sk-ant-fakefakefakefakefake1234');
    }
  });

  it('safe fixture: placeholders and non-prompt identifiers do not fire', async () => {
    expect(only(await scanDir('safe'))).toEqual([]);
  });

  it('a commented-out prompt assignment is ignored', () => {
    const t = '# SYSTEM_PROMPT = "sk-ant-fakefakefakefakefake1234"\n';
    expect(scanPromptText(t, 'a.py', { literalOnly: true })).toEqual([]);
  });

  it('paths and URLs are not high-entropy secrets; a token shape inside a URL still fires', () => {
    expect(scanPromptText('see /usr/local/lib/python3.11/site-packages/foo_bar\n', 'p.md')).toEqual([]);
    expect(scanPromptText('system_path = "/usr/lib/python3.11/site-packages/Zq8xK2mNvB7wR4tY"\n', 'a.py', { literalOnly: true })).toEqual([]);
    const hits = scanPromptText('call https://host.example.com/x?key=sk-ant-fakefakefakefakefake1234\n', 'p.md');
    expect(hits).toHaveLength(1);
    expect(hits[0].message).not.toContain('sk-ant-fakefakefakefakefake1234');
  });

  it('many paired `"""` openings scan in linear time and yield nothing', () => {
    const t = 'system_prompt = """\n'.repeat(20000);
    const t0 = performance.now();
    expect(scanPromptText(t, 'a.py', { literalOnly: true })).toEqual([]);
    expect(performance.now() - t0).toBeLessThan(500);
  });

  it('a type-annotated prompt assignment fires; a non-string annotated one does not', () => {
    const run = t => scanPromptText(t, 'a.py', { literalOnly: true });
    expect(run('SYSTEM_PROMPT: str = """key sk-ant-fakefakefakefakefake1234"""\n')).toHaveLength(1);
    expect(run('prompt_count: int = 5\n')).toEqual([]);
  });

  it('an odd number of `"""` openings leaves the last unclosed: linear, no findings, no throw', () => {
    const t = 'system_prompt = """\n'.repeat(20001);
    const t0 = performance.now();
    expect(scanPromptText(t, 'a.py', { literalOnly: true })).toEqual([]);
    expect(performance.now() - t0).toBeLessThan(500);
  });

  it('an annotation followed by long whitespace does not backtrack; params do not read as prompt literals', () => {
    const t0 = performance.now();
    expect(scanPromptText('prompt: a' + ' '.repeat(50000) + '(\n', 'a.py', { literalOnly: true })).toEqual([]);
    expect(performance.now() - t0).toBeLessThan(200);
    expect(scanPromptText('def run(prompt: str, api_key="sk-ant-fakefakefakefakefake1234"):\n', 'a.py', { literalOnly: true })).toEqual([]);
    expect(scanPromptText('SYSTEM_PROMPT: str = """sk-ant-fakefakefakefakefake1234"""\n', 'a.py', { literalOnly: true })).toHaveLength(1);
  });

  it('thousands of literals on one line scan in linear time', () => {
    const t0 = performance.now();
    expect(scanPromptText('system_prompt = """a""" '.repeat(20000), 'a.py', { literalOnly: true })).toEqual([]);
    expect(performance.now() - t0).toBeLessThan(500);
  });

  it('a two-label hostname is path-like and not a MED secret', () => {
    expect(scanPromptText('host Zq8xK2mNvB7wR4tYpL3d.example.com\n', 'p.md')).toEqual([]);
  });
});

describe('IaC rules', () => {
  const FX = join(process.cwd(), 'tests/fixtures/llm');
  const IAC_IDS = ['IAM_WILDCARD', 'ACTION_NO_CONFIRM'];
  const iacHits = async (rule, kind) => {
    const r = await scanLlmApp(join(FX, rule, kind));
    return r.findings.filter(f => IAC_IDS.includes(f.id)).map(f => [f.id, f.file.slice(join(FX, rule, kind).length + 1), f.line, f.severity, f.confidence]);
  };

  it('IAM_WILDCARD fires on each vulnerable format and not on the safe ones', async () => {
    expect((await iacHits('IAM_WILDCARD', 'vulnerable')).sort()).toEqual([
      ['IAM_WILDCARD', 'main.tf', 8, 'HIGH', 'MED'],
      ['IAM_WILDCARD', 'policy.json', 3, 'HIGH', 'HIGH'],
      ['IAM_WILDCARD', 'template.yaml', 11, 'HIGH', 'MED'],
    ]);
    expect(await iacHits('IAM_WILDCARD', 'safe')).toEqual([]);
  });

  it('ACTION_NO_CONFIRM fires per mutating function without confirmation', async () => {
    expect((await iacHits('ACTION_NO_CONFIRM', 'vulnerable')).sort()).toEqual([
      ['ACTION_NO_CONFIRM', 'main.tf', 12, 'MED', 'MED'],
      ['ACTION_NO_CONFIRM', 'template.yaml', 11, 'MED', 'MED'],
    ]);
    expect(await iacHits('ACTION_NO_CONFIRM', 'safe')).toEqual([]);
  });

  it('a CRLF .tf gives the same ids and lines as LF', async () => {
    for (const rule of IAC_IDS) {
      const tf = readFileSync(join(FX, rule, 'vulnerable/main.tf'), 'utf8');
      const run = async text => (await scanLlmApp(repo({ 'src/app.py': BEDROCK, 'main.tf': text })))
        .findings.filter(f => f.id === rule).map(f => [f.id, f.line]);
      const lf = await run(tf);
      expect(lf.length).toBeGreaterThan(0);
      expect(await run(tf.replace(/\n/g, '\r\n'))).toEqual(lf);
    }
  });

  it('an IaC-only repo yields no IaC findings, just the SDK skip', async () => {
    const tf = readFileSync(join(FX, 'IAM_WILDCARD/vulnerable/main.tf'), 'utf8');
    const r = await scanLlmApp(repo({ 'main.tf': tf }));
    expect(r.findings).toEqual([]);
    expect(r.skipped.join('\n')).toMatch(/no LLM SDK usage/);
  });

  it('records IaC files as scanned and a parse failure as a skip', async () => {
    const d = repo({ 'src/app.py': BEDROCK, 'main.tf': 'resource "t" "a" {\n', 'template.yaml': 'Resources:\n', 'cdk.out/a.template.json': '{nope' });
    const r = await scanLlmApp(d);
    expect(r.scanned).toContain(join(d, 'template.yaml'));
    expect(r.skipped).toContain(`${join(d, 'main.tf')}: IaC rules skipped — unbalanced braces in t "a"`);
  });

  it('owns the IaC rule ids', () => expect(LLM_RULES).toEqual(expect.arrayContaining(IAC_IDS)));

  it('a standalone policy whose Statement is an object is discovered as IaC', () => {
    const d = repo({ 'policy.json': '{"Statement":{"Effect":"Allow","Action":"*","Resource":"*"}}' });
    expect(discoverLlmFiles(d).iac).toEqual([join(d, 'policy.json')]);
  });

  it('a 500 KB action group with many mutating names stays fast', async () => {
    const body = 'resource "aws_bedrockagent_agent_action_group" "g" {\n  function_schema {\n' + '    name = "delete_order"\n'.repeat(20_000) + '  }\n}\n';
    const d = repo({ 'src/app.py': BEDROCK, 'main.tf': body });
    const t = performance.now();
    const r = await scanLlmApp(d);
    expect(performance.now() - t).toBeLessThan(500);
    expect(r.findings.filter(f => f.id === 'ACTION_NO_CONFIRM').length).toBe(20_000);
  });

  describe('linear time on hostile action groups', () => {
    const big = 50_000;
    const group = body => 'Resources:\n  G:\n    Type: AWS::Bedrock::AgentActionGroup\n    Properties:\n      FunctionSchema:\n' + body;
    const shapes = {
      'Name then spaces': 'Name' + ' '.repeat(big),
      'name colon spaces': '        Name:' + ' '.repeat(big),
      'quoted name spaces': 'name"' + ' '.repeat(big),
      'operationId spaces': 'operationId' + ' '.repeat(big),
      'repeated operationId quotes': 'operationId\\"'.repeat(big / 14),
      'repeated mutating names': '          - Name: delete_x\n'.repeat(big / 25),
      'RequireConfirmation spaces': 'Name: delete_x\nRequireConfirmation' + ' '.repeat(big),
    };
    for (const [name, body] of Object.entries(shapes)) {
      it(name, async () => {
        const d = repo({ 'src/app.py': BEDROCK, 'template.yaml': group(body) });
        const t = performance.now();
        await scanLlmApp(d);
        expect(performance.now() - t).toBeLessThan(200);
      });
    }
  });
});

describe('scan-llm.mjs CLI', () => {
  it('prints the JSON report for a project dir and exits 0', () => {
    const d = repo({ 'app.py': BEDROCK + "c.converse(modelId='m', messages=[])\n" });
    const r = spawnSync(process.execPath, ['plugin/scripts/scan-llm.mjs', d], { encoding: 'utf8' });
    expect(r.status).toBe(0);
    const out = JSON.parse(r.stdout);
    expect(out).toHaveProperty('findings');
    expect(out).toHaveProperty('skipped');
  });

  it('exits 2 with usage when no path is given', () => {
    const r = spawnSync(process.execPath, ['plugin/scripts/scan-llm.mjs'], { encoding: 'utf8' });
    expect(r.status).toBe(2);
  });
});
