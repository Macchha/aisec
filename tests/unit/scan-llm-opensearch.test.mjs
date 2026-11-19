import { describe, it, expect, afterAll } from 'vitest';
import { mkdtempSync, mkdirSync, writeFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, dirname } from 'node:path';
import { scanLlmApp } from '../../plugin/scripts/scan-llm.mjs';

const roots = [];
afterAll(() => { for (const d of roots) rmSync(d, { recursive: true, force: true }); });
function repo(files) {
  const d = mkdtempSync(join(tmpdir(), 'aisec-os-')); roots.push(d);
  for (const [p, body] of Object.entries(files)) {
    mkdirSync(dirname(join(d, p)), { recursive: true });
    writeFileSync(join(d, p), body);
  }
  return d;
}
const BEDROCK = "import boto3\nc = boto3.client('bedrock-runtime')\n";

describe('OpenSearch rules', () => {
  const FX = join(process.cwd(), 'tests/fixtures/llm/OPENSEARCH');
  const OS = ['OPENSEARCH_PUBLIC', 'OPENSEARCH_NO_FGAC', 'OPENSEARCH_NO_ENCRYPTION'];
  const run = async (files) => (await scanLlmApp(repo({ 'src/app.py': BEDROCK, ...files }))).findings.filter(f => OS.includes(f.id));
  const fx = async kind => (await scanLlmApp(join(FX, kind))).findings.filter(f => OS.includes(f.id));
  const tf = body => run({ 'main.tf': body });
  const yml = body => run({ 'template.yaml': `Resources:\n  D:\n    Type: AWS::OpenSearchService::Domain\n    Properties:\n${body}` });
  const ids = fs => fs.map(f => f.id).sort();

  it('vulnerable fixtures fire all three ids in each format', async () => {
    const fs = await fx('vulnerable');
    const by = f => fs.filter(x => x.file.endsWith(f));
    for (const f of ['main.tf', 'template.yaml']) {
      expect(ids(by(f))).toEqual(['OPENSEARCH_NO_ENCRYPTION', 'OPENSEARCH_NO_ENCRYPTION', 'OPENSEARCH_NO_ENCRYPTION', 'OPENSEARCH_NO_FGAC', 'OPENSEARCH_PUBLIC', 'OPENSEARCH_PUBLIC']);
    }
    expect(ids(by('vectors.template.json'))).toEqual(['OPENSEARCH_NO_ENCRYPTION', 'OPENSEARCH_NO_ENCRYPTION', 'OPENSEARCH_NO_ENCRYPTION', 'OPENSEARCH_NO_FGAC', 'OPENSEARCH_PUBLIC']);
    expect(by('vectors.template.json').map(f => f.confidence)).toEqual(Array(5).fill('HIGH'));
    expect(by('main.tf').every(f => f.confidence === 'MED')).toBe(true);
    expect(fs.filter(f => f.id === 'OPENSEARCH_PUBLIC').every(f => f.severity === 'HIGH')).toBe(true);
    const msgs = by('main.tf').filter(f => f.id === 'OPENSEARCH_NO_ENCRYPTION').map(f => f.message).join('|');
    expect(msgs).toMatch(/encrypt_at_rest\.enabled/); expect(msgs).toMatch(/node_to_node_encryption\.enabled/); expect(msgs).toMatch(/domain_endpoint_options\.enforce_https/);
  });

  it('safe fixtures stay silent', async () => expect(await fx('safe')).toEqual([]));

  it('an intrinsic Enabled fires NO_FGAC at MED, could not evaluate', async () => {
    const fs = await fx('intrinsic');
    expect(fs).toHaveLength(1);
    expect(fs[0]).toMatchObject({ id: 'OPENSEARCH_NO_FGAC', confidence: 'MED', line: 9 });
    expect(fs[0].message).toMatch(/could not evaluate/);
  });

  it('Fn:: objects in JSON and var./local. in HCL are unknown, not absent', async () => {
    const j = await run({ 'a.template.json': JSON.stringify({ Resources: { D: { Type: 'AWS::OpenSearchService::Domain', Properties: {
      VPCOptions: {}, AdvancedSecurityOptions: { Enabled: { 'Fn::If': ['P', true, false] } }, EncryptionAtRestOptions: { Enabled: true },
      NodeToNodeEncryptionOptions: { Enabled: true }, DomainEndpointOptions: { EnforceHTTPS: true } } } } }) });
    expect(j.map(f => [f.id, f.confidence])).toEqual([['OPENSEARCH_NO_FGAC', 'MED']]);
    const h = await tf('resource "aws_opensearch_domain" "d" {\n  vpc_options {}\n  advanced_security_options {\n    enabled = var.fgac\n  }\n  encrypt_at_rest {\n    enabled = true\n  }\n  node_to_node_encryption { enabled = true }\n  domain_endpoint_options { enforce_https = true }\n}\n');
    expect(h.map(f => [f.id, f.confidence, /could not evaluate/.test(f.message)])).toEqual([['OPENSEARCH_NO_FGAC', 'MED', true]]);
  });

  it('a Condition in the statement restricts; one in a later statement does not', async () => {
    const pol = cond => `      AccessPolicies:\n        Statement:\n          - Effect: Allow\n            Principal: '*'\n            Action: 'es:*'\n${cond}`;
    expect((await yml(pol(''))).map(f => f.id)).toContain('OPENSEARCH_PUBLIC');
    expect((await yml(pol('            Condition:\n              IpAddress: {}\n'))).map(f => f.id)).not.toContain('OPENSEARCH_PUBLIC');
    const two = pol('') + "          - Effect: Allow\n            Principal: {AWS: '*'}\n            Condition: {}\n";
    expect((await yml(two)).map(f => f.id)).toContain('OPENSEARCH_PUBLIC');
  });

  it('a VPC domain with a wildcard principal is not public', async () => {
    const r = await yml("      VPCOptions:\n        SubnetIds: [s]\n      AccessPolicies:\n        Statement:\n          - Principal: '*'\n");
    expect(r.map(f => f.id)).not.toContain('OPENSEARCH_PUBLIC');
  });

  it('an intrinsic access policy fires PUBLIC at MED; a !Sub policy on a VPC domain does not', async () => {
    const r = await yml('      AccessPolicies: !Sub "${Policy}"\n');
    expect(r.find(f => f.id === 'OPENSEARCH_PUBLIC')).toMatchObject({ confidence: 'MED' });
    expect((await tf('resource "aws_opensearch_domain" "d" {\n  access_policies = data.aws_iam_policy_document.p.json\n}\n')).find(f => f.id === 'OPENSEARCH_PUBLIC').message).toMatch(/could not/);
  });

  it('serverless AllowFromPublic is read from a JSON string and from jsonencode', async () => {
    const y = await run({ 'template.yaml': "Resources:\n  N:\n    Type: AWS::OpenSearchServerless::SecurityPolicy\n    Properties:\n      Type: network\n      Policy: '[{\"AllowFromPublic\":true}]'\n" });
    expect(y.map(f => f.id)).toEqual(['OPENSEARCH_PUBLIC']);
    const t = await tf('resource "aws_opensearchserverless_security_policy" "n" {\n  type = "network"\n  policy = jsonencode([{ AllowFromPublic = true }])\n}\n');
    expect(t.map(f => [f.id, f.line])).toEqual([['OPENSEARCH_PUBLIC', 3]]);
    const j = await run({ 'a.template.json': JSON.stringify({ Resources: { N: { Type: 'AWS::OpenSearchServerless::SecurityPolicy', Properties: { Type: 'network', Policy: '[{"AllowFromPublic":true}]' } } } }) });
    expect(j.map(f => [f.id, f.confidence])).toEqual([['OPENSEARCH_PUBLIC', 'HIGH']]);
  });

  it('YAML option bounded by indent, HCL by braces: a sibling block key does not leak', async () => {
    const r = await yml('      EncryptionAtRestOptions:\n        KmsKeyId: k\n      NodeToNodeEncryptionOptions:\n        Enabled: true\n');
    expect(r.filter(f => f.id === 'OPENSEARCH_NO_ENCRYPTION').map(f => f.message).join()).toMatch(/EncryptionAtRestOptions\.Enabled/);
    const h = await tf('resource "aws_opensearch_domain" "d" {\n  encrypt_at_rest {\n    kms_key_id = "k"\n  }\n  node_to_node_encryption {\n    enabled = true\n  }\n}\n');
    expect(h.filter(f => f.id === 'OPENSEARCH_NO_ENCRYPTION').map(f => f.message).join()).toMatch(/encrypt_at_rest\.enabled/);
  });

  describe('linear time', () => {
    const big = 50_000;
    const shapes = {
      'Principal then spaces': () => yml('      AccessPolicies: Principal' + ' '.repeat(big)),
      'repeated Principal quotes': () => yml('      AccessPolicies: ' + 'Principal:{"AWS":"'.repeat(big / 18)),
      'Principal spaces then star': () => yml('      AccessPolicies: Principal:' + ' '.repeat(big) + 'x'),
      'AllowFromPublic spaces': () => run({ 'template.yaml': 'Resources:\n  N:\n    Type: AWS::OpenSearchServerless::SecurityPolicy\n    Properties:\n      P: AllowFromPublic' + ' '.repeat(big) }),
      'parent key then spaces': () => yml('      EncryptionAtRestOptions:' + ' '.repeat(big)),
      'Enabled spaces': () => yml('      AdvancedSecurityOptions:\n        Enabled' + ' '.repeat(big)),
      'many wildcard statements': () => yml('      AccessPolicies:\n' + "        - Principal: '*'\n".repeat(big / 22)),
      'hcl block key spaces': () => tf('resource "aws_opensearch_domain" "d" {\n  encrypt_at_rest' + ' '.repeat(big) + '\n}\n'),
      'hcl many blocks': () => tf('resource "aws_opensearch_domain" "d" {\n' + 'encrypt_at_rest { enabled = true }\n'.repeat(big / 34) + '}\n'),
    };
    for (const [name, p] of Object.entries(shapes)) {
      it(name, async () => {
        const t = performance.now();
        await p();
        expect(performance.now() - t).toBeLessThan(200);
      });
    }
    it('2 MB on one line through the whole path', async () => {
      const t = performance.now();
      await yml('      AccessPolicies: ' + 'Principal: x '.repeat(1_900_000 / 13));
      await tf('resource "aws_opensearch_domain" "d" { ' + 'encrypt_at_rest '.repeat(1_900_000 / 16) + '}\n');
      expect(performance.now() - t).toBeLessThan(1000);
    });
  });
  describe('per-statement PUBLIC', () => {
    const OK = '      AdvancedSecurityOptions:\n        Enabled: true\n';
    const stmts = s => yml(OK + '      AccessPolicies:\n        Statement:\n' + s);
    const open = "          - Effect: Allow\n            Principal: '*'\n            Action: 'es:*'\n";
    const named = "          - Effect: Allow\n            Principal: {AWS: 'arn:aws:iam::1:role/r'}\n            Condition: {Bool: {a: true}}\n";
    const pub = fs => fs.some(f => f.id === 'OPENSEARCH_PUBLIC');
    const jsonDomain = Statement => run({ 'a.template.json': JSON.stringify({ Resources: { D: { Type: 'AWS::OpenSearchService::Domain', Properties: { AccessPolicies: { Statement } } } } }) });
    const tfPolicy = body => tf(`resource "aws_opensearch_domain" "v" {\n}\nresource "aws_opensearch_domain_policy" "p" {\n  domain_name = aws_opensearch_domain.v.domain_name\n  access_policies = ${body}\n}\n`);

    it('an open statement followed by a conditioned one still fires (YAML, JSON)', async () => {
      expect(pub(await stmts(open + named))).toBe(true);
      const j = await jsonDomain([{ Effect: 'Allow', Principal: '*' }, { Effect: 'Allow', Principal: { AWS: 'arn' }, Condition: {} }]);
      expect(j.find(f => f.id === 'OPENSEARCH_PUBLIC')).toMatchObject({ confidence: 'HIGH' });
    });
    it('Condition before Principal restricts (YAML, JSON)', async () => {
      expect(pub(await stmts("          - Effect: Allow\n            Condition: {}\n            Principal: '*'\n"))).toBe(false);
      expect(pub(await jsonDomain([{ Effect: 'Allow', Condition: {}, Principal: { AWS: ['*'] } }]))).toBe(false);
    });
    it('a single-mapping Statement (no dash) is read', async () => {
      const m = extra => yml(OK + `      AccessPolicies:\n        Statement:\n          Effect: Allow\n          Principal: '*'\n${extra}`);
      expect((await m('')).find(f => f.id === 'OPENSEARCH_PUBLIC')).toMatchObject({ confidence: 'MED' });
      expect(pub(await m('          Condition: {}\n'))).toBe(false);
    });
    it('a domain_policy link in a comment is ignored', async () => {
      const open = 'jsonencode({ Statement = [{ Effect = "Allow", Principal = "*" }] })';
      const r = await tf(`resource "aws_opensearch_domain" "a" {\n  vpc_options {}\n}\nresource "aws_opensearch_domain" "v" {\n}\nresource "aws_opensearch_domain_policy" "p" {\n  # copied from aws_opensearch_domain.a\n  domain_name = aws_opensearch_domain.v.domain_name\n  access_policies = ${open}\n}\n`);
      expect(r.find(f => f.id === 'OPENSEARCH_PUBLIC').message).toMatch(/domain v/);
    });
    it('Deny does not fire; a comment saying condition does not restrict', async () => {
      expect(pub(await stmts("          - Effect: Deny\n            Principal: '*'\n"))).toBe(false);
      expect(pub(await jsonDomain([{ Effect: 'Deny', Principal: '*' }]))).toBe(false);
      expect(pub(await stmts("          - Effect: Allow\n            Principal: '*'  # TODO add a condition\n"))).toBe(true);
    });
    it('HCL jsonencode: per-statement, Deny, Condition', async () => {
      const w = (eff, extra = '') => `jsonencode({ Statement = [{ Effect = "${eff}", Principal = "*"${extra} }] })`;
      expect(pub(await tf(`resource "aws_opensearch_domain" "d" {\n  access_policies = ${w('Allow')}\n}\n`))).toBe(true);
      expect(pub(await tf(`resource "aws_opensearch_domain" "d" {\n  access_policies = ${w('Deny')}\n}\n`))).toBe(false);
      expect(pub(await tf(`resource "aws_opensearch_domain" "d" {\n  access_policies = ${w('Allow', ', Condition = {}')}\n}\n`))).toBe(false);
      const two = 'jsonencode({ Statement = [{ Effect = "Allow", Principal = "*" }, { Effect = "Allow", Principal = { AWS = "a" }, Condition = {} }] })';
      expect(pub(await tf(`resource "aws_opensearch_domain" "d" {\n  access_policies = ${two}\n}\n`))).toBe(true);
    });
    it('a commented-out vpc_options does not silence it', async () => {
      expect(pub(await tf('resource "aws_opensearch_domain" "d" {\n  # vpc_options removed\n  access_policies = jsonencode({ Statement = [{ Effect = "Allow", Principal = "*" }] })\n}\n'))).toBe(true);
    });
    it('file()/templatefile() and each./count. values are unknown', async () => {
      const f = await tf('resource "aws_opensearch_domain" "d" {\n  access_policies = file("p.json")\n}\n');
      expect(f.find(x => x.id === 'OPENSEARCH_PUBLIC')).toMatchObject({ confidence: 'MED' });
      expect(f.find(x => x.id === 'OPENSEARCH_PUBLIC').message).toMatch(/could not evaluate/);
      const g = await tf('resource "aws_opensearch_domain" "d" {\n  vpc_options {}\n  advanced_security_options { enabled = each.value }\n}\n');
      expect(g.find(x => x.id === 'OPENSEARCH_NO_FGAC').message).toMatch(/could not evaluate/);
    });
    it('a JSON AccessPolicies Ref on a non-VPC domain is unknown at MED', async () => {
      const r = await run({ 'a.template.json': JSON.stringify({ Resources: { D: { Type: 'AWS::OpenSearchService::Domain', Properties: { AccessPolicies: { Ref: 'P' } } } } }) });
      expect(r.find(f => f.id === 'OPENSEARCH_PUBLIC')).toMatchObject({ confidence: 'MED' });
    });

    it('serverless encryption policies never fire PUBLIC; network with !Sub is MED unknown', async () => {
      expect(await tf('resource "aws_opensearchserverless_security_policy" "e" {\n  type   = "encryption"\n  policy = var.enc\n}\n')).toEqual([]);
      const y = type => run({ 'template.yaml': `Resources:\n  N:\n    Type: AWS::OpenSearchServerless::SecurityPolicy\n    Properties:\n      Type: ${type}\n      Policy: !Sub '[{"X":"\${C}"}]'\n` });
      expect(await y('encryption')).toEqual([]);
      const n = await y('network');
      expect(n).toHaveLength(1);
      expect(n[0]).toMatchObject({ id: 'OPENSEARCH_PUBLIC', confidence: 'MED' });
      expect(n[0].message).toMatch(/could not evaluate/);
    });

    it('a domain_policy fires only when its same-file domain has no vpc_options', async () => {
      const open = 'jsonencode({ Statement = [{ Effect = "Allow", Principal = "*" }] })';
      const f = (await tfPolicy(open)).find(x => x.id === 'OPENSEARCH_PUBLIC');
      expect(f).toMatchObject({ line: 3 });
      expect(f.message).toMatch(/domain v/);
      expect(pub(await tf(`resource "aws_opensearch_domain" "v" {\n  vpc_options {}\n}\nresource "aws_opensearch_domain_policy" "p" {\n  domain_name = aws_opensearch_domain.v.domain_name\n  access_policies = ${open}\n}\n`))).toBe(false);
      expect(pub(await tf(`resource "aws_elasticsearch_domain_policy" "p" {\n  domain_name = aws_elasticsearch_domain.gone.domain_name\n  access_policies = ${open}\n}\n`))).toBe(false);
    });

    it('legacy Elasticsearch domains are read', async () => {
      const fs = await fx('legacy');
      expect(ids(fs.filter(f => f.file.endsWith('template.yaml'))).includes('OPENSEARCH_PUBLIC')).toBe(true);
      expect(ids(fs.filter(f => f.file.endsWith('main.tf')))).toEqual(['OPENSEARCH_NO_ENCRYPTION', 'OPENSEARCH_NO_ENCRYPTION', 'OPENSEARCH_NO_ENCRYPTION', 'OPENSEARCH_NO_FGAC', 'OPENSEARCH_PUBLIC']);
    });

    it('1.9 MB of alternating Principal * / Condition statements stays linear', async () => {
      const unit = "          - Effect: Allow\n            Principal: '*'\n            Condition: {}\n          - Effect: Allow\n            Principal: '*'\n";
      const t = performance.now();
      const r = await stmts(unit.repeat(1_900_000 / unit.length));
      expect(performance.now() - t).toBeLessThan(500);
      expect(pub(r)).toBe(true);
    });
  });
});
