import { describe, it, expect } from 'vitest';
import { splitResources, wildcardPolicy } from '../../plugin/scripts/lib/iac.mjs';

const TF = `# header
resource "aws_iam_role" "agent" {
  name = "a}b"
}

data "aws_iam_policy_document" "doc" {
  statement {
    actions   = ["*"]
    resources = ["*"]
  }
}
`;

describe('splitResources', () => {
  it('slices Terraform resources and data policy documents with lines', () => {
    const { resources } = splitResources(TF, 'main.tf');
    expect(resources.map(r => [r.name, r.type, r.line, r.format])).toEqual([
      ['agent', 'aws_iam_role', 2, 'hcl'],
      ['doc', 'data.aws_iam_policy_document', 6, 'hcl'],
    ]);
    expect(resources[0].body).toBe('resource "aws_iam_role" "agent" {\n  name = "a}b"\n}');
  });

  it('does not end an HCL body at a brace inside a string, interpolation, comment or heredoc', () => {
    const tf = 'resource "t" "a" {\n  x = "}"\n  y = "${lookup(var.m, "}")}"\n  # }\n  z = <<EOT\n}\nEOT\n  w = 1\n}\nresource "t" "b" {\n}\n';
    const { resources, error } = splitResources(tf, 'a.tf');
    expect(error).toBeUndefined();
    expect(resources.map(r => r.name)).toEqual(['a', 'b']);
    expect(resources[0].body).toContain('w = 1');
  });

  it('reports unbalanced HCL as an error', () => {
    const r = splitResources('resource "t" "a" {\n  x = 1\n', 'a.tf');
    expect(r.resources).toEqual([]);
    expect(r.error).toMatch(/unbalanced braces/);
  });

  it('slices YAML resources by indent, with Type and line', () => {
    const y = 'AWSTemplateFormatVersion: x\nResources:\n  One:\n    Type: AWS::IAM::Role\n    Properties:\n      Type: nested\n  # note\n  Two:\n    Type: AWS::S3::Bucket\nOutputs:\n  Out:\n    Value: 1\n';
    const { resources } = splitResources(y, 'template.yaml');
    expect(resources.map(r => [r.name, r.type, r.line, r.format])).toEqual([
      ['One', 'AWS::IAM::Role', 3, 'yaml'], ['Two', 'AWS::S3::Bucket', 8, 'yaml'],
    ]);
    expect(resources[0].body).not.toContain('Two');
    expect(resources[1].body).not.toContain('Outputs');
  });

  it('slices CloudFormation JSON and a standalone policy', () => {
    const cfn = '{\n  "Resources": {\n    "Role": { "Type": "AWS::IAM::Role", "Properties": { "A": 1 } },\n    "Bkt": { "Type": "AWS::S3::Bucket" }\n  }\n}';
    const { resources } = splitResources(cfn, 'a.template.json');
    expect(resources.map(r => [r.name, r.type, r.line, r.format])).toEqual([
      ['Role', 'AWS::IAM::Role', 3, 'json'], ['Bkt', 'AWS::S3::Bucket', 4, 'json'],
    ]);
    expect(resources[0].value).toEqual({ A: 1 });
    const pol = splitResources('{\n "Statement": [{"Effect":"Allow"}]\n}', 'policy.json').resources;
    expect(pol).toHaveLength(1);
    expect(pol[0]).toMatchObject({ type: 'IAM::PolicyDocument', line: 2, format: 'json' });
  });

  it('returns an error for malformed JSON, never throws', () => {
    const r = splitResources('{nope', 'a.json');
    expect(r.resources).toEqual([]);
    expect(typeof r.error).toBe('string');
  });

  it('gives CRLF Terraform the same names and lines as LF', () => {
    const lf = splitResources(TF, 'a.tf').resources.map(r => [r.name, r.line]);
    expect(splitResources(TF.replace(/\n/g, '\r\n'), 'a.tf').resources.map(r => [r.name, r.line])).toEqual(lf);
  });
});

const res = (format, type, body, value) => ({ name: 'R', type, body, line: 10, format, value });

const hit = (format, type, body) => wildcardPolicy(res(format, type, body));

describe('wildcardPolicy fix round 1', () => {
  const tf = body => splitResources(body, 'main.tf').resources.map(r => wildcardPolicy(r));
  it('reads heredoc JSON policies, compact and pretty-printed', () => {
    expect(tf('resource "aws_iam_policy" "a" {\n  policy = <<EOF\n{"Statement":[{"Effect":"Allow","Action":"*","Resource":"*"}]}\nEOF\n}\n'))
      .toEqual([{ action: true, resource: true, line: 3 }]);
    expect(tf('resource "aws_iam_policy" "a" {\n  policy = <<-POLICY\n    {\n      "Statement": [{ "Effect": "Allow", "Action": ["s3:*"], "Resource": ["*"] }]\n    }\n  POLICY\n}\n')[0])
      .toMatchObject({ action: true, resource: true });
  });

  it('a Deny statement does not cancel an Allow statement block in HCL', () => {
    const doc = 'data "aws_iam_policy_document" "d" {\n  statement {\n    actions = ["*"]\n    resources = ["*"]\n  }\n  statement {\n    effect = "Deny"\n    actions = ["iam:*"]\n  }\n}\n';
    expect(tf(doc)[0]).toMatchObject({ action: true, resource: true });
    expect(tf('data "aws_iam_policy_document" "d" {\n  statement {\n    effect = "Deny"\n    actions = ["*"]\n  }\n}\n')).toEqual([null]);
  });

  it('finds a wildcard after a non-wildcard element, flow and block lists, Action and Resource', () => {
    expect(hit('hcl', 'aws_iam_policy', 'actions = ["s3:GetObject", "s3:*"]')).toMatchObject({ action: true });
    expect(hit('hcl', 'aws_iam_policy', 'resources = [\n  "arn:a",\n  "*",\n]')).toMatchObject({ resource: true });
    expect(hit('yaml', 'AWS::IAM::Role', 'Action:\n  - bedrock:InvokeModel\n  - s3:*\nEffect: Allow')).toMatchObject({ action: true, line: 10 });
    expect(hit('yaml', 'AWS::IAM::Role', 'Resource:\n  - arn:aws:s3:::b\n  - "*"\n')).toMatchObject({ resource: true });
    expect(hit('yaml', 'AWS::IAM::Role', 'Action:\n  - bedrock:InvokeModel\n  - !Ref X\nName: s3:*')).toBeNull();
  });

  it('iam:* and sts:* are wildcards', () => {
    expect(hit('hcl', 'aws_iam_policy', 'actions = ["iam:*"]')).toMatchObject({ action: true });
    expect(hit('yaml', 'AWS::IAM::Role', 'Action: sts:*')).toMatchObject({ action: true });
  });

  it('serverless.yml provider.iam statements are a synthetic IAM resource', () => {
    const y = 'service: x\nprovider:\n  name: aws\n  iam:\n    role:\n      statements:\n        - Effect: Allow\n          Action: \'*\'\n          Resource: \'*\'\nfunctions:\n  f: {}\n';
    const { resources } = splitResources(y, 'serverless.yml');
    expect(resources.map(r => [r.name, r.line])).toEqual([['provider.iam', 2]]);
    expect(wildcardPolicy(resources[0])).toEqual({ action: true, resource: true, line: 8 });
    const old = splitResources('provider:\n  iamRoleStatements:\n    - Effect: Allow\n      Action: "*"\n', 'serverless.yml').resources;
    expect(wildcardPolicy(old[0])).toMatchObject({ action: true });
  });
});

describe('element walk fix round 2', () => {
  it('a sibling list item after a block list keeps its own Action and Resource', () => {
    const a = 'Statement:\n  - Effect: Allow\n    Action:\n      - s3:GetObject\n  - Action: "*"\n    Resource: x';
    expect(hit('yaml', 'AWS::IAM::Role', a)).toMatchObject({ action: true, resource: false });
    const r = 'Statement:\n  - Effect: Allow\n    Resource:\n      - arn:x\n  - Resource: "*"\n    Action: x';
    expect(hit('yaml', 'AWS::IAM::Role', r)).toMatchObject({ resource: true, action: false });
  });

  it('stays linear on a 2 MB single line of dash keys', () => {
    for (const unit of ['Action: - ', 'Resource: - "', 'Action:\n- ', 'actions = [ ']) {
      const t = performance.now();
      wildcardPolicy(res('yaml', 'AWS::IAM::Role', unit.repeat(2_000_000 / unit.length)));
      expect(performance.now() - t, unit).toBeLessThan(500);
    }
  });
});

describe('wildcardPolicy', () => {
  it('JSON: both, one, or neither; Deny and scoped statements do not count', () => {
    const doc = s => res('json', 'IAM::PolicyDocument', '', { Statement: s });
    expect(wildcardPolicy(doc([{ Effect: 'Allow', Action: '*', Resource: '*' }]))).toEqual({ action: true, resource: true, line: 10 });
    expect(wildcardPolicy(doc([{ Effect: 'Allow', Action: ['s3:*'], Resource: 'arn:x' }]))).toMatchObject({ action: true, resource: false });
    expect(wildcardPolicy(doc([{ Effect: 'Allow', Action: 's3:GetObject', Resource: '*' }]))).toMatchObject({ action: false, resource: true });
    expect(wildcardPolicy(doc([{ Effect: 'Deny', Action: '*', Resource: '*' }]))).toBeNull();
    expect(wildcardPolicy(doc([{ Effect: 'Allow', Action: 'ec2:*', Resource: 'arn:x' }]))).toBeNull();
    expect(wildcardPolicy(doc([{ Effect: 'Allow', Action: { 'Fn::Sub': '*' }, Resource: { Ref: 'X' } }]))).toBeNull();
  });

  it('JSON: finds a statement nested in CloudFormation properties', () => {
    const r = res('json', 'AWS::IAM::Role', '', { Policies: [{ PolicyDocument: { Statement: [{ Effect: 'Allow', Action: '*', Resource: '*' }] } }] });
    expect(wildcardPolicy(r)).toMatchObject({ action: true, resource: true });
  });

  it('YAML: wildcard scalar, list, and block-list forms report their own line', () => {
    const y = 'R:\n  Type: AWS::IAM::Role\n  Action:\n    - "dynamodb:*"\n  Resource: [ "*" ]';
    expect(wildcardPolicy(res('yaml', 'AWS::IAM::Role', y))).toEqual({ action: true, resource: true, line: 12 });
  });

  it('YAML: intrinsic tags and Fn:: mappings are not wildcards', () => {
    const y = 'Action: !Ref A\nResource: !Sub "*"\nAction:\n  Fn::Sub: "*"\nResource:\n  - !GetAtt X.Arn';
    expect(wildcardPolicy(res('yaml', 'AWS::IAM::Role', y))).toBeNull();
  });

  it('HCL: actions/resources, commented-out and Deny-only are ignored', () => {
    expect(wildcardPolicy(res('hcl', 'data.aws_iam_policy_document', 'x {\n  actions = ["bedrock:*"]\n  resources = ["*"]\n}'))).toEqual({ action: true, resource: true, line: 11 });
    expect(wildcardPolicy(res('hcl', 'aws_iam_policy', '  # actions = ["*"]\n  # resources = ["*"]'))).toBeNull();
    expect(wildcardPolicy(res('hcl', 'aws_iam_policy', 'effect = "Deny"\nactions = ["*"]'))).toBeNull();
  });

  it('flags broad managed policies on a SAM function or an attachment', () => {
    expect(wildcardPolicy(res('yaml', 'AWS::Serverless::Function', 'Policies:\n  - AdministratorAccess'))).toMatchObject({ action: true, resource: true, line: 11 });
    expect(wildcardPolicy(res('hcl', 'aws_iam_role_policy_attachment', 'policy_arn = "arn:aws:iam::aws:policy/PowerUserAccess"'))).toMatchObject({ action: true });
    expect(wildcardPolicy(res('yaml', 'AWS::Serverless::Function', 'Policies:\n  - AdministratorAccess-Amplify'))).toBeNull();
  });

  it('ignores wildcard text in a non-IAM resource', () => {
    expect(wildcardPolicy(res('yaml', 'AWS::S3::Bucket', 'Action: "*"\nResource: "*"'))).toBeNull();
  });

  // "both" means one statement grants both, as in the JSON branch; two half-wildcards are not HIGH.
  it('YAML/HCL: Action * and Resource * in different statements is not "both"', () => {
    const y = 'PolicyDocument:\n  Statement:\n    - Effect: Allow\n      Action: "*"\n      Resource: arn:aws:s3:::b\n'
      + '    - Effect: Allow\n      Action: s3:GetObject\n      Resource: "*"\n';
    expect(hit('yaml', 'AWS::IAM::Role', y)).toEqual({ action: true, resource: false, line: 13 });
    const both = y + '    - Effect: Allow\n      Action: "*"\n      Resource: "*"\n';
    expect(hit('yaml', 'AWS::IAM::Role', both)).toEqual({ action: true, resource: true, line: 19 });
    const tf = 'statement {\n  actions = ["*"]\n  resources = ["arn:x"]\n}\nstatement {\n  actions = ["s3:GetObject"]\n  resources = ["*"]\n}';
    expect(hit('hcl', 'data.aws_iam_policy_document', tf)).toMatchObject({ action: true, resource: false });
    const json = 'policy = jsonencode({ Statement = [{ Effect = "Allow", Action = "*", Resource = "arn:x" }, { Effect = "Allow", Action = "s3:Get", Resource = "*" }] })';
    expect(hit('hcl', 'aws_iam_policy', json)).toMatchObject({ action: true, resource: false });
  });

  it('YAML/HCL: a Deny statement is skipped, an Allow beside it still counts', () => {
    const y = 'Statement:\n  - Effect: Deny\n    Action: "*"\n    Resource: "*"\n  - Effect: Allow\n    Action: s3:*\n    Resource: arn:x\n';
    expect(hit('yaml', 'AWS::IAM::Policy', y)).toEqual({ action: true, resource: false, line: 15 });
  });
});

// Every regex here reads untrusted repos: hostile shapes must stay linear.
describe('linear time on hostile input', () => {
  const big = 50_000;
  const time = fn => { const t = performance.now(); fn(); return performance.now() - t; };
  const shapes = {
    'Action then whitespace': 'Action' + ' '.repeat(big),
    'Action colon then whitespace': 'Action:' + ' '.repeat(big),
    'Action bracket then whitespace': 'Action: [' + ' '.repeat(big),
    'Action dash then whitespace': 'Action: -' + ' '.repeat(big),
    'repeated Action keys': 'Action: [ '.repeat(big / 10),
    'Resource then whitespace': 'Resource:' + ' '.repeat(big),
    'repeated Resource keys': 'Resource: - "'.repeat(big / 10),
    'whitespace lines': '  \n'.repeat(big / 3),
    'comment lines': '#'.repeat(big),
    'many comment lines': '# x\n'.repeat(big / 4),
    'flow lists without close': 'Action: [ Action: [ '.repeat(big / 22),
    'nested flow lists one close': 'Action: [ '.repeat(big / 10) + ']',
    'dash lines': 'Action:\n' + '  - a\n'.repeat(big / 6),
    'resource dash spaces': 'Resource:\n  -' + ' '.repeat(big),
    'Effect spaces': 'effect' + ' '.repeat(big),
    'statement spaces': 'statement' + ' '.repeat(big),
    'managed-policy prefix': 'AdministratorAcces '.repeat(big / 19),
  };
  for (const [name, body] of Object.entries(shapes)) {
    it(`wildcardPolicy: ${name}`, () => {
      expect(time(() => wildcardPolicy(res('yaml', 'AWS::IAM::Role', body)))).toBeLessThan(200);
    });
  }
  const heads = {
    'resource then spaces': 'resource' + ' '.repeat(big),
    'unterminated type quote': 'resource "' + 'a'.repeat(big),
    'repeated heads': 'resource "a" "b" \n'.repeat(big / 18),
    'repeated nested quotes': 'resource "t" "n" {\n' + 'x = "${"'.repeat(20) + '\n',
    'deep brace run': 'resource "t" "n" {' + '{'.repeat(big),
    'many strings': 'resource "t" "n" {\n' + 'a = "x"\n'.repeat(big / 8) + '}',
    'many heredoc starts': 'resource "t" "n" {\n' + '<<A\n'.repeat(big / 4),
  };
  for (const [name, text] of Object.entries(heads)) {
    it(`splitResources hcl: ${name}`, () => {
      expect(time(() => splitResources(text, 'a.tf'))).toBeLessThan(200);
    });
  }
  const yamls = {
    'key lines': 'Resources:\n' + '  a:\n'.repeat(big / 5),
    'long indent': 'Resources:\n' + ' '.repeat(big) + 'a:\n',
    'colon spaces': 'Resources:\n  a:' + ' '.repeat(big),
    'Type spaces': 'Resources:\n  a:\n    Type:' + ' '.repeat(big),
  };
  for (const [name, text] of Object.entries(yamls)) {
    it(`splitResources yaml: ${name}`, () => {
      expect(time(() => splitResources(text, 'a.yaml'))).toBeLessThan(200);
    });
  }
});
