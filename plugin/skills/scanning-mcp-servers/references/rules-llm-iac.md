# LLM infrastructure rules (IAM_WILDCARD, ACTION_NO_CONFIRM, OPENSEARCH_*)

These rules are implemented deterministically in `scripts/scan-llm-iac.mjs`
over the IaC files `scan-llm.mjs` finds: Terraform (`*.tf`), CloudFormation and
SAM (`template.yaml`, `serverless.yml`, `*.template.json`) and standalone IAM
policy JSON. They run only when the project also uses a recognised LLM SDK. The
model must not restate their findings.

JSON is parsed, so JSON findings are `HIGH` confidence. Terraform and YAML are
sliced into per-resource text by brace counting and indentation and then read
with regexes, not parsed: the scanner has no dependencies, and a real HCL or
YAML parser would be the first one. That is why those findings are `MED`
confidence. A value built by a function (`jsonencode`, `!Sub`, `Fn::Join`) is
never read as a wildcard.

CDK source (`*.ts`, `*.py` constructs) is not parsed. Run `cdk synth` and scan
the project again: `cdk.out/*.template.json` is covered.

`serverless.yml` is covered under both `Resources:` and `provider:` (`iam.role.statements`,
older `iamRoleStatements`), the latter as one resource named `provider.iam`. `iam:*` and
`sts:*` extend the specified service list (`bedrock`, `lambda`, `s3`, `dynamodb`) because
they are the privilege-escalation wildcards.

## IAM_WILDCARD — Agent role grants a wildcard

**What it is** (HIGH when both Action and Resource are wildcards, MED when one is): An IAM policy statement with `Effect: Allow` and `Action` of `*` or a service wildcard (`bedrock:*`, `lambda:*`, `s3:*`, `dynamodb:*`), `Resource: "*"`, or a role that attaches `AdministratorAccess`, `AmazonBedrockFullAccess` or `PowerUserAccess`.

**Why it matters**: An agent acts on whatever a prompt persuades it to do. The role is the ceiling on that: with `*` the ceiling is the whole account, so one prompt injection reaches every bucket, table and function the role could name.

**Vulnerable example**:

```hcl
resource "aws_iam_role_policy" "agent" {
  policy = jsonencode({
    Statement = [{
      Effect   = "Allow"
      Action   = "bedrock:*"
      Resource = "*"
    }]
  })
}
```

```yaml
Resources:
  AgentRole:
    Type: AWS::IAM::Role
    Properties:
      Policies:
        - PolicyDocument:
            Statement:
              - Effect: Allow
                Action: 'lambda:*'
                Resource: '*'
```

**Safe example**:

```hcl
resource "aws_iam_role_policy" "agent" {
  policy = jsonencode({
    Statement = [{
      Effect   = "Allow"
      Action   = ["bedrock:InvokeModel"]
      Resource = "arn:aws:bedrock:us-east-1::foundation-model/anthropic.claude-3-haiku-20240307-v1:0"
    }]
  })
}
```

```yaml
Resources:
  AgentRole:
    Type: AWS::IAM::Role
    Properties:
      Policies:
        - PolicyDocument:
            Statement:
              - Effect: Allow
                Action: bedrock:InvokeModel
                Resource: !Sub arn:aws:bedrock:${AWS::Region}::foundation-model/*
```

**Detection**: Per resource of an IAM kind (`AWS::IAM::*`, `AWS::Serverless::Function`, `aws_iam_*`, `data.aws_iam_policy_document`). JSON statements are walked; YAML and HCL are matched for `Action`/`actions` and `Resource`/`resources` keys whose value is `*` or a listed service wildcard, in scalar, `[...]` or `- ` list form. Comment lines are ignored, and a body that only denies is skipped. `Action: !Ref X`, `!Sub` and `Fn::` values are intrinsics and never match.

**False positives**: In YAML and HCL, statements are cut from text (`Statement:` values and HCL `statement {}` blocks) and judged one at a time, as JSON is, so "both" (HIGH) means one statement grants both and a `Deny` statement is skipped. Where no statement can be cut (serverless `iam.role.statements`, a policy nested too deeply to slice), Action and Resource are read from the whole resource: a wildcard Action in one statement and a wildcard Resource in another then still report "both", and a wildcard in a `Deny` statement mixed with `Allow` statements reads as a wildcard. These are limits of slicing without parsing.

## ACTION_NO_CONFIRM — Mutating agent action without confirmation

**What it is** (MED): A Bedrock agent action group (`AWS::Bedrock::AgentActionGroup`, `aws_bedrockagent_agent_action_group`) that defines a function whose name starts with `delete`, `remove`, `update`, `send`, `pay`, `transfer`, `create`, `execute`, `run` or `purchase` and does not set `requireConfirmation: ENABLED` within ten lines.

**Why it matters**: Confirmation is the control that puts a person between a model's decision and a state change. Without it, an injected instruction can move money or delete data in one step.

**Vulnerable example**:

```hcl
resource "aws_bedrockagent_agent_action_group" "orders" {
  function_schema {
    member_functions {
      functions {
        name = "delete_order"
      }
    }
  }
}
```

```yaml
Resources:
  OrdersGroup:
    Type: AWS::Bedrock::AgentActionGroup
    Properties:
      FunctionSchema:
        Functions:
          - Name: transfer_funds
```

**Safe example**:

```hcl
resource "aws_bedrockagent_agent_action_group" "orders" {
  function_schema {
    member_functions {
      functions {
        name                 = "delete_order"
        require_confirmation = "ENABLED"
      }
    }
  }
}
```

```yaml
Resources:
  OrdersGroup:
    Type: AWS::Bedrock::AgentActionGroup
    Properties:
      FunctionSchema:
        Functions:
          - Name: transfer_funds
            RequireConfirmation: ENABLED
```

**Detection**: Function names are read from `Name`/`name` keys inside `FunctionSchema`/`function_schema`, and from `operationId` in an inline OpenAPI payload. Each name matching the mutating prefixes fires unless `RequireConfirmation`/`require_confirmation` set to `ENABLED` appears within ten lines either side.

**False positives**: A confirmation setting for a neighbouring function inside the ten-line window suppresses the finding. A mutating-sounding name that only reads (`run_report`) fires; whether a tool should exist at all is a design review, not this rule.

## OPENSEARCH_PUBLIC — Vector store reachable from the internet

**What it is** (HIGH): An `AWS::OpenSearchService::Domain` / `aws_opensearch_domain` with no `VPCOptions`/`vpc_options` whose access policy allows `Principal` `*` (or `{AWS: '*'}`) with no `Condition` in that statement, or an `AWS::OpenSearchServerless::SecurityPolicy` / `aws_opensearchserverless_security_policy` whose body contains `AllowFromPublic: true`.

**Why it matters**: A public OpenSearch endpoint with a wildcard principal is a vector database anyone can query or overwrite. Reading it leaks the embedded documents; writing to it plants text the RAG pipeline later feeds to the model.

**Vulnerable example**:

```yaml
Resources:
  Vectors:
    Type: AWS::OpenSearchService::Domain
    Properties:
      AccessPolicies:
        Statement:
          - Effect: Allow
            Principal:
              AWS: '*'
            Action: 'es:*'
```

```hcl
resource "aws_opensearchserverless_security_policy" "net" {
  type   = "network"
  policy = jsonencode([{ AllowFromPublic = true }])
}
```

**Safe example**:

```yaml
Resources:
  Vectors:
    Type: AWS::OpenSearchService::Domain
    Properties:
      VPCOptions:
        SubnetIds: [subnet-1]
```

```hcl
resource "aws_opensearchserverless_security_policy" "net" {
  type   = "network"
  policy = jsonencode([{ AllowFromPublic = false, SourceVPCEs = ["vpce-1"] }])
}
```

**Detection**: JSON is read from the parsed value (HIGH); YAML and HCL from resource text (MED). The check is per statement: an `Effect: Allow` statement with a wildcard `Principal` and no `Condition` key in that statement fires (a YAML `- ` item, an HCL or JSON `{...}` element; JSON is read from the parsed value). Comments are ignored. Only network policies (`Type: network`) are read for `AllowFromPublic`. `AWS::Elasticsearch::Domain` and `aws_elasticsearch_domain` are read like their OpenSearch twins. Serverless policies are read both as JSON-in-a-string and as `jsonencode`. An access policy or network policy built by an intrinsic (`!Sub`, `Fn::Join`, `var.x`, `data....json`) cannot be read: the rule fires at MED with `(value is an intrinsic; could not evaluate)`.

**False positives**: A policy that reaches the domain only through a module or another file is judged on what the resource text shows; an intrinsic value fires at MED.

**False negatives**: A separate `aws_opensearch_domain_policy` / `aws_elasticsearch_domain_policy` is read only when it references its domain as `aws_opensearch_domain.<name>.` and that domain is in the same `.tf` file; cross-file links are not resolved. Policies written as one escaped JSON string in HCL are not cut into statements.

## OPENSEARCH_NO_FGAC — Fine-grained access control off

**What it is** (MED): A domain without `AdvancedSecurityOptions.Enabled: true` (Terraform `advanced_security_options { enabled = true }`).

**Why it matters**: Without fine-grained access control the domain policy is the only gate: any principal it admits can read every index. RAG apps that serve several tenants from one domain have no per-index or per-document boundary left.

**Vulnerable example**:

```yaml
Resources:
  Vectors:
    Type: AWS::OpenSearchService::Domain
    Properties:
      DomainName: vectors
```

```hcl
resource "aws_opensearch_domain" "vectors" {
  domain_name = "vectors"
}
```

**Safe example**:

```yaml
Resources:
  Vectors:
    Type: AWS::OpenSearchService::Domain
    Properties:
      AdvancedSecurityOptions:
        Enabled: true
```

```hcl
resource "aws_opensearch_domain" "vectors" {
  advanced_security_options {
    enabled = true
  }
}
```

**Detection**: The `Enabled`/`enabled` key is looked up inside the option's own block (indent-bounded in YAML, brace-bounded in HCL). A value that is an intrinsic (`!If`, `Fn::If`, `var.x`) fires at MED with `(value is an intrinsic; could not evaluate)`: it is never read as present and never as absent at HIGH.

**False positives**: A domain whose option is set through a module variable or a `Fn::` expression that resolves to true fires at MED. A domain fronted by another access layer may accept the risk.

**False negatives**: Provisioned domains only. The spec's serverless half (a collection with no data-access policy at all, `AWS::OpenSearchServerless::AccessPolicy` / `aws_opensearchserverless_access_policy`) is **not implemented**: a serverless collection with no data-access policy produces no finding. Review serverless collections by hand.

## OPENSEARCH_NO_ENCRYPTION — Encryption option missing

**What it is** (MED, one finding per missing option): A domain without `EncryptionAtRestOptions.Enabled`, `NodeToNodeEncryptionOptions.Enabled` or `DomainEndpointOptions.EnforceHTTPS` set to true (Terraform: `encrypt_at_rest.enabled`, `node_to_node_encryption.enabled`, `domain_endpoint_options.enforce_https`). The message names the option.

**Why it matters**: The domain stores your documents as embeddings and as source text. Without these options the data sits unencrypted on disk, moves in clear between nodes, and clients may talk to it over plain HTTP.

**Vulnerable example**:

```yaml
Resources:
  Vectors:
    Type: AWS::OpenSearchService::Domain
    Properties:
      EncryptionAtRestOptions:
        KmsKeyId: alias/vectors
```

```hcl
resource "aws_opensearch_domain" "vectors" {
  encrypt_at_rest {
    kms_key_id = "alias/vectors"
  }
}
```

**Safe example**:

```yaml
Resources:
  Vectors:
    Type: AWS::OpenSearchService::Domain
    Properties:
      EncryptionAtRestOptions:
        Enabled: true
      NodeToNodeEncryptionOptions:
        Enabled: true
      DomainEndpointOptions:
        EnforceHTTPS: true
```

```hcl
resource "aws_opensearch_domain" "vectors" {
  encrypt_at_rest           { enabled = true }
  node_to_node_encryption   { enabled = true }
  domain_endpoint_options   { enforce_https = true }
}
```

**Detection**: Same block-bounded lookup as `OPENSEARCH_NO_FGAC`; JSON is read from the parsed value (HIGH), YAML and HCL from text (MED). An intrinsic value fires at MED with `(value is an intrinsic; could not evaluate)`.

**False positives**: Terraform's provider may default `enforce_https` to true on newer versions; the rule still asks for it to be explicit. Options set through a `dynamic` block are not seen.
