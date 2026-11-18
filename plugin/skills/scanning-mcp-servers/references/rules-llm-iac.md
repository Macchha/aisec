# LLM infrastructure rules (IAM_WILDCARD, ACTION_NO_CONFIRM)

These two rules are implemented deterministically in `scripts/scan-llm-iac.mjs`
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

**False positives**: In YAML and HCL, Action and Resource are read from the whole resource, so a wildcard Action in one statement and a wildcard Resource in another still report "both" (HIGH) where JSON, read per statement, would report one. A wildcard in a `Deny` statement mixed with `Allow` statements reads as a wildcard. These are limits of slicing without parsing.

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
