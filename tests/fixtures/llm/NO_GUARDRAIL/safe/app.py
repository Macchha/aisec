import anthropic
import boto3
client = boto3.client('bedrock-runtime')

def ask(q):
    return client.converse(
        modelId='anthropic.claude-sonnet',
        messages=[{'role': 'user', 'content': [{'text': q}]}],
        inferenceConfig={'maxTokens': 512},
        guardrailConfig={'guardrailIdentifier': 'gr-123', 'guardrailVersion': '1'},
    )

# Not Bedrock: the Anthropic API has no guardrailConfig, so this is not a NO_GUARDRAIL.
def direct(q):
    return anthropic.Anthropic().messages.create(model='claude', max_tokens=256, messages=[{'role': 'user', 'content': q}])
