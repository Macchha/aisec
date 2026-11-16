import boto3
client = boto3.client('bedrock-runtime')

def ask(q):
    return client.converse(
        modelId='anthropic.claude-sonnet',
        messages=[{'role': 'user', 'content': [{'text': q}]}],
        inferenceConfig={'maxTokens': 512},
    )
