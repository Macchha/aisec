import boto3
client = boto3.client('bedrock-runtime')

params = {'modelId': 'anthropic.claude-sonnet', 'inferenceConfig': {'maxTokens': 512}}

def ask(q):
    return client.converse(
        modelId='anthropic.claude-sonnet',
        messages=[{'role': 'user', 'content': [{'text': q}]}],
        inferenceConfig={'maxTokens': 512},
    )

def ask2(q):
    return client.converse(**params)
