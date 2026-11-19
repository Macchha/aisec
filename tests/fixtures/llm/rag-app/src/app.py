import boto3
from opensearchpy import OpenSearch
from transformers import AutoModel

client = boto3.client('bedrock-runtime')
embedder = AutoModel.from_pretrained('org/embedder', trust_remote_code=True)
search = OpenSearch(hosts=['https://vectors.internal:9200'], verify_certs=False)


def ask(q):
    return client.converse(
        modelId='anthropic.claude-sonnet',
        messages=[{'role': 'user', 'content': [{'text': q}]}],
    )
