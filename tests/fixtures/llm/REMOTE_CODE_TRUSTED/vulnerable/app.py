from transformers import AutoModel
model = AutoModel.from_pretrained('org/embedder', revision='0123456789abcdef', trust_remote_code=True)
