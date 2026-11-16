from transformers import AutoModel
# trust_remote_code=True would run the repo's Python; we do not.
model = AutoModel.from_pretrained('org/embedder', revision='0123456789abcdef', trust_remote_code=False)
