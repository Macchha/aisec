from transformers import AutoModel
model = AutoModel.from_pretrained('org/embedder', revision='0123456789abcdef0123456789abcdef01234567')
# A local checkout has no remote revision to pin.
local = AutoModel.from_pretrained('./models/embedder')
