# OWASP LLM Top 10 coverage

`not-assessed` is a printed state, not a gap in the report: aisec says which rows it did not check rather than let them read as clean. Rules marked `(model)` are model-judgment rules and run only under `/aisec-review`.

The CLI reports a lower status when rules did not run: model-judgment rules (APP0NN, MCP0NN) run only under `/aisec-review`, so a row designed `checked` can print `partial` or `not-assessed` from `aisec scan`.

<!-- generated:owasp-llm -->
| OWASP | Name | Designed status | Rules |
|---|---|---|---|
| LLM01 | Prompt Injection | not-assessed | — |
| LLM02 | Sensitive Information Disclosure | partial | SECRET_INLINE, PROMPT_SECRET, APP015 (model) |
| LLM03 | Supply Chain | checked | VULN_KNOWN, TYPOSQUAT, VERSION_UNPINNED, HF_REVISION_UNPINNED, REMOTE_CODE_TRUSTED |
| LLM04 | Data and Model Poisoning | not-assessed | — |
| LLM05 | Improper Output Handling | checked | APP010 (model), APP011 (model), APP012 (model), APP013 (model), APP014 (model) |
| LLM06 | Excessive Agency | partial | EXEC_SERVER, IAM_WILDCARD, ACTION_NO_CONFIRM |
| LLM07 | System Prompt Leakage | partial | PROMPT_SECRET, APP017 (model) |
| LLM08 | Vector and Embedding Weaknesses | checked | TLS_VERIFY_OFF, OPENSEARCH_PUBLIC, OPENSEARCH_NO_FGAC, OPENSEARCH_NO_ENCRYPTION, APP016 (model) |
| LLM09 | Misinformation | not-assessed | — |
| LLM10 | Unbounded Consumption | partial | NO_MAX_TOKENS, NO_GUARDRAIL, APP018 (model) |
<!-- /generated:owasp-llm -->

## Do this instead

### LLM01 Prompt Injection

- Run promptfoo's red-team `owasp:llm` preset against the application endpoint.
- Run garak or PyRIT probes against the same endpoint.
- Enable the Bedrock Guardrails prompt-attack filter, and enforce it account-wide with the IAM condition key `bedrock:GuardrailIdentifier`.

### LLM04 Data and Model Poisoning

- Inventory every ingestion path into the vector store and S3.
- Test that a low-privilege user cannot write a document that later surfaces in answers.

### LLM09 Misinformation

- Keep a golden Q&A set and run Bedrock RAG evaluation in CI (correctness, completeness, faithfulness, citation precision, citation coverage).
- Turn on the Guardrails contextual grounding check.

## Partially covered rows

- LLM02: PII leaking through model answers is runtime behaviour; test it with real queries.
- LLM06: whether a tool should exist at all is a design review.
- LLM07: whether the system prompt can be extracted is runtime; aisec checks only what would hurt if it leaked.
- LLM10: API-level throttling and quotas live in the gateway, not the repo; review them there.
