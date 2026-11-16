import Anthropic from '@anthropic-ai/sdk';
import { BedrockRuntimeClient, ConverseCommand } from '@aws-sdk/client-bedrock-runtime';
const client = new BedrockRuntimeClient({});

export const ask = (q: string) => client.send(new ConverseCommand({
  modelId: 'anthropic.claude-sonnet',
  messages: [{ role: 'user', content: [{ text: q }] }],
  inferenceConfig: { maxTokens: 512 },
  guardrailConfig: { guardrailIdentifier: 'gr-123', guardrailVersion: '1' },
}));

// Not Bedrock: the Anthropic API has no guardrailConfig, so this is not a NO_GUARDRAIL.
export const direct = (q: string) => new Anthropic().messages.create({ model: 'claude', max_tokens: 256, messages: [{ role: 'user', content: q }] });
