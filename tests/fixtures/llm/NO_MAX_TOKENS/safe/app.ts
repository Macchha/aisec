import { BedrockRuntimeClient, ConverseCommand } from '@aws-sdk/client-bedrock-runtime';
const client = new BedrockRuntimeClient({});

export const ask = (q: string) => client.send(new ConverseCommand({
  modelId: 'anthropic.claude-sonnet',
  messages: [{ role: 'user', content: [{ text: q }] }],
  inferenceConfig: { maxTokens: 512 },
}));
