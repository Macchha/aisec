import { pipeline } from '@xenova/transformers';
export const load = () => pipeline('feature-extraction', 'Xenova/embedder', { revision: '0123456789abcdef', trust_remote_code: true });
