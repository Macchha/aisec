import { pipeline } from '@xenova/transformers';
// trust_remote_code: true would run the repo's code; we do not.
export const load = () => pipeline('feature-extraction', 'Xenova/embedder', { revision: '0123456789abcdef' });
