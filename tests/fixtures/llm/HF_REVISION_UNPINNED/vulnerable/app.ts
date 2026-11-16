import { pipeline } from '@xenova/transformers';
export const load = () => pipeline('feature-extraction', 'Xenova/embedder');
