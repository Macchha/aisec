import { describe, it, expect } from 'vitest';
import { classifySecret } from '../../plugin/scripts/lib/secrets.mjs';

describe('classifySecret', () => {
  it('classifies a known key pattern as HIGH confidence', () => {
    expect(classifySecret('sk-ant-' + 'a'.repeat(30))).toEqual({ what: 'Anthropic API key', confidence: 'HIGH' });
  });

  it('classifies a long mixed-case string as a MED-confidence high-entropy secret', () => {
    expect(classifySecret('a7Kp2Zq9Lw4Rx8Tn3Vb6Hy1Mc5Jd0Fg')).toEqual({ what: 'high-entropy string', confidence: 'MED' });
  });

  // Hex cannot exceed 4.0 bits per character, so entropy alone never catches it; a pattern must.
  it('does not flag a long lowercase hex string by entropy', () => {
    expect(classifySecret('3f9a1c7e5b2d8f04a6c1e9b3d7f2a5c8')).toBeNull();
  });

  it('ignores an env placeholder reference', () => {
    expect(classifySecret('${API_KEY}')).toBeNull();
  });

  it('ignores a marked placeholder value', () => {
    expect(classifySecret('YOUR_KEY_HERE')).toBeNull();
  });

  it('ignores an empty value', () => {
    expect(classifySecret('')).toBeNull();
  });
});
