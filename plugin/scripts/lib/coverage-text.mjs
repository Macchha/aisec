// Plain-text OWASP LLM Top 10 table. Every row short of checked says why, so a gap never reads as clean.
export function renderCoverage(coverage) {
  const lines = ['OWASP LLM Top 10 coverage'];
  for (const c of coverage) {
    lines.push(`  ${c.id}  ${c.name.padEnd(34)} ${c.status.padEnd(13)} (${c.findings})`);
    if (c.status !== 'checked' && c.why) lines.push(`      ${c.why}`);
  }
  return lines.join('\n');
}
