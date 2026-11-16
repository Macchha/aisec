import { readdirSync } from 'node:fs';
import { join, extname } from 'node:path';

export const SKIP_DIR = new Set(['node_modules', '.git', 'dist', 'build', '.venv', '__pycache__', 'coverage']);

/**
 * Yield files under `root` (null `extensions` = all). A directory that cannot be read
 * is recorded in `skipped` and the walk carries on — one EACCES must not end the scan.
 */
export function* walkFiles(root, { extensions = null, skipped = [] } = {}) {
  let entries;
  try { entries = readdirSync(root, { withFileTypes: true }); }
  catch (err) { skipped.push(`${root}: not readable — ${err.message}`); return; }
  for (const entry of entries) {
    if (entry.isDirectory()) {
      if (!SKIP_DIR.has(entry.name)) yield* walkFiles(join(root, entry.name), { extensions, skipped });
    } else if (!extensions || extensions.has(extname(entry.name))) {
      yield join(root, entry.name);
    }
  }
}
