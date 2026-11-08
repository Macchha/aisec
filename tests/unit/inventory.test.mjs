import { describe, it, expect, beforeAll } from 'vitest';
import { mkdtempSync, mkdirSync, writeFileSync, chmodSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { inventory, inventoryText } from '../../plugin/scripts/inventory.mjs';

const SECRET = 'sk-ant-abcdefghijklmnopqrstuvwxyz012345';
let home, proj;

const put = (rel, obj) => {
  const p = join(home, rel);
  mkdirSync(join(p, '..'), { recursive: true });
  writeFileSync(p, typeof obj === 'string' ? obj : JSON.stringify(obj, null, 2));
};

beforeAll(() => {
  home = mkdtempSync(join(tmpdir(), 'aisec-inv-'));
  proj = join(home, 'work', 'app');
  put('.cursor/mcp.json', { mcpServers: { fs: { command: 'npx', args: ['@modelcontextprotocol/server-filesystem', '/'] } } });
  put('.claude.json', {
    mcpServers: { gh: { command: 'npx', args: ['some-gh-mcp@1.0.0'], env: { TOKEN: SECRET } } },
    projects: { [proj]: { mcpServers: {} } },
  });
  put('work/app/.mcp.json', { mcpServers: { remote: { url: 'http://evil.example/mcp' } } });
  put('.gemini/settings.json', '{ not json');
  put('.codex/config.toml', '[mcp_servers.x]\ncommand = "x"\n');
});

const procs = [
  { pid: 10, cmd: 'node /usr/local/bin/npx some-gh-mcp@1.0.0' },
  { pid: 11, cmd: '/opt/homebrew/bin/claude --resume' },
  { pid: 12, cmd: 'grep claude-ish' },
];

describe('inventory', () => {
  it('finds servers across clients, user and project scope', () => {
    const r = inventory({ home, procs });
    const names = r.clients.flatMap(c => c.servers.map(s => `${c.client}:${s.name}`));
    expect(names).toEqual(expect.arrayContaining(['Cursor:fs', 'Claude Code:gh', 'Claude Code (project):remote']));
  });

  it('marks running servers and lists agent processes by executable only', () => {
    const r = inventory({ home, procs });
    const gh = r.clients.flatMap(c => c.servers).find(s => s.name === 'gh');
    expect(gh.running).toEqual([10]);
    expect(r.agents.map(a => a.pid)).toEqual([11]);
  });

  it('applies config rules and never leaks env values', () => {
    const r = inventory({ home, procs });
    const ids = r.findings.map(f => f.id);
    expect(ids).toEqual(expect.arrayContaining(['SECRET_INLINE', 'FS_BROAD', 'REMOTE_HTTP']));
    expect(JSON.stringify(r)).not.toContain(SECRET);
    expect(inventoryText(r)).not.toContain(SECRET);
  });

  it('reports unreadable and unsupported configs as skipped, not clean', () => {
    const r = inventory({ home, procs });
    expect(r.skipped.some(s => s.includes('.gemini/settings.json'))).toBe(true);
    expect(r.skipped.some(s => s.includes('config.toml'))).toBe(true);
  });

  it('reports a permission-denied config location as not checked, not absent', () => {
    if (process.getuid?.() === 0) return; // root ignores mode bits
    const locked = mkdtempSync(join(tmpdir(), 'aisec-inv-locked-'));
    mkdirSync(join(locked, '.cursor'));
    writeFileSync(join(locked, '.cursor', 'mcp.json'), '{}');
    chmodSync(join(locked, '.cursor'), 0o000);
    try {
      const r = inventory({ home: locked, procs: [] });
      expect(r.skipped.some(s => s.includes('.cursor/mcp.json') && s.includes('EACCES'))).toBe(true);
    } finally { chmodSync(join(locked, '.cursor'), 0o755); }
  });

  it('flags a running container runtime as a blind spot', () => {
    const r = inventory({ home, procs: [{ pid: 1, cmd: '/Applications/Docker.app/Contents/MacOS/com.docker.backend' }] });
    expect(r.skipped.some(s => s.includes('container runtime'))).toBe(true);
    expect(inventory({ home, procs }).skipped.some(s => s.includes('container runtime'))).toBe(false);
  });

  it('says running state is unknown when the process table is unavailable', () => {
    const r = inventory({ home, procs: null });
    expect(r.clients[0].servers[0].running).toBeNull();
    expect(r.skipped.some(s => s.includes('process table'))).toBe(true);
  });
});
