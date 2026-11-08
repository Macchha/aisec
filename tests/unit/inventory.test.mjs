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

// Tests never touch the real Docker daemon.
const noDocker = () => { throw Object.assign(new Error('spawn docker ENOENT'), { code: 'ENOENT' }); };
const inv = (o) => inventory({ docker: noDocker, ...o });

const procs = [
  { pid: 10, cmd: 'node /usr/local/bin/npx some-gh-mcp@1.0.0' },
  { pid: 11, cmd: '/opt/homebrew/bin/claude --resume' },
  { pid: 12, cmd: 'grep claude-ish' },
];

describe('inventory', () => {
  it('finds servers across clients, user and project scope', () => {
    const r = inv({ home, procs });
    const names = r.clients.flatMap(c => c.servers.map(s => `${c.client}:${s.name}`));
    expect(names).toEqual(expect.arrayContaining(['Cursor:fs', 'Claude Code:gh', 'Claude Code (project):remote']));
  });

  it('marks running servers and lists agent processes by executable only', () => {
    const r = inv({ home, procs });
    const gh = r.clients.flatMap(c => c.servers).find(s => s.name === 'gh');
    expect(gh.running).toEqual([10]);
    expect(r.agents.map(a => a.pid)).toEqual([11]);
  });

  it('applies config rules and never leaks env values', () => {
    const r = inv({ home, procs });
    const ids = r.findings.map(f => f.id);
    expect(ids).toEqual(expect.arrayContaining(['SECRET_INLINE', 'FS_BROAD', 'REMOTE_HTTP']));
    expect(JSON.stringify(r)).not.toContain(SECRET);
    expect(inventoryText(r)).not.toContain(SECRET);
  });

  it('reports unreadable and unsupported configs as skipped, not clean', () => {
    const r = inv({ home, procs });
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
      const r = inv({ home: locked, procs: [] });
      expect(r.skipped.some(s => s.includes('.cursor/mcp.json') && s.includes('EACCES'))).toBe(true);
    } finally { chmodSync(join(locked, '.cursor'), 0o755); }
  });

  it('flags a running container runtime it cannot query as a blind spot', () => {
    const r = inv({ home, procs: [{ pid: 1, cmd: '/Applications/Docker.app/Contents/MacOS/com.docker.backend' }] });
    expect(r.skipped.some(s => s.includes('container runtime running but not queryable (docker CLI not found)'))).toBe(true);
    expect(inv({ home, procs }).skipped.some(s => s.includes('container runtime'))).toBe(false);
  });
});

describe('inventory: containers', () => {
  const containers = [
    { Id: 'a1', Name: '/mcp-github', Config: { Image: 'mcp/github:latest', Env: [`GITHUB_TOKEN=${SECRET}`, 'PATH=/usr/bin'] },
      HostConfig: { Privileged: true, NetworkMode: 'bridge' },
      Mounts: [{ Type: 'bind', Source: '/var/run/docker.sock', Destination: '/var/run/docker.sock', RW: true }] },
    { Id: 'b2', Name: '/agent-box', Config: { Image: 'ghcr.io/me/claude-runner@sha256:abc', Env: [] },
      HostConfig: { Privileged: false }, Mounts: [] },
    { Id: 'c3', Name: '/supabase_db', Config: { Image: 'postgres', Env: ['POSTGRES_PASSWORD=Zx9!qLm2#Vb7$Np4&Rt6*Wy8'] },
      HostConfig: { Privileged: true }, Mounts: [] },
  ];
  const fake = (args) => args[0] === 'ps' ? 'a1\nb2\nc3\n' : JSON.stringify(containers);

  it('lists every container and marks agent/MCP ones', () => {
    const r = inv({ home, procs, docker: fake });
    expect(r.containers.map(c => [c.name, c.ai])).toEqual([['mcp-github', true], ['agent-box', true], ['supabase_db', false]]);
  });

  it('applies container rules to agent/MCP containers only', () => {
    const r = inv({ home, procs, docker: fake });
    const at = (file) => r.findings.filter(f => f.file === file).map(f => f.id).sort();
    expect(at('docker:mcp-github')).toEqual(['CONTAINER_DOCKER_SOCK', 'CONTAINER_PRIVILEGED', 'CONTAINER_UNPINNED', 'SECRET_INLINE']);
    expect(at('docker:agent-box')).toEqual([]);   // digest-pinned, nothing else wrong
    expect(at('docker:supabase_db')).toEqual([]); // not an agent: listed, not judged
  });

  it('catches a home-directory or parent bind mount', () => {
    const one = [{ Id: 'd4', Name: '/mcp-fs', Config: { Image: 'mcp/fs:1.0.0', Env: [] }, HostConfig: {},
      Mounts: [{ Type: 'bind', Source: join(home, '..') + '/', Destination: '/data', RW: false }] }];
    const r = inv({ home, procs, docker: (a) => a[0] === 'ps' ? 'd4' : JSON.stringify(one) });
    expect(r.findings.filter(f => f.file === 'docker:mcp-fs').map(f => f.id)).toEqual(['CONTAINER_BROAD_MOUNT']);
  });

  it('never leaks container env values', () => {
    const r = inv({ home, procs, docker: fake });
    expect(JSON.stringify(r)).not.toContain(SECRET);
    expect(JSON.stringify(r)).not.toContain('Zx9!');
    expect(inventoryText(r)).not.toContain(SECRET);
    expect(r.containers[0].envKeys).toEqual(['GITHUB_TOKEN', 'PATH']);
  });

  it('says what it did not look inside', () => {
    const r = inv({ home, procs, docker: fake });
    expect(r.skipped.some(s => s.includes('inside 3 container(s) not inspected — 2 agent/MCP'))).toBe(true);
  });

  it('reports a failed inspect as unchecked containers', () => {
    const r = inv({ home, procs, docker: (a) => { if (a[0] === 'ps') return 'a1'; throw new Error('boom'); } });
    expect(r.skipped.some(s => s.includes('1 running container(s) not checked'))).toBe(true);
  });

  it('says running state is unknown when the process table is unavailable', () => {
    const r = inv({ home, procs: null });
    expect(r.clients[0].servers[0].running).toBeNull();
    expect(r.skipped.some(s => s.includes('process table'))).toBe(true);
  });
});
