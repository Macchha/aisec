#!/usr/bin/env node
// Machine-wide inventory: every agent client's MCP config on this machine, the
// servers each one launches, which of them are running right now, and the
// config rules applied to all of it. Read-only: nothing is executed except `ps`.
import { readFileSync, statSync } from 'node:fs';
import { execFileSync } from 'node:child_process';
import { homedir, platform } from 'node:os';
import { join } from 'node:path';
import { isMainModule } from './lib/cli.mjs';
import { emptyReport, sortFindings, finding, mask, redact, printable, lineOfKey } from './lib/findings.mjs';
import { parseMcpConfig, MAX_CONFIG_BYTES } from './lib/mcpparse.mjs';
import { scanConfig } from './scan-config.mjs';
import { inspectContainers, dockerCli } from './lib/containers.mjs';

const MAC = 'Library/Application Support';

// Where each client keeps its MCP servers, and how to pull the server maps out.
// `pick` returns an array of { scope, map } — one config file can hold several.
export const CLIENTS = [
  { client: 'Claude Desktop', paths: [`${MAC}/Claude/claude_desktop_config.json`, '.config/Claude/claude_desktop_config.json', 'AppData/Roaming/Claude/claude_desktop_config.json'], pick: j => [{ scope: 'user', map: j.mcpServers }] },
  { client: 'Claude Code', paths: ['.claude.json'], pick: j => [
    { scope: 'user', map: j.mcpServers },
    ...Object.entries(j.projects ?? {}).map(([p, v]) => ({ scope: p, map: v?.mcpServers })),
  ] },
  { client: 'Cursor', paths: ['.cursor/mcp.json'], pick: j => [{ scope: 'user', map: j.mcpServers }] },
  { client: 'Windsurf', paths: ['.codeium/windsurf/mcp_config.json'], pick: j => [{ scope: 'user', map: j.mcpServers }] },
  { client: 'VS Code', paths: [`${MAC}/Code/User/mcp.json`, '.config/Code/User/mcp.json', 'AppData/Roaming/Code/User/mcp.json'], pick: j => [{ scope: 'user', map: j.servers }] },
  { client: 'Gemini CLI', paths: ['.gemini/settings.json'], pick: j => [{ scope: 'user', map: j.mcpServers }] },
  { client: 'Zed', paths: ['.config/zed/settings.json'], pick: j => [{ scope: 'user', map: j.context_servers }] },
];

// Present on disk, but in a format the inventory cannot read yet. Reported as
// skipped so "not parsed" is never mistaken for "no servers".
const UNSUPPORTED = [
  { client: 'Codex CLI', path: '.codex/config.toml', why: 'TOML config not parsed yet' },
  { client: 'Continue', path: '.continue/config.yaml', why: 'YAML config not parsed yet' },
];

// Agent runtimes recognised in the process table, matched on the executable
// name or a path segment — never on arbitrary substrings of arguments.
export const AGENTS = [
  ['Claude Code', /(^|\/)claude( |$)/], ['Claude Desktop', /Claude\.app\//],
  ['Codex CLI', /(^|\/)codex( |$)/], ['Gemini CLI', /(^|\/)gemini( |$)/],
  ['Cursor', /Cursor\.app\//], ['Windsurf', /Windsurf\.app\//],
  ['Aider', /(^|\/)aider( |$)/], ['Goose', /(^|\/)goose( |$)/],
  ['OpenCode', /(^|\/)opencode( |$)/], ['Ollama', /(^|\/)ollama( |$)/],
];

const MAX_PROJECT_CONFIGS = 200;
const USER_CONFIG_MAX = 64 * 1024 * 1024;

// Only "does not exist" means absent. A sandbox (or chmod) that denies the stat
// must surface as not-checked — otherwise a locked-down run reports zero servers.
let denied = null;
function isFile(p) {
  try { return statSync(p).isFile(); }
  catch (err) {
    if (err.code !== 'ENOENT' && err.code !== 'ENOTDIR') denied?.push(`${p}: cannot check — ${err.code ?? err.message}`);
    return false;
  }
}

export function listProcesses() {
  if (platform() === 'win32') return null;
  const out = execFileSync('ps', ['-axo', 'pid=,command='], { encoding: 'utf8', maxBuffer: 32 * 1024 * 1024 });
  return out.split('\n').map(l => l.trim().match(/^(\d+)\s+(.*)$/)).filter(Boolean)
    .map(([, pid, cmd]) => ({ pid: Number(pid), cmd }));
}

// A configured server counts as running when a process carries its package name,
// or its exact command followed by its first argument.
function runningPids(s, procs) {
  const needle = s.pkg?.name ?? (s.command ? [s.command, s.args[0]].filter(Boolean).join(' ') : null);
  if (!needle || !procs) return [];
  return procs.filter(p => p.cmd.includes(needle)).map(p => p.pid);
}

export function inventory({ home = homedir(), procs = undefined, docker = dockerCli } = {}) {
  const report = { ...emptyReport(), clients: [], agents: [] };
  denied = report.skipped;
  if (procs === undefined) {
    try { procs = listProcesses(); } catch (err) { procs = null; report.skipped.push(`process table: ${err.message}`); }
  }
  if (procs === null) report.skipped.push('process table not read on this platform — "running" state unknown, agents not listed');

  const addFile = (client, file, pick, maxBytes = MAX_CONFIG_BYTES) => {
    let text, json;
    try {
      // A cloned repo's .mcp.json is untrusted input: size-check before reading.
      const size = statSync(file).size;
      if (size > maxBytes) throw new Error(`${size} bytes exceeds the ${maxBytes}-byte limit`);
      text = readFileSync(file, 'utf8'); json = text.trim() ? JSON.parse(text) : {};
    }
    catch (err) { report.skipped.push(`${file}: ${client} config unreadable — ${err.message}`); return null; }
    for (const { scope, map } of pick(json)) {
      if (!map || typeof map !== 'object' || Object.keys(map).length === 0) continue;
      let servers;
      try { servers = parseMcpConfig(JSON.stringify({ mcpServers: map })); }
      catch (err) { report.skipped.push(`${file} (${scope}): ${err.message}`); continue; }
      const r = scanConfig(text, file, servers);
      report.findings.push(...r.findings);
      report.clients.push({
        client, file, scope,
        // env values never leave this function — names only. Args and URLs are
        // redacted: credentials passed on the command line are just as secret.
        servers: servers.map(s => {
          const args = redactArgs(s.args);
          const url = s.url && redact(s.url);
          if (args.some((a, i) => a !== s.args[i]) || url !== s.url) {
            report.findings.push(finding({ id: 'SECRET_INLINE', severity: 'HIGH', file, line: lineOfKey(text, s.serverKey),
              message: `${s.serverKey} passes a credential in its ${url !== s.url ? 'URL' : 'arguments'} (masked in this report)`,
              hint: 'Command lines and URLs are visible to every local process and land in logs. Use an env var from a keychain.' }));
          }
          return {
            name: s.serverKey, kind: s.kind, command: s.command && redact(s.command), args, url,
            package: s.pkg, envKeys: Object.keys(s.env),
            running: procs ? runningPids(s, procs) : null,
          };
        }),
      });
    }
    report.scanned.push(file);
    return json;
  };

  for (const c of CLIENTS) {
    for (const rel of c.paths) {
      const file = join(home, rel);
      if (!isFile(file)) continue;
      const json = addFile(c.client, file, c.pick, USER_CONFIG_MAX); // your own files; ~/.claude.json grows large
      // Claude Code remembers every project it opened; each may carry a .mcp.json.
      if (json && c.client === 'Claude Code') {
        const projects = Object.keys(json.projects ?? {});
        if (projects.length > MAX_PROJECT_CONFIGS) {
          report.skipped.push(`${projects.length - MAX_PROJECT_CONFIGS} Claude Code project(s) beyond the first ${MAX_PROJECT_CONFIGS} not checked for .mcp.json`);
        }
        for (const p of projects.slice(0, MAX_PROJECT_CONFIGS)) {
          const f = join(p, '.mcp.json');
          if (isFile(f)) addFile('Claude Code (project)', f, j => [{ scope: p, map: j.mcpServers }]);
        }
      }
    }
  }
  for (const u of UNSUPPORTED) {
    const file = join(home, u.path);
    if (isFile(file)) report.skipped.push(`${file}: ${u.client} — ${u.why}; its servers are not in this inventory`);
  }

  // Containers run their processes outside this process table, so ask the
  // runtime. A runtime seen in `ps` but not queryable is reported as a blind spot.
  // ponytail: docker CLI only; podman/nerdctl when someone runs MCP there.
  const runtimeSeen = !!procs?.some(p => /Docker\.app\/|(^|\/)(dockerd|containerd|colima|podman|orbstack)( |$)/i.test(p.cmd));
  const ct = inspectContainers({ docker, home, runtimeSeen });
  report.containers = ct.containers;
  report.findings.push(...ct.findings);
  report.skipped.push(...ct.skipped);

  for (const p of procs ?? []) {
    const hit = AGENTS.find(([, re]) => re.test(p.cmd));
    // Other processes' command lines routinely carry --api-key and friends.
    if (hit) report.agents.push({ agent: hit[0], pid: p.pid, cmd: redact(p.cmd).slice(0, 200) });
  }

  denied = null;
  report.findings = sortFindings(report.findings);
  return report;
}

export function inventoryText(r) {
  const lines = ['aisec inventory — this machine', ''];
  const servers = r.clients.reduce((n, c) => n + c.servers.length, 0);
  lines.push(`MCP servers: ${servers} across ${r.clients.length} config scope(s)`);
  for (const c of r.clients) {
    lines.push(`  ${c.client}${c.scope === 'user' ? '' : ` [${c.scope}]`}  ${c.file}`);
    for (const s of c.servers) {
      const what = s.url ?? [s.command, ...s.args].join(' ');
      const run = s.running === null ? '?' : s.running.length ? `RUNNING pid ${s.running.join(',')}` : 'idle';
      lines.push(`    ${s.name.padEnd(20)} ${run.padEnd(16)} ${what.slice(0, 80)}`);
    }
  }
  lines.push('', `Agent processes: ${r.agents.length}`);
  const byAgent = {};
  for (const a of r.agents) (byAgent[a.agent] ??= []).push(a.pid);
  for (const [a, pids] of Object.entries(byAgent)) lines.push(`  ${a.padEnd(16)} ${pids.length} process(es)`);
  const cs = r.containers ?? [];
  const aiCs = cs.filter(c => c.ai);
  lines.push('', `Containers: ${cs.length} running, ${aiCs.length} agent/MCP`);
  for (const c of aiCs) lines.push(`  ${c.name.padEnd(28)} ${c.image}`);
  lines.push('', `Findings: ${r.findings.length}`);
  for (const f of r.findings) {
    lines.push(`  ${f.severity.padEnd(4)} ${f.id.padEnd(16)} ${f.line ? `${f.file}:${f.line}` : f.file}`);
    lines.push(`       ${f.message}`);
  }
  // skipped[] is printed by the gate summary the CLI appends.
  return lines.map(printable).join('\n');
}

// `--token value` arrives as two array items; the flag marks the next one secret.
const SECRET_FLAG = /^--?[\w-]*(?:key|token|secret|passw(?:or)?d|auth|credential)[\w-]*$/i;
export function redactArgs(args) {
  return args.map((a, i) => (i > 0 && SECRET_FLAG.test(args[i - 1]) ? mask(a) : redact(a)));
}

if (isMainModule(import.meta.url)) console.log(JSON.stringify(inventory(), null, 2));
