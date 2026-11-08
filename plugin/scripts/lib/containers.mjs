// Container layer of `aisec inventory`. Containers run their processes inside a
// VM the host's `ps` cannot see, so this asks the runtime directly: `docker ps`
// for what is running, `docker inspect` for how it was started. Read-only.
import { execFileSync } from 'node:child_process';
import { finding } from './findings.mjs';
import { scanConfig } from '../scan-config.mjs';

// Containers that are an agent or an MCP server: the Docker Hub `mcp/` namespace,
// anything named for MCP or an agent runtime, and VS Code devcontainers (`vsc-`).
const AI_RE = /(^|[/_.-])(mcp|claude|codex|gemini|aider|goose|opencode|ollama)([/_.:-]|$)|^vsc-/i;

export function dockerCli(args) {
  return execFileSync('docker', args, { encoding: 'utf8', timeout: 10_000, stdio: ['ignore', 'pipe', 'pipe'] });
}

// `/`, the home directory, or any parent of it (`/Users`) hands the container
// the user's whole private filesystem.
function isBroad(src, home) {
  const s = src.replace(/\/+$/, '') || '/';
  return s === '/' || s === home || home.startsWith(`${s}/`);
}

// Mutable unless pinned by digest; a missing tag or `latest` is the worst case.
function isUnpinned(image) {
  if (image.includes('@sha256:')) return false;
  const tag = image.split('/').pop().split(':')[1];
  return !tag || tag === 'latest';
}

export function inspectContainers({ docker = dockerCli, home, runtimeSeen = false }) {
  const out = { containers: [], findings: [], skipped: [] };
  let ids;
  try {
    ids = docker(['ps', '-q', '--no-trunc']).split('\n').map(s => s.trim()).filter(Boolean);
  } catch (err) {
    // No CLI and no runtime process = nothing to check. A runtime we saw running
    // but could not query is a blind spot and must be said out loud.
    if (runtimeSeen) {
      const why = err.code === 'ENOENT' ? 'docker CLI not found' : (String(err.stderr || err.message).trim().split('\n')[0]);
      out.skipped.push(`container runtime running but not queryable (${why}) — agents/MCP servers inside containers are not in this inventory`);
    }
    return out;
  }
  if (ids.length === 0) return out;

  let infos;
  try { infos = JSON.parse(docker(['inspect', ...ids])); }
  catch (err) {
    out.skipped.push(`docker inspect failed (${String(err.message).split('\n')[0]}) — ${ids.length} running container(s) not checked`);
    return out;
  }

  for (const c of infos) {
    const name = String(c.Name ?? '').replace(/^\//, '') || c.Id?.slice(0, 12);
    const image = c.Config?.Image ?? '';
    const ai = AI_RE.test(name) || AI_RE.test(image);
    const env = {};
    for (const kv of c.Config?.Env ?? []) {
      const i = kv.indexOf('=');
      if (i > 0) env[kv.slice(0, i)] = kv.slice(i + 1);
    }
    const mounts = (c.Mounts ?? []).filter(m => m.Type === 'bind').map(m => ({ source: m.Source, target: m.Destination, rw: m.RW !== false }));
    out.containers.push({
      name, image, ai, privileged: !!c.HostConfig?.Privileged,
      network: c.HostConfig?.NetworkMode ?? null,
      // env values never leave this function — names only.
      envKeys: Object.keys(env), mounts,
    });
    if (!ai) continue;

    const file = `docker:${name}`;
    const add = (o) => out.findings.push(finding({ file, ...o }));
    if (c.HostConfig?.Privileged) {
      add({ id: 'CONTAINER_PRIVILEGED', severity: 'HIGH', message: `${name} runs --privileged`,
        hint: 'A privileged container is root on the Docker host. Drop --privileged; add only the capabilities it needs.' });
    }
    for (const m of mounts) {
      if (/(^|\/)docker\.sock$/.test(m.source)) {
        add({ id: 'CONTAINER_DOCKER_SOCK', severity: 'HIGH', message: `${name} mounts the Docker socket (${m.source})`,
          hint: 'Docker socket access = control of every container and the host. Remove the mount, or use a filtered socket proxy.' });
      } else if (isBroad(m.source, home)) {
        add({ id: 'CONTAINER_BROAD_MOUNT', severity: 'HIGH', message: `${name} bind-mounts ${m.source}${m.rw ? ' read-write' : ' read-only'}`,
          hint: 'Mount the project directory only, not / or your home directory.' });
      }
    }
    if (image && isUnpinned(image)) {
      add({ id: 'CONTAINER_UNPINNED', severity: 'MED', message: `${name} runs ${image} without a pinned tag or digest`,
        hint: `Pin by digest (${image.split(':')[0]}@sha256:…) — a mutable tag runs whatever was pushed last.` });
    }
    // Same secret rules as an MCP config env block, values masked.
    const entry = { serverKey: name, kind: 'stdio', command: null, args: [], env, url: null, hasAuthHeader: false, pkg: null };
    out.findings.push(...scanConfig('', file, [entry]).findings);
  }

  const ai = out.containers.filter(c => c.ai).length;
  out.skipped.push(`processes and files inside ${out.containers.length} container(s) not inspected — ${ai} agent/MCP container(s) checked at the config level (image, mounts, privileges, env)`);
  return out;
}
