# Container rules (CONTAINER_PRIVILEGED … CONTAINER_UNPINNED)

These four rules are implemented deterministically in `scripts/lib/containers.mjs`
and run only under `aisec inventory`, never in a project review. They read
`docker inspect` output for **running** containers whose name or image marks them
as an agent or MCP server: the `mcp/` Docker Hub namespace, names containing
`mcp`, `claude`, `codex`, `gemini`, `aider`, `goose`, `opencode` or `ollama`, and
VS Code devcontainers (`vsc-*`). Other containers are listed in the inventory but
not judged.

A host's `ps` cannot see processes inside a Docker VM, so without this layer an
MCP server run through Docker (including Docker's MCP Toolkit) is invisible to
the inventory. The inventory still does not look *inside* containers, and says
so in `skipped[]` on every run that finds any.

## CONTAINER_PRIVILEGED — Agent or MCP container runs --privileged

**What it is** (HIGH): `HostConfig.Privileged` is true.

**Why it matters**: A privileged container gets every capability and every
device, which makes it root on the Docker host. An MCP server is driven by model
output. Prompt injection into a privileged container is host compromise.

**Vulnerable example**:

```sh
docker run --privileged -i mcp/filesystem /data
```

**Safe example**:

```sh
docker run --cap-drop ALL --read-only -i mcp/filesystem@sha256:… /data
```

**Detection**: Exact boolean read of `HostConfig.Privileged` from `docker inspect`.

**False positives**: None in the boolean itself. A container that truly needs a
device (for example GPU access for a local model) should use `--device` or
`--gpus` instead of `--privileged`, so the finding stands.

## CONTAINER_DOCKER_SOCK — Docker socket mounted into an agent or MCP container

**What it is** (HIGH): A bind mount whose source ends in `docker.sock`.

**Why it matters**: Whoever controls the Docker socket can start a privileged
container that mounts `/`. Giving the socket to an agent hands it the host, and
prompt injection or a malicious tool description gets the same.

**Vulnerable example**:

```sh
docker run -v /var/run/docker.sock:/var/run/docker.sock -i mcp/docker
```

**Safe example**:

```sh
docker run -e DOCKER_HOST=tcp://socket-proxy:2375 -i mcp/docker@sha256:…
# socket-proxy allows only GET /containers/json
```

**Detection**: Any `Mounts[]` entry of type `bind` whose `Source` matches
`(^|/)docker.sock$`, whether read-only or read-write. Read-only does not help:
the API runs over the socket in both directions.

**False positives**: A Docker-management MCP server needs some API access by
design. The finding still stands, and the fix is a filtering socket proxy, not
an exception.

## CONTAINER_BROAD_MOUNT — Host root or home directory bind-mounted

**What it is** (HIGH): A bind mount whose source, after stripping trailing
slashes, is `/`, the user's home directory, or any parent of it (`/Users`,
`/home`).

**Why it matters**: This is the container form of `FS_BROAD`. A container gives
no isolation for paths it has been handed. With `~` mounted, SSH keys, cloud
credentials and browser profiles are readable by whatever the model tells the
server to read.

**Vulnerable example**:

```sh
docker run -v "$HOME":/data -i mcp/filesystem /data
```

**Safe example**:

```sh
docker run -v "$HOME/projects/thisapp":/data:ro -i mcp/filesystem@sha256:… /data
```

**Detection**: Normalised path comparison against the scanning user's home
directory, not string matching, so `/Users/me/` and `/Users` both match. The
message records whether the mount is read-write or read-only.

**False positives**: A read-only broad mount still discloses data, so the rule
fires. A subdirectory of home (`~/projects/app`) is narrow and does not fire.
Mounts of *another* user's home are not recognised (a known gap).

## CONTAINER_UNPINNED — Agent or MCP image not pinned

**What it is** (MED): `Config.Image` has no `@sha256:` digest and either no tag
or the tag `latest`.

**Why it matters**: This is the container form of `VERSION_UNPINNED`. A mutable
tag runs whatever was pushed last, so a compromised publisher account or a
tag repoint changes the code on the next `docker run`, with no diff to review.

**Vulnerable example**:

```sh
docker run -i mcp/github
```

**Safe example**:

```sh
docker run -i mcp/github@sha256:4f1c…
```

**Detection**: Reads the image reference the container was started with. A
digest anywhere in it passes. Otherwise the tag after the last `:` in the final
path segment is checked, so registry ports (`host:5000/img`) are not mistaken
for tags.

**False positives**: A specific version tag (`mcp/github:1.2.0`) does not fire,
although tags are mutable too. That is a deliberate leniency, matching how
`VERSION_UNPINNED` treats exact versions. Note that a container started from a
digest may show the digest only in `.Image`, not in `Config.Image`; in that
case the rule can fire wrongly. Verify with `docker inspect --format
'{{.Image}}' <name>`.
