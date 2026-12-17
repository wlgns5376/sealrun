# sealrun

[한국어](README.ko.md)

Run commands with secrets injected as environment variables — without the caller (you, or an AI agent) ever seeing the values.

sealrun does **not** add another vault. It reads from what you already use (AWS Secrets Manager, SSM Parameter Store, macOS Keychain, dotenv files), injects the values into a child process, and masks them in the child's output.

```sh
$ sealrun run --agent --only db/password -- sh -c 'echo "pw=$MYSQL_PWD"'
pw=[sealrun:db/password]
```

Built for coding agents (Claude Code, Codex) that need to *use* a credential — connect to a DB, call an API, run a migration — but must never have the value land in their context window or session log.

> Status: v0.1.0, macOS first. Linux (amd64) builds work but have no approval dialog. Protection is **best-effort** — see [Threat model](#threat-model).

## Install

```sh
brew install --cask wlgns5376/tap/sealrun
```

Or download a binary from [Releases](https://github.com/wlgns5376/sealrun/releases), or `go install github.com/wlgns5376/sealrun/cmd/sealrun@latest`.

## Quick start

```sh
cd your-project
sealrun init              # writes .sealrun.toml
printf 'DB_PASSWORD=...\n' > .seal && echo .seal >> .gitignore
                          # every key of a .seal file, in any project directory, is a secret
                          # (an existing file instead: sealrun init --dotenv .env)
sealrun list              # names, backends, env vars — never values
sealrun doctor            # config, backend access, hook installation
sealrun run --only db/password -- mysql -h "$DB_HOST" -u app -e 'select 1'
```

For agents, install the skill and the guard hook once. Use **one** of the two ways for Claude Code; with both, the skill and hook run twice.

**Claude Code plugin** (registers the hook for you):

```
/plugin marketplace add wlgns5376/sealrun
/plugin install sealrun@sealrun
```

The plugin ships only the skill and hook; install the binary as above. Update with `/plugin marketplace update sealrun`.

**`install-skill`** (also the way to get the skill into Codex):

```sh
sealrun install-skill     # copies SKILL.md to ~/.claude/skills and ~/.codex/skills, hook to ~/.claude/hooks
```

It prints a notice when the sealrun plugin is already installed. Otherwise add the hook to `~/.claude/settings.json` (the command prints the snippet):

```json
{
  "hooks": {
    "PreToolUse": [
      { "matcher": "Bash",
        "hooks": [{ "type": "command", "command": "~/.claude/hooks/sealrun-guard.sh" }] }
    ]
  }
}
```

## Configuration

`.sealrun.toml` in the project root (commit it — it contains mappings, not values). sealrun uses the nearest one in the working directory or a parent, so it works from subdirectories. Names missing there fall back to `~/.config/sealrun/config.toml` with the same schema.

```toml
version = 1

[backend.awssm]
region = "ap-northeast-2"
profile = "login"            # optional; default credential chain otherwise

[backend.ssm]
region = "ap-northeast-2"

[backend.dotenv]
path = ".env"

[backend.keychain]
service = "sealrun"          # optional; this is the default

[backend.awssm.prod]         # named instance, used as backend = "awssm.prod"
region = "ap-northeast-2"
profile = "prod"

[backend.dotenv."tests/secrets"]
path = "tests/secrets.env"   # relative to the file that declares it

[secrets."db/password"]
backend = "awssm.prod"
key = "prod/user-api/db"
field = "password"           # key inside a JSON secret; omit for the whole string
env = "MYSQL_PWD"            # default: name upper-cased, "/" → "_"

[secrets."db/migrate"]
backend = "awssm"
key = "prod/user-api/db-admin"
field = "password"
env = "FLYWAY_PASSWORD"
approve = true               # macOS dialog before every injection

[secrets."slack/webhook"]
backend = "dotenv"
key = "SLACK_WEBHOOK_URL"

[secrets."github/token"]
backend = "keychain"
key = "github-token"         # account name of the Keychain item

[secrets."feature/flag"]
backend = "ssm"
key = "/dev/flags/x"
mask = false                 # values shorter than 8 chars need this, or run fails with 67
```

Names match `[a-z0-9_-]+(/[a-z0-9_-]+)*`.

Backends: `[backend.<kind>]` is the default instance (`backend = "<kind>"`), `[backend.<kind>.<name>]` a named one (`backend = "<kind>.<name>"`), so one project can use several dotenv files or AWS profiles. Instance names follow the secret name pattern and cannot be a setting of that kind (`region`, `profile`, `path`, `discover`, `service`). Project and global files merge per instance; the project wins on the same ID. A relative dotenv `path` is resolved against the directory of the file that declares it; an undeclared default dotenv backend uses `.env` next to the file that defines the secret.

Keychain (macOS only): a secret is a generic password item whose service is the backend's `service` (default `sealrun`) and whose account is the secret's `key`. sealrun only reads it, through `/usr/bin/security`; store the value yourself with `security add-generic-password -s sealrun -a github-token -w`, which prompts for it. `field` is not supported.

### Dotenv files need no mappings

Every key of a dotenv file sealrun knows about is a secret, with no `[secrets]` entry; adding a key to the file is enough. The environment variable is the key itself and the name is the key in lower case. Because every key is injected and masked, **keep only secrets in these files** and leave plain settings such as `PORT=3000` in a file sealrun does not read (a value shorter than 8 characters stops the run with 67, like any other secret).

**A file named `.seal` is known without any setting.** Create it, put `KEY=value` lines in it and add `.seal` to `.gitignore`; `doctor` prints a `WARN` line for every auto-mapped file git does not ignore. Other files are named in the configuration:

```toml
[backend.dotenv]
path = ".env"                  # one file; names are db_password, api_token, ...
discover = [".secret"]         # look for this file name instead of .seal ([] turns the search off)

[backend.dotenv.ci]
path = "ci/secrets.env"        # names are prefixed with the instance: ci/token
```

`discover` takes file names, not paths, and replaces `.seal`. Files are searched below the directory of `.sealrun.toml`, skipping hidden directories, `node_modules` and `vendor`. A key of `apps/api/.seal` is named `apps/api/<key>`; a key of the file next to `.sealrun.toml` has no prefix.

Without a `.sealrun.toml` there is no project tree: sealrun reads the `.seal` files of the working directory and its parents up to the nearest directory that contains `.git`, or up to `$HOME` when there is no git root, and only the working directory when that directory is outside `$HOME`. The nearest file wins a name, there is no prefix, and nothing is searched downwards. A discovered file is rejected when it is not a regular file, is not owned by the current user, or is world-writable. That is enough to use sealrun with no configuration file at all.

`run` without `--only` injects, in this order of precedence: explicit `[secrets]` entries, discovered files in the working directory and its parents up to the project root (the nearest file wins a variable), then the files declared with `path`. Discovered files in other directories are not injected; name them, e.g. `--only apps/api/db_password`. `run` never walks the tree for this; only `list`, `doctor` and a name that is found nowhere nearer do.

Write a `[secrets]` entry only to change something: another env name, `approve = true`, `mask = false`. It replaces the automatic one when it has the same name or reads the same file and key. Keys that are not valid variable names are skipped. Without `path`, the default dotenv backend (`.env`, used by explicit entries) is not mapped automatically.

## Commands

| command | does | exposes value? |
|---|---|---|
| `init [--dotenv f]... [--discover name]...` | create `.sealrun.toml`. Each `f` is declared as a dotenv backend named after its path (`.env` → `dotenv`, `tests/secrets.env` → `dotenv.tests/secrets`); each `name` goes into `discover` (replacing `.seal`). No per-key mapping is written | no |
| `list` | names, backend, env var, approve/mask flags; `auto` in SOURCE marks a dotenv key without a mapping | no |
| `describe <name>` | backend, key, field, value length and shape, last use | no (length/shape only) |
| `run [flags] -- cmd args...` | resolve → inject → exec → mask stdout/stderr | child process only |
| `get <name>` | copy to clipboard, cleared after 30 s (`--stdout` prints and is audited as exposed) | yes — for humans |
| `add <name> --backend b --key k [--field f] [--env E] [--approve]` | append a mapping; never writes a value | no |
| `doctor` | config parse, backend auth, per-secret resolution, hook installed | no |
| `install-skill` | copy agent skill + guard hook into `~/.claude` and `~/.codex` | no |

`run` flags:

| flag | meaning |
|---|---|
| `--only a,b` | inject only these names (default: see "Dotenv files need no mappings"; warned when combined with `--agent`) |
| `--env-file f` | lines `KEY=sealrun://name` are resolved; plain `KEY=val` lines pass through |
| `--agent` | force masking, audit `agent=true`, label the approval dialog. The skill always sets this |
| `--no-mask` | disable masking (interactive programs). Incompatible with `--agent` |

The command is exec'd directly, no shell. Use `-- sh -c '...'` when you need pipes or expansion, and keep the secret variable inside the quotes so it expands in the child.

### Exit codes

| code | meaning |
|---|---|
| 0 / N | child's own exit status (signal death → 128+n) |
| 64 | config error — file missing, unknown name, parse failure |
| 65 | AWS credentials missing or expired — run `aws login` and retry |
| 66 | approval denied, timed out (60 s), or no GUI session |
| 67 | value shorter than 8 chars and `mask` not set to `false` |
| 127 | command not found |

64–67 overlap with `sysexits.h`; documented, not changed.

## Masking

Child stdout and stderr go through a pipe and are rewritten as a stream. For every secret three patterns are replaced with `[sealrun:<name>]`: the raw value, its `base64` (standard encoding) and its `url.QueryEscape` form. Longer secrets are matched first so a short secret that is a substring of a longer one does not break it. Matches across write boundaries are handled by holding back `max(len(pattern))-1` bytes.

## Approval

`approve = true` shows a macOS dialog (`osascript`) before the secret is injected: **Allow** / **Deny**, default Deny, gives up after 60 s. Several approve-secrets in one `run` share a single dialog. Deny, timeout, Esc, a failed dialog or no GUI session (ssh, tmux without a window server) all mean exit 66 — failure never turns into approval. Other OSes: exit 66.

## Audit log

`~/.local/state/sealrun/audit.jsonl` (mode 0600), one event per line, never a value:

```json
{"ts":"2026-09-12T10:00:00+09:00","cmd":"run","names":["db/password"],"exec":"mysql","command":"mysql -e select 1","agent":true,"approved":null,"exposed":false,"exit":0,"cwd":"/Users/me/project"}
{"ts":"2026-09-12T10:01:00+09:00","cmd":"get","names":["db/password"],"exposed":true,"agent":false}
```

- `command`: the full command line with every resolved secret value replaced by `[sealrun:<name>]`, including values with `mask = false` (output masking is unchanged), cut at 1024 bytes. Empty when the run failed before all secrets resolved.
- `exposed`: `get --stdout`, or a `run` whose output was not masked for at least one secret (`--no-mask` or `mask = false`).
- `cwd` is recorded for `run`, `get` and `doctor`.

`describe` reads it to show "last used".

## Guard hook

`hooks/sealrun-guard.sh` is a Claude Code `PreToolUse` hook for `Bash`. It blocks, with a message pointing at `sealrun run --agent --only <name>` / `sealrun list|describe`:

- `cat|head|tail|less|grep|sed|awk|...` on `.env*`, `.envrc`, `.seal`, `.secret` and `.secrets` files, including input redirection with no space (`cat<.env`, `head<.env`, `<.seal`). A `discover` name of your own is not covered
- `aws secretsmanager get-secret-value` / `batch-get-secret-value`
- `aws ssm get-parameter(s) --with-decryption`
- bare `env`, `printenv`, `export -p`
- `security find-generic-password` / `find-internet-password` with `-w` or `-g`, and `security dump-keychain -d`, including those flags quoted (`"-w"`, `'-w'`, `"-d"`)
- `sealrun get`, `sealrun run --no-mask`, and `sealrun run` without `--agent`

The hook always exits 0 and returns a deny decision; it is not a sandbox. `hooks/test.sh` holds the case table.

## Threat model

**Blocks**

- secret values entering the agent's context window
- values landing in session transcripts (`~/.claude/projects/**/*.jsonl` etc.)
- values being forwarded to a second model (Gemini, Codex) as part of a prompt
- accidental exposure on stdout/stderr of the executed command

**Does not block**

- the child process writing the value to a file and a later command reading it back
- the agent approving its own dialog via `osascript`
- an agent that has another path to the backend (raw AWS credentials, a readable `.env` outside the hook's patterns)
- hex, JSON-escaped, or otherwise re-encoded output of the value
- a secret sitting in the middle of a larger base64 blob (alignment shifts the encoding; only offset 0 is matched)
- values shorter than 8 characters (refused unless `mask = false`)

sealrun narrows the accidental paths. It does not defend against an agent that is actively trying to exfiltrate, and it is not a replacement for scoped credentials and short-lived sessions. Discovery limits, the guard hook's boundary, and how to report a vulnerability are in [SECURITY.md](SECURITY.md).

## How it compares

| | sealrun | `direnv` / dotenv loaders | `aws-vault`, `1password-cli` (`op run`) | `doppler run`, `infisical run` |
|---|---|---|---|---|
| needs its own vault / service | no | no | 1Password / keychain | yes (SaaS) |
| reads AWS SM / SSM directly | yes | no | aws-vault: credentials only | via integration |
| masks values in child output | yes | no | `op run` masks stdout | doppler: no, infisical: no |
| per-secret human approval | yes (macOS) | no | 1Password biometric prompt | no |
| agent-side hook + skill | yes | no | no | no |
| audit log without values | yes | no | 1Password events | server-side |
| writes / rotates secrets | no | n/a | yes | yes |

`op run` is the closest in spirit. sealrun exists for teams already on AWS who do not want a second secret store, and it adds the agent-side guard hook, `--agent` audit tagging and the approval gate.

## Development

```sh
go build ./... && go test -race ./... && bash hooks/test.sh
goreleaser release --snapshot --clean      # local build of every target + cask file under dist/
```

Releases are cut by pushing a `v*` tag; `.github/workflows/release.yml` runs GoReleaser and updates the cask in `wlgns5376/homebrew-tap`. See [CHANGELOG.md](CHANGELOG.md) for the release history and [docs/DEVELOPMENT.md](docs/DEVELOPMENT.md) for layout, testing patterns and the release procedure.

## License

Apache-2.0
