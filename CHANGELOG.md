# Changelog

All notable changes to this project are documented here.
The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses [Semantic Versioning](https://semver.org/).

## [Unreleased]

### Fixed

- `run` no longer drops a short burst of command output. Masking used to read the child's stdout and stderr from pipes that `Wait` closes when the process exits, so a line written immediately before exit could be discarded and the caller saw an empty stream.

### Added

- `SECURITY.md`: local threat model, `.seal` discovery limits, the guard hook's boundary, and how to report a vulnerability.
- `CLAUDE.md` (agent instructions, `AGENTS.md` symlink for Codex), `docs/DEVELOPMENT.md`, `docs/ROADMAP.md`.
- Claude Code plugin: the repository is also a plugin marketplace (`.claude-plugin/plugin.json`, `.claude-plugin/marketplace.json`, `hooks/hooks.json`), so `/plugin install sealrun@sealrun` installs the skill and registers the guard hook.
- `install-skill` prints a notice when the sealrun plugin is already installed, to avoid running the skill and hook twice.
- Named backend instances: `[backend.<kind>.<name>]` used as `backend = "<kind>.<name>"`, for several dotenv files or AWS profiles in one configuration. Project and global files merge per instance.
- `init --dotenv <file>` (repeatable): declare each file as a dotenv backend named after its path (`tests/secrets.env` → `dotenv.tests/secrets`) and map its keys; a key present in several files is prefixed with the backend name.
- Skill: create `.sealrun.toml` with `sealrun init` when it is missing, treat any configured dotenv file as unreadable, and ask the user before dropping `approve = true` or adding `mask = false`.
- Dotenv keys need no `[secrets]` entry: every key of a dotenv file declared with `path` is a secret (name = key in lower case, prefixed with the instance name; env = the key). An explicit entry with the same name, or for the same file and key, replaces it.
- `[backend.dotenv] discover = [".secret"]`: file names searched in the project tree (hidden directories, `node_modules` and `vendor` skipped). A run without `--only` injects the discovered files of the working directory and its parents, nearest first; files elsewhere are reachable by name (`apps/api/db_password`). `init --discover <name>` writes the setting.
- Files named `.seal` are discovered without any setting; `discover` replaces that name and `discover = []` turns the search off. Without a configuration file, the `.seal` files of the working directory and its parents are used and nothing is searched downwards.
- `doctor` prints `dotenv WARN <file> is not ignored by git` for every auto-mapped dotenv file inside a repository that git does not ignore.
- Guard hook: `.seal`, `.secret` and `.secrets` files are treated like `.env*`.
- macOS Keychain backend: `[backend.keychain]` (`service`, default `sealrun`) reads a generic password item through `/usr/bin/security`; the secret's `key` is the account name. Read-only, `field` is not supported.
- Guard hook: blocks `security find-generic-password` / `find-internet-password` with `-w` or `-g` and `security dump-keychain -d`.
- Audit log: `run` events carry `command`, the command line with values masked and cut at 1024 bytes; `doctor` events carry `cwd`.

### Changed

- Without a project file, `.seal` lookup stops at the nearest git root, or at `$HOME` when there is none, and at the working directory when that is outside `$HOME`. A discovered dotenv file that is not a regular file, is not owned by the current user, or is world-writable is rejected.
- Case-only key clashes (`TOKEN` and `token`) are an error without a project file too, in one file or across the directories that were searched.
- A `.seal` parse error is reported when no configuration file exists, instead of `no configuration file found`.
- Audit `command` replaces every resolved secret value, including secrets with `mask = false`. Output masking is unchanged.
- `init` no longer writes one `[secrets]` entry per dotenv key and no longer reads `.env` by default; pass `--dotenv <file>` or `--discover <name>`. Keys of several `--dotenv` files are told apart by the instance prefix of the name, and their env var stays the key.
- `run --only` with two names that map to the same env var exits 64.
- Audit log: `run` records `exposed: true` when at least one secret's output was not masked (`--no-mask` or `mask = false`).

- `.sealrun.toml` is looked up in the working directory and then its parents, so commands work from subdirectories.
- A relative dotenv `path` is resolved against the directory of the configuration file that declares it, not the working directory.

### Fixed

- Claude Code plugin manifest license is `Apache-2.0`, matching `LICENSE`, the READMEs, and the Homebrew cask.
- Guard hook: `security` password flags still match when quoted (`"-w"`, `'-w'`, `"-g"`, `"-d"`), including when `;|&<>` follows with no space; `.envrc` reads are blocked the same way as `.env`; input redirection with no space (`cat<.env`, `head<.env`, `<.seal`, `<".env"`) is blocked. `add-generic-password -w` and `find-generic-password` without those flags still pass. Command splitting no longer depends on GNU sed. A backslash-newline continuation is joined before matching, as the shell does.

## [0.1.0] - unreleased

First release.

### Added

- `run`: resolve secrets, inject as environment variables, exec the command directly (no shell), forward signals, map the child's exit status. `--only`, `--env-file` (`KEY=sealrun://name`), `--agent`, `--no-mask`.
- Streaming masker for child stdout/stderr: raw value, standard base64 and URL-escaped forms are replaced with `[sealrun:<name>]`; longest pattern first, holds back `max(len)-1` bytes across writes.
- Backends: AWS Secrets Manager (`AWSCURRENT`, optional JSON `field`), SSM Parameter Store (`WithDecryption`, optional JSON `field`), dotenv files.
- `list`, `describe` (length and shape only, plus last use from the audit log), `init` (maps keys of an existing `.env`), `add`, `doctor`.
- `get`: copy to clipboard, cleared after 30 s by a detached helper; `--stdout` is audited as exposed.
- `approve = true`: macOS `osascript` dialog (Allow / Deny, default Deny, 60 s give-up); one dialog per `run`.
- Audit log `~/.local/state/sealrun/audit.jsonl` (0600), never containing a value.
- Exit codes 64 (config), 65 (AWS credentials missing or expired), 66 (approval denied / timed out / no GUI), 67 (value shorter than 8 chars without `mask = false`), 127 (command not found).
- Claude Code guard hook `hooks/sealrun-guard.sh` (blocks `.env` reads, `secretsmanager get-secret-value`, `ssm --with-decryption`, bare `env`/`printenv`, `sealrun get`, `--no-mask`, `run` without `--agent`) with a case table in `hooks/test.sh`.
- Agent skill `skills/sealrun/SKILL.md` and `install-skill`, which copies the skill and hook into `~/.claude` and `~/.codex`.
- GoReleaser config for darwin arm64/amd64 and linux amd64, Homebrew cask in `wlgns5376/homebrew-tap`, release workflow on `v*` tags.
- English and Korean README.

[Unreleased]: https://github.com/wlgns5376/sealrun/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/wlgns5376/sealrun/releases/tag/v0.1.0
