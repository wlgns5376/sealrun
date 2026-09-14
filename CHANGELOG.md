# Changelog

All notable changes to this project are documented here.
The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses [Semantic Versioning](https://semver.org/).

## [Unreleased]

### Added

- `CLAUDE.md` (agent instructions, `AGENTS.md` symlink for Codex), `docs/DEVELOPMENT.md`, `docs/ROADMAP.md`.
- Claude Code plugin: the repository is also a plugin marketplace (`.claude-plugin/plugin.json`, `.claude-plugin/marketplace.json`, `hooks/hooks.json`), so `/plugin install sealrun@sealrun` installs the skill and registers the guard hook.
- `install-skill` prints a notice when the sealrun plugin is already installed, to avoid running the skill and hook twice.
- Named backend instances: `[backend.<kind>.<name>]` used as `backend = "<kind>.<name>"`, for several dotenv files or AWS profiles in one configuration. Project and global files merge per instance.
- `init --dotenv <file>` (repeatable): declare each file as a dotenv backend named after its path (`tests/secrets.env` → `dotenv.tests/secrets`) and map its keys; a key present in several files is prefixed with the backend name.
- Skill: create `.sealrun.toml` with `sealrun init` when it is missing, treat any configured dotenv file as unreadable, and ask the user before dropping `approve = true` or adding `mask = false`.
- Audit log: `run` events carry `command`, the command line with values masked and cut at 1024 bytes; `doctor` events carry `cwd`.

### Changed

- Audit log: `run` records `exposed: true` when at least one secret's output was not masked (`--no-mask` or `mask = false`).

- `.sealrun.toml` is looked up in the working directory and then its parents, so commands work from subdirectories.
- A relative dotenv `path` is resolved against the directory of the configuration file that declares it, not the working directory.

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
