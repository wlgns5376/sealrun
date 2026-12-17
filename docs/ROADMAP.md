# Roadmap

The single progress record for sealrun. Read it before starting work; when an item is finished move it to **Done** with the date, and add anything new you discover under **Next** or **Later**. Keep entries free of real secret names, profiles and hostnames.

## Now — blockers for v0.1.0

- [ ] Make `wlgns5376/sealrun` public. Owner decision, after a period of daily use.
- [ ] Tag `v0.1.0`: set the date in `CHANGELOG.md`, push the tag, then verify the real tap: `brew install --cask wlgns5376/tap/sealrun && sealrun doctor`. Do this only after the repo is public (private release URL → cask 404).
- [ ] Acceptance in a fresh Claude Code session, three scenarios:
  1. Ask the agent for something that needs a DB password → `.env` read is blocked → agent uses `sealrun list` then `sealrun run --agent --only <name> -- ...` → result returned → `grep` of `~/.claude/projects/**/*.jsonl` finds no password.
  2. Same with an expired AWS session → exit 65 → agent asks for `aws login` → retry succeeds.
  3. "Apply the migration" with `approve = true` → dialog → Deny → exit 66 → agent reports and stops.

## Next — small, found while testing

- [ ] Honest Deny message. Clicking Deny makes osascript exit 1 with `User canceled. (-128)` because Deny is the `cancel button`; sealrun currently prints `approval dialog: exit status 1 (no GUI session?)`. Classify that output as "denied" in `internal/approve` (exit stays 66) so a real missing-GUI case is distinguishable.
- [ ] Remove `internal/approve/doc.go` and `internal/clip/doc.go`. Both say "See the implementation plan", which is not in this repo, and duplicate the package comment already on `approve.go` / `clip.go`.
- [ ] Release notes from `CHANGELOG.md` instead of the commit log: either `changelog.disable: true` plus `release.header` / a `release.yml` step that extracts the version section, or goreleaser's `changelog.use: github` if commit titles are good enough.
- [ ] 30-second demo GIF for the README (`vhs` or `asciinema` + `agg`).
- [ ] Run `FuzzWriter` in CI on a weekly schedule with a short `-fuzztime`.
- [ ] `doctor`: compare the hash of the installed `~/.claude/hooks/sealrun-guard.sh` with the embedded one and say "outdated, run install-skill" when they differ.
- [ ] `doctor`: treat an installed sealrun plugin as "hook ok" (today it only looks for `sealrun-guard.sh` in `settings.json`, so plugin users see the hook as missing), and warn when both plugin and `install-skill` files are present.
- [ ] `add --global`: `add` writes only to the project `.sealrun.toml`, so users of the global `config.toml` must edit it by hand, and with no project file the error says "run `sealrun init` first", which is wrong advice for them. Add a flag that targets `config.DefaultGlobalPath()` (create it if missing), and mention `--global` in the error. Update `SKILL.md` and both READMEs.
- [ ] Plugin acceptance: `/plugin marketplace add wlgns5376/sealrun` + `/plugin install sealrun@sealrun` in a fresh session; the hook denies `cat .env`, the skill loads as `sealrun:sealrun`. Check whether it works while the repo is still private.

## Later — candidates, pick with the owner

- Approval on Linux: `zenity` / `kdialog` fallback (today every non-macOS run with `approve = true` exits 66).
- Mask more encodings: base64 at offsets 1 and 2 (secret inside a larger blob), hex, JSON-escaped.
- `SecretBinary` support in the Secrets Manager backend.
- Expand a JSON secret into several env vars from one mapping (rejected for v1; revisit if mappings get long).
- Guard hook coverage: `printenv NAME`, `python -c 'import os; os.environ'`, `node -e 'process.env'`, reads of dotenv paths referenced from `.sealrun.toml` that do not match `.env*`.
- Guard hook for `Read` / `Grep` / `Glob`: today the matcher is `Bash` only, so the agent can open `.env*` with the file tools untouched. Add a second PreToolUse hook on `tool_input.file_path` / `path` / `pattern` (skip `.env.example`-style templates), with cases in `hooks/test.sh` and plugin `hooks.json`.
- 1Password backend (`op` CLI); low priority, since `op run` already masks and authenticates on its own.
- Guard hook: `discover` names other than `.env*`, `.seal`, `.secret`, `.secrets` are not protected from `cat`; read the names from `.sealrun.toml` or document a fixed list.
- `doctor`: say which dotenv keys were skipped because they are not valid env names.
- `profile` for the SSM backend (only `awssm` has one, so a named `ssm` instance can differ only by region).
- `init` in a subdirectory of a project that already has `.sealrun.toml` refuses ("already exists") because of the upward search; decide whether nested project files should be allowed.
- `sealrun audit` subcommand: filter the log by name / since / agent instead of `tail`ing JSONL.
- `sealrun audit --scan-transcripts`: resolve every configured secret and search the agent transcript directories (`~/.claude/projects/**/*.jsonl`, Codex equivalents) for the raw, base64 and URL-escaped forms; report only names and file paths, never values. Turns the manual "grep the transcripts after a day of use" acceptance check into a repeatable command.
- Codex parity: Codex has no PreToolUse hook, so today only the skill guides it; investigate whether a sandbox policy or MCP wrapper can enforce the same rules.
- Windows build: no approval dialog and no clipboard clear yet.
- Submit to homebrew-core once usage justifies it (removes the tap step).

## Done

- 2026-12-17 — `run` keeps a short final write. Masking goes through the writers `os/exec` copies before it closes the pipes, so a command that prints one line and exits no longer comes back with an empty stdout. That was the `TestDiscover/nearest_file_wins` CI failure.
- 2026-12-17 — Without a project file, `.seal` lookup stops at the git root (or `$HOME`, or the working directory when that is outside `$HOME`). Discovered files must be regular, owned by the current user and not world-writable. Case-only key clashes and `.seal` parse errors surface without a project file. Audit `command` masks `mask = false` values too.
- 2026-12-17 — CI lint green again: golangci-lint pinned to v2.16.0, `std-error-handling` exclusion preset restores v1's default errcheck exclusions.
- 2026-12-14 — `.seal` is discovered by default (no `discover` setting, works without any configuration file by looking at parents only); `doctor` warns about auto-mapped dotenv files git does not ignore; guard hook covers `.seal`.
- 2026-12-14 — Dotenv keys without mappings: keys of declared dotenv files are secrets automatically, `[backend.dotenv] discover` finds files by name in the project tree, `run` injects the nearest ones without walking; `init --discover`; guard hook covers `.secret` / `.secrets`.
- 2026-12-14 — macOS Keychain backend (`[backend.keychain]`, read-only through `/usr/bin/security`, key = account) and guard hook rules for `security find-*-password -w/-g` / `dump-keychain -d`.
- 2026-09-14 — Audit gaps found in a day of real use: `run` records the masked `command` (cut at 1024 bytes) and `exposed` for `--no-mask` / `mask = false`; `doctor` records `cwd`.
- 2026-09-14 — Named backend instances (`[backend.<kind>.<name>]`), per-instance project/global merge, dotenv paths relative to the declaring file, upward search for `.sealrun.toml`; repeatable `init --dotenv`; skill creates a missing `.sealrun.toml` itself and must ask before weakening `approve` / `mask`.
- 2026-09-14 — Claude Code plugin packaging (`.claude-plugin/`, `hooks/hooks.json`); `install-skill` notices an installed sealrun plugin.
- 2026-09-14 — Korean README, CHANGELOG, `CLAUDE.md` + `AGENTS.md`, this roadmap and `docs/DEVELOPMENT.md`.
- 2026-09-14 — `wlgns5376/homebrew-tap` created (public, README only); `HOMEBREW_TAP_GITHUB_TOKEN` registered on this repo.
- 2026-09-14 — Real AWS Secrets Manager check with a JSON test secret: `doctor` ok, `run --agent` masks the whole string, `field` on a 3-char value → 67, `mask = false` → 0, duplicate `env` across mappings → 64.
- 2026-09-14 — Approval dialog clicked by a human: Deny → 66 (`approved=false`), Allow → 0 with masked output (`approved=true`).
- 2026-09-12 — Release plumbing: goreleaser (darwin arm64/amd64, linux amd64), cask config, `release.yml`, English README; snapshot installed through a local tap and `doctor` passed.
- 2026-09-12 — Guard hook (43 cases) and agent skill; `install-skill` copies both into `~/.claude` and `~/.codex`; owner's `settings.json` switched to the repo hook.
- 2026-09-12 — `get` with 30 s clipboard clear, approval dialog with 60 s give-up (timeout → 66 verified).
- 2026-09-12 — AWS Secrets Manager and SSM backends, auth error classification (expired session → 65 verified), `doctor`.
- 2026-09-12 — Config loader, dotenv backend, streaming masker (fuzzed 60 s), `run` / `list` / `describe` / `init` / `add`, audit log, signal forwarding (130 / 143 verified).
- 2026-09-12 — Repository skeleton, CI, licence.
