# sealrun — agent instructions

sealrun runs a command with secrets injected as environment variables and masks the values in the child's output, so the caller (a person or a coding agent) never sees them. It is **not a vault**: it reads AWS Secrets Manager, SSM Parameter Store, the macOS Keychain and dotenv files that already exist. See `README.md` for behaviour, `docs/DEVELOPMENT.md` for how the code is organised, `docs/ROADMAP.md` for what is left to do.

## Commands

```sh
go build ./... && go test -race ./... && bash hooks/test.sh   # same order as CI
golangci-lint run                                             # .golangci.yml: standard + errcheck govet staticcheck unused misspell
goreleaser release --snapshot --clean                         # local build of every target + cask under dist/
```

Go 1.24. Tests use only the standard library `testing` package. `hooks/test.sh` needs `jq`.

## Invariants — do not break

- A secret value never appears in stdout, stderr, the audit log, an error message, a log line or a test failure message. Tests assert leaks with `strings.Contains(out, "testdata-secret")`; keep doing that.
- Exit codes are the constants in `internal/run/run.go` (64 config, 65 AWS auth, 66 approval, 67 unmaskable, 127 not found). Only `execute()` in `cmd/sealrun/main.go` turns an error into a process exit code.
- Approval failure is never consent (`internal/approve`): no GUI, missing osascript, unexpected output all mean exit 66.
- Masking (`internal/mask`) replaces raw, standard base64 and URL-escaped forms; longer patterns first; the writer holds back `max(len(pattern))-1` bytes across writes.
- `MinMaskableLen = 8` (`internal/config`); shorter values need `mask = false` or exit 67. Auto-mapped dotenv keys follow the same rule: those files hold secrets only.
- `run` without `--only` must not walk the project tree (`Config.Defaults`); only `All` and a `Find` miss may. Without a project file nothing walks at all: `.seal` is looked up from the working directory up to the nearest git root, or `$HOME` if there is no git root, or only the working directory when that is outside `$HOME`. A discovered file must be a regular file owned by the current user and not world-writable.
- AWS clients are created lazily; `list` and `describe` must never load credentials.
- `--no-mask` with `--agent` is a config error (64).
- The clipboard clear helper receives a SHA-256 on stdin, never the value.

## Conventions

- Table tests with `tests := []struct{...}` and `t.Run`.
- Side effects are injected: AWS APIs via `NewWithAPI(fake)` (`internal/backend/awssm/awssm_test.go`), approval/clipboard via function fields on the `app` struct. `newApp()` only wires real implementations; tests build an `app` literal with fakes.
- Command tests start from `fixture()` in `cmd/sealrun/main_test.go`, which copies `testdata/project` into a temp dir.
- A hook case is one `check deny '...'` or `check pass '...'` line in `hooks/test.sh`.
- `hooks/sealrun-guard.sh` and `skills/sealrun/SKILL.md` are embedded by `assets.go` and copied by `install-skill`; changing them changes what users install.

## Keep in sync

- Behaviour change → `README.md` **and** `README.ko.md`, plus `CHANGELOG.md` under `[Unreleased]`.
- Command, flag or exit code change → `skills/sealrun/SKILL.md` as well.
- Hook rule change → `hooks/test.sh` and the "Guard hook" section of both READMEs.

## Work tracking

Read `docs/ROADMAP.md` before starting. When you finish an item, move it to **Done** with the date; when you find new work, add it under **Next** or **Later**. That file is the only progress record for this project.

## Gotchas

- With the sealrun guard hook installed, Claude Code's Bash tool blocks any command whose text mentions `.env` (including heredocs and `grep`). Create test fixtures and config files with the Write/Edit tools, not shell redirects.
- The approval dialog only appears outside the Bash sandbox; use `dangerouslyDisableSandbox` when a human needs to click it.
- Release procedure: `docs/DEVELOPMENT.md#release`. Never tag while the repo is private — the cask URL would 404.
