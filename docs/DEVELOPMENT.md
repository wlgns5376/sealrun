# Development guide

How the code is organised, how to change it, and how to ship it. Rules that must not be broken are in [`CLAUDE.md`](../CLAUDE.md); open work is in [`ROADMAP.md`](ROADMAP.md).

## Layout

| path | purpose |
|---|---|
| `cmd/sealrun/main.go` | `main`, `newApp()` composition root, `execute()` error → exit code mapping, `newRootCmd()` registering every subcommand, lazy `backends()` |
| `cmd/sealrun/run.go` | `run` and `clip-clear` (the detached clipboard helper) |
| `cmd/sealrun/list.go` | `list`, `describe` |
| `cmd/sealrun/get.go` | `get` (clipboard, `--stdout`) |
| `cmd/sealrun/init.go` | `init`, `add` |
| `cmd/sealrun/doctor.go` | `doctor` |
| `cmd/sealrun/install.go` | `install-skill` |
| `internal/config` | `FindProject()` (nearest `.sealrun.toml` upwards), load and merge it with `~/.config/sealrun/config.toml`, default and named backend instances (`Config.Backends` keyed by ID), validation, `MinMaskableLen`; `auto.go`: auto-mapped dotenv keys, `.seal` as the default discovered name (`All` walks the tree, `Defaults` and `Find` avoid it; without a project file only parents up to the git root or `$HOME` are looked at, and discovered files must be regular, owned by the current user and not world-writable) |
| `internal/backend` | `Backend` interface, `ErrNotFound`, `ErrAuth` |
| `internal/backend/awsutil` | shared AWS config loading, JSON `field` extraction, auth error classification |
| `internal/backend/awssm` | Secrets Manager (`AWSCURRENT`) |
| `internal/backend/ssm` | Parameter Store (`WithDecryption`) |
| `internal/backend/dotenv` | `KEY=VALUE` files (export prefix, quoting, escapes) |
| `internal/backend/keychain` | macOS Keychain generic passwords through `/usr/bin/security` (`Runner` is the injection point) |
| `internal/mask` | streaming masker: raw / base64 / URL-escaped patterns, hold-back writer, fuzz target |
| `internal/run` | resolve → inject → exec → mask, signal forwarding, exit code constants |
| `internal/approve` | macOS `osascript` dialog |
| `internal/audit` | `~/.local/state/sealrun/audit.jsonl` append and last-used lookup |
| `internal/clip` | `pbcopy` + conditional clear after 30 s |
| `hooks/sealrun-guard.sh`, `hooks/test.sh` | Claude Code `PreToolUse` deny hook and its case table |
| `skills/sealrun/SKILL.md` | agent skill installed by `install-skill` |
| `assets.go` | `//go:embed` of the hook and the skill |
| `.claude-plugin/plugin.json`, `.claude-plugin/marketplace.json`, `hooks/hooks.json` | the repo as a Claude Code plugin and its own marketplace; the hook entry points at `${CLAUDE_PLUGIN_ROOT}/hooks/sealrun-guard.sh` |
| `testdata/project` | fixture copied by `fixture()` in `cmd/sealrun/main_test.go` |
| `.goreleaser.yaml`, `.github/workflows/release.yml` | release pipeline (see below) |
| `.github/workflows/ci.yml`, `.golangci.yml` | CI: build, race tests, hook tests, golangci-lint |

## Build, test, lint

```sh
go build ./...
go test -race ./...
bash hooks/test.sh                                   # needs jq
golangci-lint run
go test -cover ./...                                 # coverage per package
go test -run=^$ -fuzz=FuzzWriter -fuzztime=60s ./internal/mask   # not in CI; run after touching the masker
goreleaser check && goreleaser release --snapshot --clean        # dist/ gets every target + Casks/sealrun.rb
```

Tests use only the standard library. There is no Makefile; CI runs exactly the first four commands.

## Testing patterns

- **Table tests**: `tests := []struct{ name string; ... }` and `for _, tc := range tests { t.Run(tc.name, ...) }`.
- **AWS**: a hand-written `fakeAPI` implementing the one SDK method, injected with `NewWithAPI(f)`. The fake records its input so tests can assert `VersionStage` / `WithDecryption`. See `internal/backend/awssm/awssm_test.go` and `internal/backend/ssm/ssm_test.go`.
- **Commands**: build an `app` literal with fakes for `approve`, `copy`, `scheduleClear`, `clipClearAfter`, `stdin/stdout/stderr`; call `execute(a, args)` and check the return code and the buffers. Never call `newApp()` in a test.
- **Leak check**: the fixture secret is `testdata-secret`; assert `!strings.Contains(out, "testdata-secret")` on every output that could carry a value.
- **AWS env**: `doctor_test.go` clears `AWS_*` with `t.Setenv` so a developer's real credentials never reach a test.
- **Hook**: `check deny '<command>'` / `check pass '<command>'` in `hooks/test.sh`; the script builds the Claude Code hook JSON with `jq`, pipes it to the hook and greps for `"permissionDecision":"deny"`.

## Adding a backend

1. Implement `backend.Backend` in `internal/backend/<name>`; reuse `awsutil` for AWS config, JSON `field` and `ErrAuth` classification, or return `backend.ErrNotFound` / `backend.ErrAuth` yourself.
2. Add a `case` for the kind in `backends()` in `cmd/sealrun/main.go`. Keep it lazy: build the client on first `Resolve`, not in `backends()`.
3. In `internal/config`: add the kind to `settings` (its keys, which are also reserved as instance names), read them in `newBackend`, and accept the kind in `validate`. Named instances (`[backend.<kind>.<name>]`) then work without further code.
4. Add a `case` to `printBackends` in `doctor`.
5. Tests with a fake API, plus a "no credentials → 65" test if it is an authenticated backend.
6. Document it in `README.md`, `README.ko.md` (configuration + comparison table) and `skills/sealrun/SKILL.md`.

## Adding a command

1. New file `cmd/sealrun/<name>.go` returning a `*cobra.Command`; register it in `newRootCmd`.
2. Put every side effect behind a function field on `app` so tests can fake it.
3. Return errors, do not `os.Exit`. `execute()` maps `*run.Error` to its code and anything else to 64.
4. Decide whether the command writes an audit event (`a.audit(...)`); anything that resolves a value must.
5. Update the command table in both READMEs and, if agents should use it, `SKILL.md`.

## Changing the guard hook

1. Add the case to `hooks/test.sh` first (it must fail).
2. Edit `hooks/sealrun-guard.sh`; the hook always exits 0 and prints a deny decision.
3. Update the "Guard hook" list in both READMEs.
4. `go build ./cmd/sealrun && ./sealrun install-skill` to refresh `~/.claude/hooks/sealrun-guard.sh` on your machine.

## Manual verification

Create a scratch project outside the repo with the Write tool (a shell heredoc mentioning `.env` is blocked by the hook):

```toml
# .sealrun.toml
version = 1

[backend.dotenv]
path = "secrets.env"

[secrets."test/token"]
backend = "dotenv"
key = "TEST_TOKEN"
env = "TEST_TOKEN"
approve = true
```

`secrets.env` holds `TEST_TOKEN=<any value of 8+ chars>`. Then:

| check | command | expect |
|---|---|---|
| masking | `sealrun run --agent --only test/token -- sh -c 'echo "t=$TEST_TOKEN"'` | `t=[sealrun:test/token]`, exit 0 |
| approval Deny / timeout | same, click Deny or wait 60 s | exit 66, audit `approved=false` |
| approval Allow | same, click Allow | exit 0, audit `approved=true` |
| unmaskable | a mapping whose value is under 8 chars | exit 67 with the `mask = false` hint |
| AWS expired | any `awssm` mapping with an expired `aws login` session | `doctor` and `run` exit 65, AUTH row names the profile |
| AWS ok | `awssm` mapping with `field` to a JSON key, e.g. key `dev/example` | `doctor` shows `ok (len N, masked)`, `run` masks |
| clipboard | `sealrun get test/token`, `pbpaste`, wait 32 s, `pbpaste` | value then empty |
| signals | `run` around `sleep 30`, `kill -INT` / `kill -TERM` | 130 / 143 |

The dialog needs a GUI session; from Claude Code run the command with the sandbox disabled.

## Release

1. `CHANGELOG.md`: rename `[X.Y.Z] - unreleased` to the date, add the compare link. Set `version` in `.claude-plugin/plugin.json` to `X.Y.Z` — plugin users receive a new skill/hook only when that field changes.
2. Make sure the repo is **public** — the cask downloads from the GitHub Release URL and 404s on a private repo.
3. `git tag vX.Y.Z && git push origin vX.Y.Z`.
4. `.github/workflows/release.yml` runs `goreleaser release --clean`: builds darwin arm64/amd64 and linux amd64, uploads archives and checksums to the GitHub Release, and pushes `Casks/sealrun.rb` to `wlgns5376/homebrew-tap`.
5. That push uses the repository secret `HOMEBREW_TAP_GITHUB_TOKEN`: a fine-grained PAT for the `wlgns5376` account with access to `homebrew-tap` only and **Contents: read and write**. Renew it before it expires or step 4 fails at the tap push.
6. Verify: `brew install --cask wlgns5376/tap/sealrun && sealrun --version && sealrun doctor`. If a local snapshot tap is still installed from testing, remove it first with `brew uninstall --cask sealrun && brew untap sealrun-local/test`.

Version comes from the tag via `-X main.version={{ .Version }}`; `sealrun --version` prints `dev` for local builds.
