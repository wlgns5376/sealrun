# Security

sealrun keeps secret values out of a caller's view, especially an AI agent's context. Protection is best-effort and local. This document is the boundary: what the program actually does, where that stops, and how to report a vulnerability.

## Local threat model

sealrun reads secrets that already exist (AWS Secrets Manager, SSM Parameter Store, dotenv files, and on macOS the Keychain) and injects them into a child process as environment variables. The command is exec'd directly, with no shell. Child stdout and stderr pass through a pipe, and sealrun rewrites the raw value, its standard base64, and its URL-escaped form. The audit log records names and commands, never values. On macOS, `approve = true` asks a person before injection; a failed dialog is a denial.

That is the protected path: the agent's transcript and the pipes sealrun itself reads.

**The child holds the value.** The secret is in the child's environment for the life of that process. Masking covers the stdout and stderr pipes sealrun created. The child can write the value to a file, a socket, or another process, and a later command can read it back. The command has to be able to use the secret; sealrun does not sandbox it.

**Same-user processes can see it.** sealrun does not create a privilege boundary. Anything running as the same user can read the child's environment (on Linux, `/proc/<pid>/environ`; on macOS, the environment of a same-user process), attach a debugger where the OS allows it, or open a dotenv file the hook did not filter. `sealrun get` also places the value on the clipboard until the clear helper runs. The audit log is mode `0600` and contains no values, and the same user can still read it.

**macOS `security` puts the account name on argv.** The Keychain backend runs `/usr/bin/security find-generic-password -s <service> -a <account> -w`. The account name (the secret's `key`) and the service name are arguments. Other processes of the same user can see them in the process list. The password is not an argument: `-w` makes `security` write it to stdout, which sealrun captures and does not log. The guard hook blocks agent commands that print Keychain secrets (`-w`, `-g`, `dump-keychain -d`, including those flags in quotes). It cannot hide argv, and it cannot see a `security` process sealrun did not launch through the Bash tool.

sealrun also does not stop an agent that drives its own approval dialog with `osascript`, that calls AWS with credentials it already has, or that re-encodes a value (hex, JSON escaping, base64 at a non-zero offset). Values shorter than 8 characters are refused unless `mask = false`.

## `.seal` discovery

With no other setting, a file named `.seal` is a dotenv file. `discover` replaces that name; `discover = []` turns the search off.

**Where the search stops.** With a project file, the root is the directory of the nearest `.sealrun.toml`, found by walking parents. A run without `--only` reads discovered files in the working directory and its parents, nearest first. Files elsewhere in the tree are reached by name. The downward walk skips hidden directories, `node_modules`, and `vendor`, and does not follow a directory symlink.

With no project file, nothing is searched downward. The walk goes up from the working directory and stops at the nearest `.git` entry (a directory, a file, or a symlink; the entry is not followed), otherwise at `$HOME` when the working directory is inside it, and otherwise at the working directory itself.

**What is refused.** Opening a discovered file, or a dotenv file declared with `path`, goes through `openDotenvFile` (`internal/config/auto.go`):

- `lstat` must show a regular file. A symlink, directory, fifo, or device node is rejected. The error is "not a regular file". The link target is not read.
- On Unix the file must be owned by the current uid. Group-writable mode is accepted. World-writable mode (`o+w`) is rejected.
- The open uses `O_NOFOLLOW`, so a symlink swapped in after the `lstat` is not followed, and `O_NONBLOCK`, so a fifo swapped in does not block the process. The opened descriptor is checked again.

**Where that check stops.**

- It is not a defense against the same user. A same-user process can read the file, or replace it with another regular file the user owns.
- The parent directory's mode is not checked.
- A hard link is a regular file. If the user owns it, it is read.
- Non-Unix builds have no `O_NOFOLLOW`. `openNoFollow` is `os.Open`, which follows symlinks. The opened descriptor is still stat'd and rejected unless it is a regular file that is not world-writable, and there is no owner check. A symlink swapped in after `lstat` is read when its target passes that second check. A swap to a directory, fifo, or device is still rejected.
- `.sealrun.toml` and the global config are read with `os.Stat` / `os.ReadFile`, which follow symlinks. Those files hold mappings, not values. A symlink at that name is accepted.
- Listing keys and reading the value are separate opens. `openDotenvFile` runs when the file's keys are enumerated. `internal/backend/dotenv` later reads the value with `os.Open`, which follows symlinks and does not repeat the owner or file-type check. An explicit secret selected with `--only` is resolved on that second path without the enumeration check.
- The guard hook matches command text. It does not resolve a symlink, so `cat link` is not blocked when `link` points at `.seal`.

## Guard hook

`hooks/sealrun-guard.sh` is a Claude Code `PreToolUse` filter for the Bash tool. It reads the command string and returns a deny decision. It always exits 0; a broken hook must not become an allow.

It is a command filter, not a sandbox. It does not confine the process, drop privileges, or mediate `open`. Claude Code tools other than Bash are outside it. `Read`, `Grep`, `Glob`, and the rest can still open `.env` or `.seal`; blocking those tools is a separate control, not this hook.

The filter matches text. It blocks the reader commands and the input redirections named in the README, including `.envrc` and a `<` with no space (`cat<.seal`, `<.env`). It blocks `security` password flags with or without quotes. It does not understand a dotenv path that does not look like those names, a `discover` name you chose yourself, `python -c`, or a command whose words are split by encoding. `hooks/test.sh` is the case table.

## Reporting a vulnerability

Report a vulnerability through GitHub private vulnerability reporting on this repository: the **Security** tab, **Report a vulnerability** (GitHub Security Advisories). The report stays private to the maintainers.

Do not open a public issue, pull request, or discussion for a vulnerability. Do not put a secret value, keychain item, dotenv line, or credential in any public text.

If that Security tab control is not available, do not fall back to a public issue. There is no separate security email address for this project.

Include the version (`sealrun --version` or the commit), the operating system, and what you expected. Describe the effect with a redacted command line. Leave live secret values out of the report.
