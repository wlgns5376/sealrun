---
name: sealrun
description: Use secrets (DB passwords, API tokens, webhooks) in commands without ever seeing their values. Trigger whenever a task needs a credential from .env, AWS Secrets Manager, SSM or the macOS Keychain — e.g. "connect to the DB", "run the migration", "call the API with the token", or any error mentioning a missing/expired secret or exit codes 64–67 from sealrun.
---

# sealrun — secrets without seeing them

You never need a secret's value, only its effect. `sealrun` injects
secrets into a child process as environment variables and masks them in
the output. Reading values directly is blocked by a hook and is not a
workaround to look for.

## Workflow

0. **No `.sealrun.toml` yet?** (`sealrun list` exits 64 with "no
   configuration file".) Create it yourself in the project root. It holds
   mappings, never values:

   ```sh
   sealrun init                             # .seal files in any project directory
   sealrun init --dotenv secrets.env        # an existing file (repeatable)
   ```

   Files named `.seal` are picked up without any setting (the user fills
   them in; make sure `.seal` is in `.gitignore`, `sealrun doctor` warns
   when it is not). Every key of those files is then a secret with no
   further mapping:
   the env var is the key itself, the name is the key in lower case,
   prefixed with the directory (`apps/api/.seal` → `apps/api/db_password`)
   or with the backend name of a `--dotenv` file (`tests/secrets.env` →
   `tests/secrets/db_password`). Such a file must hold secrets only; if
   the user keeps plain settings next to them, ask where the secrets
   should live instead of pointing sealrun at a mixed file.

   If you do not know which file holds the secrets, ask the user for the
   file name; do not open files to find out. Then continue with step 1.
1. **Look before you ask.** `sealrun list` shows every logical name, its
   backend and env var. `sealrun describe <name>` adds key, field, value
   length and shape. Most tasks end here (you learn the env var name and
   move on). A key added to a dotenv file shows up here by itself
   (SOURCE `auto`); do not add a mapping for it.
2. **Run with injection.** Always `--agent`, always `--only`:

   ```sh
   sealrun run --agent --only db/password -- mysql -h "$DB_HOST" -u app -e 'select 1'
   sealrun run --agent --only db/password,db/user -- sh -c 'flyway migrate'
   ```

   The command is exec'd directly (no shell). Wrap in `sh -c '...'` only
   when you need pipes or expansion, and keep the secret env var inside
   that quoted string so it expands in the child, not in your shell.
   Output shows `[sealrun:db/password]` wherever the value (raw, base64
   or URL-encoded) would have appeared.
3. **Handle exit codes** (the child's own status is passed through):

   | exit | meaning | what you do |
   |---|---|---|
   | 64 | config error | run `sealrun doctor`, report its output to the user |
   | 65 | AWS session missing/expired | ask the user to run `! aws login` (or `! aws login --profile <p>` from the doctor hint), then retry once |
   | 66 | approval denied or timed out | stop; tell the user which secret needed approval |
   | 67 | value shorter than 8 chars, can't mask | ask the user whether to add `mask = false` to that secret in `.sealrun.toml` |
   | 127 | command not found | fix the command, not the secret |

4. **New secret needed?** In a dotenv file sealrun already reads, the
   user adds the key and nothing else is needed. For other backends, or
   to set `--env` / `--approve`, add the mapping only; never the value:

   ```sh
   sealrun add api/token --backend awssm --key prod/service/api --field token
   sealrun add slack/webhook --backend dotenv --key SLACK_WEBHOOK_URL
   sealrun add prod/db --backend awssm.prod --key prod/db --field password
   sealrun add github/token --backend keychain --key github-token   # key = Keychain account
   ```

   A named backend (`awssm.prod`) must already be declared as
   `[backend.awssm.prod]` in `.sealrun.toml`. Then ask the user to make
   sure the value exists in that backend.

## Never

- Read dotenv files (`.env*`, `.envrc`, `*.env`, `.seal`, `.secret`, or any `path` /
  `discover` name under `[backend.dotenv]`) with cat/grep/sed/head/diff/python or any other tool, including input redirection (`cat<.seal`, `<.env`).
- Remove `approve = true` from, or add `mask = false` to, a mapping in
  `.sealrun.toml` without the user's explicit OK.
- Run `env`, `printenv`, `export -p`.
- Call `aws secretsmanager get-secret-value` or `aws ssm get-parameter --with-decryption`.
- Call `security find-generic-password` / `find-internet-password` with `-w` or `-g`, or `security dump-keychain -d`. A quoted flag (`"-w"`, `'-w'`, `"-d"`) is the same flag.
- Use `sealrun get` (human-only, copies to clipboard) or `sealrun run --no-mask`.
- Run `sealrun run` without `--agent`.
- Echo, log, or write a secret env var to a file from inside the child command.

If a task truly requires seeing a value, say so and let the user run
`sealrun get <name>` themselves.
