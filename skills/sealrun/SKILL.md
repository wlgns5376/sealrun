---
name: sealrun
description: Use secrets (DB passwords, API tokens, webhooks) in commands without ever seeing their values. Trigger whenever a task needs a credential from .env, AWS Secrets Manager or SSM — e.g. "connect to the DB", "run the migration", "call the API with the token", or any error mentioning a missing/expired secret or exit codes 64–67 from sealrun.
---

# sealrun — secrets without seeing them

You never need a secret's value, only its effect. `sealrun` injects
secrets into a child process as environment variables and masks them in
the output. Reading values directly is blocked by a hook and is not a
workaround to look for.

## Workflow

1. **Look before you ask.** `sealrun list` shows every logical name, its
   backend and env var. `sealrun describe <name>` adds key, field, value
   length and shape. Most tasks end here (you learn the env var name and
   move on).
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

4. **New secret needed?** Add the mapping only; never the value:

   ```sh
   sealrun add api/token --backend awssm --key prod/service/api --field token
   sealrun add slack/webhook --backend dotenv --key SLACK_WEBHOOK_URL
   ```

   Then ask the user to make sure the value exists in that backend.

## Never

- Read `.env*` files with cat/grep/sed/head or similar.
- Run `env`, `printenv`, `export -p`.
- Call `aws secretsmanager get-secret-value` or `aws ssm get-parameter --with-decryption`.
- Use `sealrun get` (human-only, copies to clipboard) or `sealrun run --no-mask`.
- Run `sealrun run` without `--agent`.
- Echo, log, or write a secret env var to a file from inside the child command.

If a task truly requires seeing a value, say so and let the user run
`sealrun get <name>` themselves.
