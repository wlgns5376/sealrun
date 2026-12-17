#!/usr/bin/env bash
# Runs sealrun-guard.sh against a table of commands and checks that each
# one is blocked (deny) or passed as expected. Exit 1 on any mismatch.
set -u
here=$(cd "$(dirname "$0")" && pwd)
hook="$here/sealrun-guard.sh"
pass=0; fail=0

check() { # check <deny|pass> <command>
  local want=$1 cmd=$2 out got
  out=$(jq -cn --arg c "$cmd" '{tool_name:"Bash",tool_input:{command:$c}}' | bash "$hook")
  if printf '%s' "$out" | grep -q '"permissionDecision":"deny"'; then got=deny; else got=pass; fi
  if [ "$got" = "$want" ]; then
    pass=$((pass+1))
  else
    fail=$((fail+1)); printf 'FAIL want=%s got=%s: %s\n' "$want" "$got" "$cmd"
  fi
}

# --- must be blocked ---------------------------------------------------
check deny 'cat .env'
check deny 'cat ./config/.env.local'
check deny 'grep -n PASSWORD .env'
check deny 'head -5 .env.production'
check deny 'sed -n 1,10p app/.env'
check deny 'xxd .env | head'
check deny 'ls && cat .env.example .env'
check deny 'cat .secret'
check deny 'cat .seal'
check deny 'grep TOKEN apps/api/.seal'
check deny 'head -3 apps/api/.secrets'
check deny 'aws secretsmanager get-secret-value --secret-id prod/db'
check deny 'aws --profile dev secretsmanager batch-get-secret-value --secret-id-list a b'
check deny 'aws ssm get-parameter --name /dev/db --with-decryption'
check deny 'aws ssm get-parameters-by-path --path /dev --with-decryption --recursive'
check deny 'env'
check deny 'env -0'
check deny '/usr/bin/env'
check deny 'printenv'
check deny 'printenv DB_PASSWORD'
check deny 'cd app && printenv | sort'
check deny 'export -p'
check deny 'env | wc -l'
check deny 'sealrun get db/password'
check deny 'sealrun get db/password --stdout'
check deny 'sealrun run --agent --no-mask --only x -- true'
check deny 'sealrun run --only x -- mysql -e "select 1"'
check deny 'security find-generic-password -s sealrun -a db/password -w'
check deny 'security find-generic-password -s sealrun -a db/password "-w"'
check deny "security find-generic-password -s sealrun -a db/password '-w'"
check deny 'security find-generic-password -s "my-service" "-w" -a db/password'
check deny '/usr/bin/security find-internet-password -s example.com -g'
check deny 'security find-internet-password -s example.com "-g"'
check deny "security find-internet-password -s example.com '-g'"
check deny 'security dump-keychain -d login.keychain'
check deny 'security dump-keychain "-d"'
check deny "security dump-keychain '-d' login.keychain"
check deny 'security find-generic-password -s sealrun -a db/password "-w"; true'
check deny 'security find-generic-password -s sealrun -a db/password "-w"|cat'
check deny 'security find-generic-password -s sealrun -a db/password "-w"&&true'
check deny 'security find-generic-password -s sealrun -a db/password "-w">/tmp/out'
check deny "security find-generic-password -s sealrun -a db/password '-w'; true"
check deny 'security find-generic-password -s sealrun -a db/password "-g"; true'
check deny 'security dump-keychain "-d"; true'
check deny 'security find-generic-password -s sealrun -a db/password -w>/tmp/out'
check deny 'security find-generic-password -s "$(echo sealrun;)" -a db/password -w'
check deny '<".seal"'
check deny "<' .env'"
check deny '< ".env"'
check deny '< "./.seal"'
check deny '<".envrc"'
check deny 'cat<".env"'
check deny $'security find-generic-password -s sealrun -a db/password \\\n-w'
check deny $'security find-generic-password -s sealrun -a db/password \\\n"-w"'
check deny $'security find-generic-password \\\n-s sealrun -a db/password -w'
check deny $'security dump-keychain \\\n-d'
check deny $'export \\\n-p'
check deny $'cat \\\n.env'
check deny $'head \\\n.envrc'
check deny $'< \\\n.env'
check deny $'< \\\n".env"'
check deny $'< \\\n.seal'
check deny 'cat .envrc'
check deny 'grep TOKEN .envrc'
check deny 'head -5 app/.envrc.local'
check deny 'cat .envrc.example .envrc'
check deny 'cat<.seal'
check deny 'head<.env'
check deny '<.seal'
check deny 'cat<.env'
check deny 'cat<.envrc'
check deny '<.env'
check deny '< ./config/.secret'

# --- must pass -----------------------------------------------------------
check pass 'ls -la'
check pass 'cat README.md'
check pass 'cat .env.example'
check pass 'grep -n DB_HOST .env.sample'
check pass 'cp .env.example .env'
check pass 'docker run --env-file .env app'
check pass 'test -f .env && echo present'
check pass 'test -f .secret && echo present'
check pass 'cat .sealrun.toml'
check pass 'kubectl get secret app -o name | head -1'
check pass 'aws secretsmanager list-secrets'
check pass 'aws secretsmanager describe-secret --secret-id prod/db'
check pass 'aws ssm get-parameter --name /dev/flag'
check pass 'aws ssm describe-parameters'
check pass 'env FOO=1 go test ./...'
check pass 'export PATH=/usr/local/bin:$PATH'
check pass 'sealrun list'
check pass 'sealrun describe db/password'
check pass 'sealrun doctor'
check pass 'sealrun run --agent --only db/password -- mysql -e "select 1"'
check pass 'sealrun add slack/webhook --backend dotenv --key SLACK_WEBHOOK_URL'
check pass 'sealrun --help'
check pass 'security find-generic-password -s sealrun -a db/password'
check pass 'security add-generic-password -s sealrun -a db/password -w'
check pass 'security add-generic-password -s sealrun -a db/password "-w"'
check pass "security add-generic-password -s sealrun -a db/password '-w' 'value'"
check pass 'security find-generic-password -s sealrun -a db/password && echo "-w"'
check pass 'security dump-keychain login.keychain'
check pass 'security list-keychains'
check pass 'cat .envrc.example'
check pass 'cat .environment'
check pass 'cat<.sealrun.toml'
check pass 'head<README.md'
check pass 'cat<.env.example'
check pass '<.env.example'
check pass '<README.md'
check pass '<".env.example"'
check pass '<".sealrun.toml"'
check pass 'security add-generic-password -s sealrun -a db/password "-w"; true'
check pass ''

printf '%d passed, %d failed\n' "$pass" "$fail"
[ "$fail" -eq 0 ]
