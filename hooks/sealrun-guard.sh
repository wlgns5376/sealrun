#!/usr/bin/env bash
# sealrun-guard.sh — Claude Code PreToolUse(Bash) hook.
#
# Blocks shell commands that would put secret VALUES in front of an AI
# agent. Structure is fine (sealrun list / describe), values are not.
#
#   1. output commands (cat, grep, sed, head, ...) on dotenv files
#      (.env*, .envrc, *.env, .seal, .secret, .secrets), including input
#      redirection with no space before the path (cat<.env, <.seal)
#   2. aws secretsmanager get-secret-value / batch-get-secret-value
#   3. aws ssm get-parameter(s|-by-path) ... --with-decryption
#   4. env / printenv / export -p run on their own (dump the environment)
#   5. sealrun get, sealrun run --no-mask, sealrun run without --agent
#   6. security find-generic-password / find-internet-password with -w or
#      -g, security dump-keychain -d (macOS Keychain values). Quotes
#      around the flag ("-w", '-w', "-d") are the same word to the shell.
#
# stdin:  PreToolUse hook JSON; tool_input.command is inspected.
# stdout: a permissionDecision=deny JSON when blocked, nothing otherwise.
# exit:   always 0 (a failing hook must never become an allow).
#
# Register in ~/.claude/settings.json:
#   "hooks": {"PreToolUse": [{"matcher": "Bash", "hooks": [
#     {"type": "command", "command": "/path/to/sealrun-guard.sh"}]}]}

# unfold removes a backslash-newline the way the shell does (line
# continuation), including inside double quotes. Inside single quotes the
# pair is literal and is kept. Done before matching so "< \\\n.env" is
# seen as "<.env", not as two lines.
unfold() {
  local s=$1 i=0 n=${#1} q= out= c next
  while [ "$i" -lt "$n" ]; do
    c=${s:i:1}
    if [ "$q" != "'" ] && [ "$c" = '\' ]; then
      next=${s:i+1:1}
      if [ "$next" = $'\n' ]; then
        i=$((i + 2))
        continue
      fi
      if [ "$next" = $'\r' ] && [ "${s:i+2:1}" = $'\n' ]; then
        i=$((i + 3))
        continue
      fi
    fi
    if [ "$c" = "'" ] || [ "$c" = '"' ]; then
      if [ -z "$q" ]; then
        q=$c
      elif [ "$c" = "$q" ]; then
        q=
      fi
    fi
    out=$out$c
    i=$((i + 1))
  done
  printf '%s' "$out"
}

cmd=$(unfold "$(jq -r '.tool_input.command // ""' 2>/dev/null)")
[ -z "$cmd" ] && exit 0

deny() {
  jq -cn --arg reason "$1" '{hookSpecificOutput:{hookEventName:"PreToolUse",permissionDecision:"deny",permissionDecisionReason:$reason}}'
  exit 0
}

hint='값이 필요하면 `sealrun run --agent --only <name> -- <cmd>` 로 주입하고, 구조만 필요하면 `sealrun list` / `sealrun describe <name>` 을 쓰세요.'

# segments prints one shell segment per line. Separators are &&, ||, |,
# ; and newlines. They do not split inside single or double quotes, and a
# backslash keeps the next character. This is bash, not sed: macOS sed
# writes the two characters \n where GNU sed writes a newline.
segments() {
  local s=$1 i=0 n=${#1} q= out= c
  while [ "$i" -lt "$n" ]; do
    c=${s:i:1}
    if [ -z "$q" ] && [ "$c" = $'\n' ]; then
      printf '%s\n' "$out"
      out=
      i=$((i + 1))
      continue
    fi
    if [ -n "$q" ]; then
      out=$out$c
      if [ "$c" = "$q" ]; then
        q=
      fi
      i=$((i + 1))
      continue
    fi
    if [ "$c" = '\' ]; then
      # A continuation was already removed by unfold. Any other escaped
      # character stays in this segment, including an escaped separator.
      out=$out$c${s:i+1:1}
      i=$((i + 2))
      continue
    fi
    if [ "$c" = "'" ] || [ "$c" = '"' ]; then
      q=$c
      out=$out$c
      i=$((i + 1))
      continue
    fi
    if [ "$c" = '|' ] && [ "${s:i+1:1}" = '|' ]; then
      printf '%s\n' "$out"
      out=
      i=$((i + 2))
      continue
    fi
    if [ "$c" = '&' ] && [ "${s:i+1:1}" = '&' ]; then
      printf '%s\n' "$out"
      out=
      i=$((i + 2))
      continue
    fi
    if [ "$c" = '|' ] || [ "$c" = ';' ]; then
      printf '%s\n' "$out"
      out=
      i=$((i + 1))
      continue
    fi
    out=$out$c
    i=$((i + 1))
  done
  printf '%s\n' "$out"
}

# --- 1. dotenv file contents -------------------------------------------
# "<" counts as ending the command word so cat<.env is still cat.
out_re='(^|[|&;()`]|[[:space:]])(cat|tac|nl|grep|egrep|fgrep|zgrep|sed|awk|gawk|nawk|head|tail|less|more|most|xxd|od|hexdump|strings|bat)([[:space:]]|<|$)'
# envrc before env: .envrc is a secret file, .environment is not.
env_re='\.(envrc|env|seal|secrets?)($|[^[:alnum:]])'
# Shared templates hold placeholders, not secrets: strip them before matching.
stripped=$(printf '%s' "$cmd" | sed -E 's/\.env(rc)?\.(example|sample|template|dist|defaults)[[:alnum:]_.-]*//g')
if printf '%s' "$cmd" | grep -qE "$out_re" && printf '%s' "$stripped" | grep -qE "$env_re"; then
  deny "[sealrun] .env 등 시크릿 파일 내용을 출력 명령으로 읽는 것을 차단했습니다. $hint"
fi
# Bare redirection has no reader command: <.seal, <".env", < './.envrc'.
if printf '%s' "$stripped" | grep -qE '<[[:space:]]*["'\'']?[[:space:]]*(\.{1,2}/|[[:alnum:]_.-]*/)*\.(envrc|env|seal|secrets?)($|[^[:alnum:]])'; then
  deny "[sealrun] .env, .envrc, .seal 등 시크릿 파일로의 입력 리다이렉션을 차단했습니다. $hint"
fi

# --- 2. Secrets Manager values -----------------------------------------
if printf '%s' "$cmd" | grep -qE '(^|[[:space:]])aws([[:space:]]+[^[:space:]]+)*[[:space:]]+secretsmanager[[:space:]]+(get-secret-value|batch-get-secret-value)([[:space:]]|$)'; then
  deny "[sealrun] aws secretsmanager get-secret-value 는 값을 평문으로 출력하므로 차단했습니다. $hint"
fi

# --- 3. SSM decrypted parameters ---------------------------------------
if printf '%s' "$cmd" | grep -qE '(^|[[:space:]])aws([[:space:]]+[^[:space:]]+)*[[:space:]]+ssm[[:space:]]+get-parameters?(-by-path)?([[:space:]]|$)' \
   && printf '%s' "$cmd" | grep -qE -- '--with-decryption'; then
  deny "[sealrun] aws ssm get-parameter --with-decryption 은 값을 평문으로 출력하므로 차단했습니다. $hint"
fi

# --- 4. environment dumps ----------------------------------------------
# Split on pipes, ;, &&, || and newlines; a segment that is just env/printenv
# (optionally with flags or variable names) dumps values. `env FOO=1 cmd`
# runs a command and passes.
while IFS= read -r seg; do
  seg=$(printf '%s' "$seg" | sed -E 's/^[[:space:]]+//; s/[[:space:]]+$//')
  [ -z "$seg" ] && continue
  if printf '%s' "$seg" | grep -qE '^(/usr/bin/)?env([[:space:]]+-[0-9a-zA-Z-]+)*$'; then
    deny "[sealrun] env 단독 실행은 환경변수 값을 모두 출력하므로 차단했습니다. $hint"
  fi
  if printf '%s' "$seg" | grep -qE '^(/usr/bin/)?printenv([[:space:]]|$)'; then
    deny "[sealrun] printenv 는 환경변수 값을 출력하므로 차단했습니다. $hint"
  fi
  if printf '%s' "$seg" | grep -qE '^export[[:space:]]+-p([[:space:]]|$)'; then
    deny "[sealrun] export -p 는 환경변수 값을 모두 출력하므로 차단했습니다. $hint"
  fi
done < <(segments "$cmd")

# --- 5. sealrun misuse ---------------------------------------------------
if printf '%s' "$cmd" | grep -qE '(^|[[:space:]])sealrun[[:space:]]+get([[:space:]]|$)'; then
  deny "[sealrun] sealrun get 은 사람 전용입니다(클립보드/stdout 으로 값 노출). $hint"
fi
if printf '%s' "$cmd" | grep -qE '(^|[[:space:]])sealrun[[:space:]]+run([[:space:]]|$)'; then
  if printf '%s' "$cmd" | grep -qE -- '(^|[[:space:]])--no-mask([[:space:]]|$)'; then
    deny "[sealrun] sealrun run --no-mask 는 출력 마스킹을 끄므로 차단했습니다. --agent 로 실행하세요."
  fi
  if ! printf '%s' "$cmd" | grep -qE -- '(^|[[:space:]])--agent([[:space:]]|$)'; then
    deny "[sealrun] 에이전트의 sealrun run 은 --agent 가 필수입니다: sealrun run --agent --only <name> -- <cmd>"
  fi
fi

# --- 6. macOS Keychain values --------------------------------------------
# The shell removes quotes, so "-w", '-w' and -w are one flag. A flag word
# may be followed by ; | & < > with no space ("-w";true, -w>out). Unwrap
# only a quoted word that is itself a short flag; a value that merely
# contains those letters stays quoted and does not match. Judge each
# pipeline segment alone so add-generic-password -w does not taint a later
# find-generic-password that does not print the secret.
sec_bound='[[:space:]|;&<>()]'
sec_cmd=$(printf '%s' "$cmd" | sed -E 's/(^|'"$sec_bound"')["'\''](-[A-Za-z]+)["'\'']([[:space:]|;&<>()]|$)/\1\2\3/g')
sec_re='(^|[[:space:]]|/)security[[:space:]]+'
sec_flag='(^|'"$sec_bound"')-[A-Za-z]*'
while IFS= read -r seg; do
  seg=$(printf '%s' "$seg" | sed -E 's/^[[:space:]]+//; s/[[:space:]]+$//')
  [ -z "$seg" ] && continue
  if printf '%s' "$seg" | grep -qE "${sec_re}find-(generic|internet)-password([[:space:]]|\$)" \
     && printf '%s' "$seg" | grep -qE -- "${sec_flag}[wg][A-Za-z]*(${sec_bound}|\$)"; then
    deny "[sealrun] security find-generic-password -w/-g 는 키체인 값을 평문으로 출력하므로 차단했습니다. $hint"
  fi
  if printf '%s' "$seg" | grep -qE "${sec_re}dump-keychain([[:space:]]|\$)" \
     && printf '%s' "$seg" | grep -qE -- "${sec_flag}d[A-Za-z]*(${sec_bound}|\$)"; then
    deny "[sealrun] security dump-keychain -d 는 키체인 값을 평문으로 출력하므로 차단했습니다. $hint"
  fi
done < <(segments "$sec_cmd")

exit 0
