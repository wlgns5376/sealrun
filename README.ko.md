# sealrun

[English](README.md)

시크릿을 환경변수로 주입해서 명령을 실행하되, 호출한 쪽(사람이든 AI 에이전트든)은 값을 절대 보지 못하게 하는 도구입니다.

sealrun 은 **새 볼트를 만들지 않습니다.** 이미 쓰고 있는 저장소(AWS Secrets Manager, SSM Parameter Store, macOS 키체인, dotenv 파일)에서 값을 읽어 자식 프로세스에 넣고, 자식의 출력에서 그 값을 가립니다.

```sh
$ sealrun run --agent --only db/password -- sh -c 'echo "pw=$MYSQL_PWD"'
pw=[sealrun:db/password]
```

DB 접속, API 호출, 마이그레이션처럼 자격증명을 *써야* 하지만 값이 컨텍스트 윈도우나 세션 로그에 남으면 안 되는 코딩 에이전트(Claude Code, Codex)를 위해 만들었습니다.

> 상태: v0.1.0, macOS 우선. Linux(amd64) 빌드는 동작하지만 승인 다이얼로그가 없습니다. 보호는 **최선 노력** 수준입니다. [위협 모델](#위협-모델)을 참고하세요.

## 설치

```sh
brew install --cask wlgns5376/tap/sealrun
```

또는 [Releases](https://github.com/wlgns5376/sealrun/releases) 에서 바이너리를 받거나 `go install github.com/wlgns5376/sealrun/cmd/sealrun@latest`.

## 빠른 시작

```sh
cd your-project
sealrun init              # .sealrun.toml 생성
printf 'DB_PASSWORD=...\n' > .seal && echo .seal >> .gitignore
                          # 프로젝트 어느 폴더에 있든 .seal 파일의 키는 전부 시크릿이 됨
                          # (이미 있는 파일을 쓰려면: sealrun init --dotenv .env)
sealrun list              # 이름·백엔드·환경변수만 표시, 값은 절대 안 나옴
sealrun doctor            # 설정, 백엔드 접근, 훅 설치 상태 점검
sealrun run --only db/password -- mysql -h "$DB_HOST" -u app -e 'select 1'
```

에이전트용 스킬과 가드 훅은 한 번만 설치합니다. Claude Code 에서는 아래 두 방법 중 **하나만** 쓰세요. 둘 다 쓰면 스킬과 훅이 두 번 돌아갑니다.

**Claude Code plugin** (훅 등록까지 자동):

```
/plugin marketplace add wlgns5376/sealrun
/plugin install sealrun@sealrun
```

plugin 에는 스킬과 훅만 들어 있으니 바이너리는 위처럼 따로 설치합니다. 업데이트는 `/plugin marketplace update sealrun`.

**`install-skill`** (Codex 에 스킬을 넣을 때도 이 방법):

```sh
sealrun install-skill     # SKILL.md 를 ~/.claude/skills 와 ~/.codex/skills 에, 훅을 ~/.claude/hooks 에 복사
```

sealrun plugin 이 이미 설치돼 있으면 안내 문구를 출력합니다. 그렇지 않으면 `~/.claude/settings.json` 에 훅을 등록합니다(명령이 스니펫을 출력해 줍니다).

```json
{
  "hooks": {
    "PreToolUse": [
      { "matcher": "Bash",
        "hooks": [{ "type": "command", "command": "~/.claude/hooks/sealrun-guard.sh" }] }
    ]
  }
}
```

## 설정

프로젝트 루트의 `.sealrun.toml` (커밋해도 됩니다. 매핑만 있고 값은 없습니다). 현재 폴더부터 위로 올라가며 처음 만나는 파일을 쓰므로 하위 폴더에서 실행해도 됩니다. 여기 없는 이름은 같은 스키마의 `~/.config/sealrun/config.toml` 에서 찾습니다.

```toml
version = 1

[backend.awssm]
region = "ap-northeast-2"
profile = "login"            # 선택. 없으면 기본 자격증명 체인

[backend.ssm]
region = "ap-northeast-2"

[backend.dotenv]
path = ".env"

[backend.keychain]
service = "sealrun"          # 생략 가능. 기본값이 sealrun

[backend.awssm.prod]         # 이름 붙인 backend. backend = "awssm.prod" 로 사용
region = "ap-northeast-2"
profile = "prod"

[backend.dotenv."tests/secrets"]
path = "tests/secrets.env"   # 이 backend 를 선언한 설정 파일의 폴더 기준

[secrets."db/password"]
backend = "awssm.prod"
key = "prod/user-api/db"
field = "password"           # JSON 시크릿 안의 키. 문자열 전체를 쓰려면 생략
env = "MYSQL_PWD"            # 기본값: 이름을 대문자로, "/" → "_"

[secrets."db/migrate"]
backend = "awssm"
key = "prod/user-api/db-admin"
field = "password"
env = "FLYWAY_PASSWORD"
approve = true               # 주입할 때마다 macOS 다이얼로그로 승인

[secrets."slack/webhook"]
backend = "dotenv"
key = "SLACK_WEBHOOK_URL"

[secrets."github/token"]
backend = "keychain"
key = "github-token"         # 키체인 항목의 계정 이름

[secrets."feature/flag"]
backend = "ssm"
key = "/dev/flags/x"
mask = false                 # 8자 미만 값은 이 설정이 없으면 67 로 실패
```

이름은 `[a-z0-9_-]+(/[a-z0-9_-]+)*` 형식이어야 합니다.

Backend: `[backend.<종류>]` 는 기본 backend(`backend = "<종류>"`), `[backend.<종류>.<이름>]` 은 이름 붙인 backend(`backend = "<종류>.<이름>"`)입니다. 그래서 한 프로젝트에서 dotenv 파일이나 AWS profile 을 여러 개 쓸 수 있습니다. backend 이름은 시크릿 이름과 같은 형식이고, 그 종류의 설정 키(`region`, `profile`, `path`, `discover`, `service`)는 이름으로 쓸 수 없습니다. 프로젝트와 global 설정은 backend 단위로 합치며, 같은 이름이면 프로젝트 것을 씁니다. dotenv 의 상대 `path` 는 그 backend 를 선언한 설정 파일의 폴더 기준입니다. 선언하지 않은 기본 dotenv backend 는 시크릿을 정의한 설정 파일 옆의 `.env` 를 씁니다.

키체인(macOS 전용): 시크릿 하나가 일반 암호 항목 하나입니다. 항목의 서비스는 backend 의 `service`(기본값 `sealrun`), 계정은 시크릿의 `key` 입니다. sealrun 은 `/usr/bin/security` 로 읽기만 합니다. 값은 `security add-generic-password -s sealrun -a github-token -w` 로 직접 넣으세요. 이 명령이 값을 물어봅니다. `field` 는 쓸 수 없습니다.

### dotenv 파일은 매핑이 필요 없습니다

sealrun 이 아는 dotenv 파일의 키는 `[secrets]` 항목 없이 전부 시크릿이 됩니다. 파일에 키를 추가하기만 하면 됩니다. 환경변수 이름은 키 그대로이고, 시크릿 이름은 키를 소문자로 바꾼 것입니다. 모든 키를 주입하고 가리므로 **이 파일에는 비밀만 두세요.** `PORT=3000` 같은 일반 설정은 sealrun 이 읽지 않는 파일에 둡니다(8자 미만 값은 다른 시크릿과 똑같이 종료 코드 67 로 실행을 막습니다).

**이름이 `.seal` 인 파일은 설정 없이 잡힙니다.** 파일을 만들어 `KEY=value` 줄을 적고 `.gitignore` 에 `.seal` 을 추가하세요. 자동으로 잡힌 파일을 git 이 무시하지 않으면 `doctor` 가 파일마다 `WARN` 줄을 출력합니다. 다른 파일은 설정에 적습니다.

```toml
[backend.dotenv]
path = ".env"                  # 파일 하나. 이름은 db_password, api_token, ...
discover = [".secret"]         # .seal 대신 이 이름의 파일을 찾음 ([] 이면 찾지 않음)

[backend.dotenv.ci]
path = "ci/secrets.env"        # 이름 앞에 backend 이름이 붙음: ci/token
```

`discover` 에는 경로가 아니라 파일 이름을 적으며, 적으면 `.seal` 대신 그 이름만 찾습니다. `.sealrun.toml` 이 있는 폴더 아래를 찾으며 숨김 폴더, `node_modules`, `vendor` 는 건너뜁니다. `apps/api/.seal` 의 키는 `apps/api/<키>` 라는 이름이 되고, `.sealrun.toml` 옆 파일의 키에는 접두어가 없습니다.

`.sealrun.toml` 이 없으면 프로젝트 범위도 없습니다. 이때는 현재 폴더와 그 상위 폴더의 `.seal` 만 읽습니다. 가장 가까운 `.git` 이 있는 git 루트에서 멈추고, git 루트가 없으면 `$HOME` 까지, 시작 폴더가 홈 밖이면 현재 폴더만 봅니다. 같은 이름은 가까운 파일이 이기며 접두어가 없고, 하위 폴더는 찾지 않습니다. 발견한 파일이 일반 파일이 아니거나, 현재 사용자 소유가 아니거나, 다른 사용자도 쓸 수 있으면(world-writable) 거부합니다. 그래서 설정 파일 없이 `.seal` 만으로도 sealrun 을 쓸 수 있습니다.

`--only` 없는 `run` 은 다음 순서로 주입합니다. 먼저 `[secrets]` 에 직접 적은 항목, 다음으로 현재 폴더와 프로젝트 루트까지의 상위 폴더에서 찾은 파일(같은 변수는 가까운 파일이 이깁니다), 마지막으로 `path` 로 선언한 파일입니다. 다른 폴더에서 찾은 파일은 주입하지 않으므로 `--only apps/api/db_password` 처럼 이름으로 고릅니다. `run` 은 이 때문에 폴더 전체를 훑지 않습니다. `list`, `doctor`, 그리고 가까운 곳에서 못 찾은 이름을 줬을 때만 훑습니다.

`[secrets]` 항목은 무언가를 바꿀 때만 씁니다. 환경변수 이름을 바꾸거나 `approve = true`, `mask = false` 를 줄 때입니다. 이름이 같거나 같은 파일의 같은 키를 읽는 항목이 있으면 자동 항목 대신 그것을 씁니다. 환경변수 이름으로 쓸 수 없는 키는 건너뜁니다. `path` 를 적지 않은 기본 dotenv backend(`.env`, 직접 적은 항목이 쓰는 파일)는 자동으로 매핑하지 않습니다.

## 명령

| 명령 | 하는 일 | 값 노출? |
|---|---|---|
| `init [--dotenv f]... [--discover name]...` | `.sealrun.toml` 생성. 각 `f` 는 경로에서 딴 이름의 dotenv backend 로 선언됨(`.env` → `dotenv`, `tests/secrets.env` → `dotenv.tests/secrets`). 각 `name` 은 `discover` 에 들어감(`.seal` 을 대체). 키별 매핑은 쓰지 않음 | 없음 |
| `list` | 이름, 백엔드, 환경변수, approve/mask 플래그. SOURCE 가 `auto` 면 매핑 없이 잡힌 dotenv 키 | 없음 |
| `describe <name>` | 백엔드, 키, 필드, 값 길이와 형태, 마지막 사용 | 없음 (길이·형태만) |
| `run [flags] -- cmd args...` | 해석 → 주입 → 실행 → stdout/stderr 마스킹 | 자식 프로세스만 |
| `get <name>` | 클립보드에 복사, 30초 후 삭제 (`--stdout` 은 출력하고 audit 에 exposed 기록) | 있음. 사람용 |
| `add <name> --backend b --key k [--field f] [--env E] [--approve]` | 매핑 추가. 값은 절대 쓰지 않음 | 없음 |
| `doctor` | 설정 파싱, 백엔드 인증, 시크릿별 해석, 훅 설치 여부 | 없음 |
| `install-skill` | 에이전트 스킬과 가드 훅을 `~/.claude`, `~/.codex` 에 복사 | 없음 |

`run` 플래그:

| 플래그 | 의미 |
|---|---|
| `--only a,b` | 이 이름들만 주입 (기본: "dotenv 파일은 매핑이 필요 없습니다" 참고. `--agent` 없이 쓰면 경고) |
| `--env-file f` | `KEY=sealrun://name` 줄은 해석해서 주입, 일반 `KEY=val` 줄은 그대로 통과 |
| `--agent` | 마스킹 강제, audit 에 `agent=true`, 승인 다이얼로그에 표시. 스킬은 항상 이 플래그를 붙임 |
| `--no-mask` | 마스킹 끄기 (대화형 프로그램용). `--agent` 와 같이 못 씀 |

명령은 셸 없이 직접 exec 됩니다. 파이프나 변수 확장이 필요하면 `-- sh -c '...'` 를 쓰고, 시크릿 변수는 따옴표 안에 두어 자식에서 확장되게 하세요.

### 종료 코드

| 코드 | 의미 |
|---|---|
| 0 / N | 자식 프로세스의 종료 코드 (시그널 종료 → 128+n) |
| 64 | 설정 오류. 파일 없음, 모르는 이름, 파싱 실패 |
| 65 | AWS 자격증명 없음 또는 만료. `aws login` 후 재시도 |
| 66 | 승인 거부, 타임아웃(60초), 또는 GUI 세션 없음 |
| 67 | 값이 8자 미만인데 `mask = false` 가 아님 |
| 127 | 명령을 찾을 수 없음 |

64~67 은 `sysexits.h` 와 겹칩니다. 문서화만 하고 바꾸지 않았습니다.

## 마스킹

자식의 stdout 과 stderr 는 파이프를 거쳐 스트림으로 치환됩니다. 시크릿마다 세 가지 패턴(원문, 표준 `base64`, `url.QueryEscape` 형태)을 `[sealrun:<name>]` 으로 바꿉니다. 긴 시크릿을 먼저 매칭해서, 짧은 시크릿이 긴 시크릿의 일부일 때도 깨지지 않습니다. 쓰기 경계에 걸친 매칭은 `max(len(pattern))-1` 바이트를 잡아두는 방식으로 처리합니다.

## 승인

`approve = true` 면 주입 전에 macOS 다이얼로그(`osascript`)가 뜹니다. **Allow** / **Deny**, 기본은 Deny, 60초 지나면 포기합니다. 한 `run` 에 승인 대상이 여럿이면 다이얼로그 하나로 묶습니다. Deny, 타임아웃, Esc, 다이얼로그 실패, GUI 세션 없음(ssh, 윈도 서버 없는 tmux) 은 모두 종료 코드 66 입니다. 실패가 승인으로 바뀌는 일은 없습니다. 다른 OS 에서는 항상 66 입니다.

## 감사 로그

`~/.local/state/sealrun/audit.jsonl` (권한 0600), 한 줄에 이벤트 하나, 값은 절대 기록하지 않습니다.

```json
{"ts":"2026-09-12T10:00:00+09:00","cmd":"run","names":["db/password"],"exec":"mysql","command":"mysql -e select 1","agent":true,"approved":null,"exposed":false,"exit":0,"cwd":"/Users/me/project"}
{"ts":"2026-09-12T10:01:00+09:00","cmd":"get","names":["db/password"],"exposed":true,"agent":false}
```

- `command`: 실행한 전체 명령줄. 해석된 비밀값은 `mask = false` 인 것도 포함해 모두 `[sealrun:<name>]` 으로 바꿉니다(출력 마스킹은 그대로입니다). 1024바이트에서 자르고, 비밀값을 다 가져오기 전에 실패하면 비어 있습니다.
- `exposed`: `get --stdout`, 또는 출력이 가려지지 않은 비밀값이 하나라도 있던 `run` (`--no-mask` 나 `mask = false`).
- `cwd` 는 `run`, `get`, `doctor` 에 기록됩니다.

`describe` 는 이 파일을 읽어 "마지막 사용" 을 보여줍니다.

## 가드 훅

`hooks/sealrun-guard.sh` 는 Claude Code 의 `Bash` 용 `PreToolUse` 훅입니다. 아래 명령을 차단하고 `sealrun run --agent --only <name>` / `sealrun list|describe` 를 쓰라는 메시지를 돌려줍니다.

- `.env*`, `.envrc`, `.seal`, `.secret`, `.secrets` 파일에 대한 `cat|head|tail|less|grep|sed|awk|...`. 공백 없는 입력 리다이렉션(`cat<.env`, `head<.env`, `<.seal`)도 포함. `discover` 에 직접 정한 다른 이름은 막지 못함
- `aws secretsmanager get-secret-value` / `batch-get-secret-value`
- `aws ssm get-parameter(s) --with-decryption`
- 인자 없는 `env`, `printenv`, `export -p`
- `-w` 나 `-g` 를 붙인 `security find-generic-password` / `find-internet-password`, `security dump-keychain -d`. 플래그를 따옴표로 감싼 `"-w"`, `'-w'`, `"-d"` 도 같음
- `sealrun get`, `sealrun run --no-mask`, `--agent` 없는 `sealrun run`

훅은 항상 종료 코드 0 으로 deny 결정을 돌려줍니다. 샌드박스가 아닙니다. 케이스 표는 `hooks/test.sh` 에 있습니다.

## 위협 모델

**막는 것**

- 시크릿 값이 에이전트의 컨텍스트 윈도우에 들어가는 것
- 값이 세션 기록(`~/.claude/projects/**/*.jsonl` 등)에 남는 것
- 값이 프롬프트의 일부로 다른 모델(Gemini, Codex)에 전달되는 것
- 실행한 명령의 stdout/stderr 로 실수로 노출되는 것

**못 막는 것**

- 자식 프로세스가 값을 파일에 쓰고, 다음 명령이 그 파일을 읽는 것
- 에이전트가 `osascript` 로 자기 다이얼로그를 직접 승인하는 것
- 백엔드로 가는 다른 경로가 있는 에이전트 (AWS 자격증명 직접 사용, 훅 패턴 밖의 읽을 수 있는 `.env`)
- hex, JSON 이스케이프 등 다른 방식으로 재인코딩된 출력
- 큰 base64 덩어리 중간에 낀 시크릿 (정렬이 달라지면 인코딩이 바뀜. offset 0 만 매칭)
- 8자 미만 값 (`mask = false` 가 아니면 거부)

sealrun 은 실수로 새는 경로를 줄여줍니다. 값을 빼내려고 적극적으로 시도하는 에이전트는 막지 못하며, 범위가 좁은 자격증명과 짧은 세션을 대신하지 않습니다. 탐색 한계, 가드 훅의 경계, 취약점 제보 방법은 [SECURITY.md](SECURITY.md) 에 있습니다.

## 비교

| | sealrun | `direnv` / dotenv 로더 | `aws-vault`, `1password-cli` (`op run`) | `doppler run`, `infisical run` |
|---|---|---|---|---|
| 자체 볼트/서비스 필요 | 없음 | 없음 | 1Password / 키체인 | 있음 (SaaS) |
| AWS SM / SSM 직접 읽기 | 됨 | 안 됨 | aws-vault: 자격증명만 | 연동 통해서 |
| 자식 출력 마스킹 | 됨 | 안 됨 | `op run` 은 stdout 마스킹 | doppler: 안 됨, infisical: 안 됨 |
| 시크릿별 사람 승인 | 됨 (macOS) | 안 됨 | 1Password 생체 인증 | 안 됨 |
| 에이전트 쪽 훅 + 스킬 | 있음 | 없음 | 없음 | 없음 |
| 값 없는 감사 로그 | 있음 | 없음 | 1Password 이벤트 | 서버 쪽 |
| 시크릿 쓰기/회전 | 안 됨 | 해당 없음 | 됨 | 됨 |

`op run` 이 가장 비슷합니다. sealrun 은 이미 AWS 를 쓰고 있어서 두 번째 시크릿 저장소를 원하지 않는 팀을 위한 것이며, 여기에 에이전트 쪽 가드 훅, `--agent` 감사 태깅, 승인 게이트를 더했습니다.

## 개발

```sh
go build ./... && go test -race ./... && bash hooks/test.sh
goreleaser release --snapshot --clean      # 모든 타깃을 로컬 빌드하고 dist/ 에 cask 파일 생성
```

릴리스는 `v*` 태그를 push 하면 됩니다. `.github/workflows/release.yml` 이 GoReleaser 를 실행하고 `wlgns5376/homebrew-tap` 의 cask 를 갱신합니다. 변경 이력은 [CHANGELOG.md](CHANGELOG.md), 코드 구조·테스트 패턴·릴리스 절차는 [docs/DEVELOPMENT.md](docs/DEVELOPMENT.md) 에 있습니다.

## 라이선스

Apache-2.0
