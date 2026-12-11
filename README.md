# 🛡️ security-radar-mcp

AI 시대 초고속 보안 패치 대응을 위한 **일일 보안 수집기 + 3계층 프로젝트 검사 엔진 + 로컬/원격 겸용 FastMCP 서버**입니다.

* **핵심 스택**: Python/AI (`torch`, `triton`, `cuda`, `transformers`, `sglang`, `vllm`, `litellm`, `django` 등) + 웹 JS/TS (`node`, `react`, `next`, `svelte` 등)
* **왜 만들었나?**: `osv-scanner`·`Dependabot`만 쓰면 GHSA 리뷰 지연·미기입으로 Spring·Django·React 대형 취약점을 놓칩니다. 이 도구는 **① Watchlist 누적 기록 + ② OSV.dev 실시간 API + ③ PyPI/npm 최신 패치 버전 비교**를 한 번에 돌려 사각지대를 메우고, 비기술자도 이해할 수 있는 **“방치하면 터지는 일”** 한국어 리포트를 돌려줍니다.

---

## 1. 빠른 시작 (로컬 실행 / 테스트)

```bash
# uv 설치 필요 (https://docs.astral.sh/uv/)
uv sync

# 1) 일일 보안 피드 수동 수집 & data/WATCHLIST.md 갱신
uv run security-radar-collect

# 2) 특정 프로젝트 폴더 바로 검사 (CLI)
uv run security-radar-audit /path/to/your-project
```

---

## 2. MCP 서버로 쓰기 (2가지 모드)

### 모드 A: 내 PC 로컬 MCP (`stdio`)
별도 폴더의 다른 프로젝트에서 작업할 때, AI 툴(Antigravity, Claude Code, Cursor 등) MCP 설정에 아래처럼 등록합니다.

```json
{
  "mcpServers": {
    "security-radar": {
      "command": "uv",
      "args": ["run", "--directory", "/절대경로/security-radar-mcp", "security-radar-mcp"]
    }
  }
}
```

### 모드 B: 원격 HTTP MCP (`--http`)
원격 VM이나 내 PC에서 `git clone` 후 HTTP 서버를 띄워두고, 다른 원격 세션이나 로컬에서 호출할 때 씁니다.

```bash
# (선택) 인증 키와 최신 GitHub Watchlist 자동 동기화 지정
export MCP_API_KEY="나만의-비밀키"
export WATCHLIST_URL="https://raw.githubusercontent.com/<내계정>/security-radar-mcp/main/data/watchlist.json"

uv run security-radar-mcp --http --host 0.0.0.0 --port 8000
```

원격 클라이언트에서는 `http://<서버IP또는터널>:8000/mcp` (헤더 `Authorization: Bearer 나만의-비밀키`)로 연결하면 됩니다.

---

## 3. 제공되는 MCP 도구 4개

| 도구 이름 | 용도 | 추천 상황 |
| :--- | :--- | :--- |
| `audit_manifest(filename, content)` | `package.json`, `requirements.txt`, `pyproject.toml` **내용을 그대로 넘겨** 3계층 검사 | **원격 세션**에서 HTTP MCP로 검사 외주 줄 때 |
| `audit_directory(directory_path)` | 로컬 프로젝트 폴더 경로를 넘겨 매니페스트 자동 탐색·검사 | **내 PC 로컬**에서 다른 폴더 프로젝트 검사할 때 |
| `check_package(ecosystem, name, version)` | AI가 추천한 라이브러리 1개 설치 전 안전 여부 즉시 확인 | 새 패키지 설치 직전 |
| `get_recent_alerts(days, severity)` | 최근 누적된 🔴 `P0` / 🟠 `P1` 보안 경보 조회 | 매일/주간 보안 현황 확인 |

---

## 4. 매일 오전 9시(KST) 자동 수집 & 알림 (GitHub Actions)

`.github/workflows/daily-radar.yml`이 매일 오전 9시(KST)에 자동 실행되어 `data/watchlist.json`과 `data/WATCHLIST.md`를 업데이트합니다.
* **Discord / Slack 알림 받기**: GitHub 리포지토리 `Settings → Secrets and variables → Actions`에 `DISCORD_WEBHOOK_URL` 또는 `SLACK_WEBHOOK_URL`을 등록하면 새 🔴/🟠 이슈가 뜰 때 자동 발송됩니다.
* **모니터링 스택 수정**: `config/stacks.json`에서 원하는 패키지를 자유롭게 추가·삭제할 수 있습니다.
