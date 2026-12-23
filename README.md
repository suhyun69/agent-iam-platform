# Agent IAM Platform

회원이 Claude Code 같은 외부 MCP client에 **한정된 권한을 위임**하고, 서버가 모든 호출을 검증하고 기록하며, 회원이 언제든 철회할 수 있게 하는 서비스다.

- client는 회원의 비밀번호를 모른다. OAuth로 동의받은 권한만 쓴다.
- 요청마다 위임이 살아 있는지 확인한다. 철회하면 만료되지 않은 토큰도 다음 요청부터 거절된다.
- 확인할 수 없으면 조회까지 거절한다.
- 같은 변경을 여러 번 보내도 한 번만 일어나고, 변경과 감사 기록은 함께 저장된다.

일반 MCP client에서는 **연결까지만** 식별한다. 어떤 모델이나 agent가 불렀는지, 사람이 직접 시켰는지는 증명하지 않는다.

## 구조

```
MCP client ─┐                 ┌─ auth-server  계정, OAuth, 위임, 인가 결정 ─┐
            ├─ gateway(8080) ─┼─ mcp-server   MCP 도구, 토큰 교환           ├─ PostgreSQL
브라우저 ───┘                 └─ member-api   프로필, 멱등 처리, 업무 감사 ─┘
```

1. client가 MCP 토큰으로 도구를 부른다.
2. `mcp-server`가 그 토큰을 Member API 전용의 60초짜리 토큰으로 바꾼다. 권한과 만료는 원래보다 커지지 않는다.
3. `member-api`가 `auth-server`에 위임과 계정의 상태를 물은 뒤 실행한다.

Java 21, Spring Boot 4.2, PostgreSQL 17을 쓴다.

## 실행

Docker가 필요하다.

```bash
docker compose -f infra/compose.yaml up --build --wait
```

밖에 여는 앱은 `http://localhost:8080`(gateway)뿐이다. 비밀번호와 secret은 공개된 로컬 전용 값이다.

## Claude Code 연결

1. <http://localhost:8080/signup>에서 가입한다. 비밀번호는 15자 이상이다.
2. 서버를 등록한다.

   ```bash
   claude mcp add --transport http --client-id claude-code --callback-port 8765 agent-iam http://localhost:8080/mcp
   ```

3. 로그인한다. 브라우저가 열리면 로그인하고 허용할 권한을 고른다.

   ```bash
   claude mcp login agent-iam
   ```

4. 새 세션에서 "agent-iam으로 내 프로필 조회해줘"라고 요청한다.

| 도구 | 하는 일 | 필요한 권한 |
|---|---|---|
| `whoami` | 이 연결의 회원, client, 위임 확인 | 없음 |
| `list_my_delegated_permissions` | 위임받은 권한과 만료 확인 | 없음 |
| `get_my_profile` | 프로필 조회 | `member:read` |
| `update_my_display_name` | 표시명 변경 | `member:profile:update` |

로컬에서는 `auth-server`를 다시 켤 때마다 서명 키를 새로 만든다. 그때까지 받은 access token은 쓸 수 없고 client가 갱신해야 한다. 위임 목록 조회와 철회는 아직 화면이 없고 API(`/api/v1/me/delegations`)만 있다.

## 검사

```bash
./gradlew clean check      # 빌드와 테스트
spec/tlc.sh                # TLA+ 모델
./gradlew :e2e:test -Pe2e  # 떠 있는 로컬 스택 전체. 컨테이너를 죽이고 다시 켠다
```

## 문서

| 문서 | 내용 |
|---|---|
| [docs/requirements.md](docs/requirements.md) | 지킬 규칙 R01~R21과 결정 |
| [docs/architecture.md](docs/architecture.md) | 구조와 결정 |
| [docs/spec-mapping.md](docs/spec-mapping.md) | 명세(`spec/`)와 코드, 테스트의 대응 |
| [docs/threat-model.md](docs/threat-model.md) | 위협, 막는 방법, 막지 못하는 것 |
| [docs/operations.md](docs/operations.md) | 배포 전 점검, 키 교체, 복원, 계정 정지 |
| [contracts/](contracts/README.md) | HTTP API와 MCP 도구의 계약 |
