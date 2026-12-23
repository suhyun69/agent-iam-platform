# 호환성 확인 (0-1)

2026-12-23에 저장소 밖의 임시 서버로 실행해 확인했다. 실험 코드는 남기지 않는다.

**상태: 일곱 항목을 모두 실행했다. 요구사항과 명세는 바꾸지 않는다.** 항목 4의 결과를 보고 사용자가 Q5(재사용하면 위임 종료)와 Q14(MCP 토큰 5분)를 유지하기로 했다(2026-12-23).

## 고정할 버전

네 앱 모두 Java 21에서 빌드되고 기동했다.

| 항목 | 버전 |
|---|---|
| Java | 21 |
| Gradle wrapper | 9.9.4 |
| Spring Boot | 4.2.1 |
| Spring Framework | 7.1.1 |
| Spring Security (Authorization Server 포함) | 7.2.1 |
| Spring Cloud | 2026.0.1 (Gateway 5.1.1) |
| Spring AI | 2.1.1 |
| MCP Java SDK | 2.2.1 |
| PostgreSQL | 17 (JDBC 42.7.15) |
| Flyway | 12.11.0 (의존성만 확인, migration은 실행하지 않음) |

`org.springaicommunity:mcp-server-security`(0.1.15)는 쓰지 않아도 된다. Spring Security만으로 토큰 검사와 메타데이터 응답이 동작했다.

## 결과

| # | 항목 | 결과 |
|---|---|---|
| 1 | Java 21 버전 조합 | 됨 |
| 2 | Claude Code 연결 | 됨. 로그인은 터미널 명령으로 했다 |
| 3 | public client의 refresh token 발급과 교체 (Q2) | 확장하면 됨. Q2 대안은 필요 없다 |
| 4 | 정상 client의 동시·반복 갱신 빈도 (R19 위험) | 평소 갱신은 겹치지 않음. 401 직후에는 겹친 사례 1건 |
| 5 | code와 refresh token의 한 번 사용 (R04, R11, R19) | DB 행 잠금으로 됨. 기본 구현으로는 안 됨 |
| 6 | 토큰 교환의 audience, resource, scope, 만료 (R05, R06) | 직접 만들면 됨. 기본 구현으로는 안 됨 |
| 7 | session 없는 MCP와 신원 전달 (A3, R02) | 됨 |

### 2. Claude Code

앱의 Code 탭(Claude Code 2.1.355)에서 gateway(8080)를 거쳐 확인했다.

- 미리 등록한 public client로 등록, 로그인, 권한 동의, tool 호출, 토큰 교환이 모두 됐다. redirect URI는 `http://localhost:8765/callback`이다.
- 등록은 `claude mcp add --transport http --client-id … --callback-port 8765`, 로그인은 `claude mcp login`으로 했다. 앱은 401을 받고 메타데이터까지 조회했지만, 그 뒤 로그인 화면을 요청한 기록은 없었다.
- Claude Code는 `resource`에 `http://localhost:8080/mcp`를 보내고, 메타데이터에 있는 scope를 모두 요청한다.
- 먼저 2026-07-28 방식(`server/discover`)을 시도하고, 이어서 2025-11-25로 연결했다.

### 3. refresh token

기본 구현은 public client에 refresh token을 주지 않고, 갱신 요청의 client 인증도 PKCE가 있는 요청만 받는다. 다음 둘을 더하면 발급과 교체가 된다.

- refresh token 생성기
- `client_id`만으로 public client를 식별하는 인증 변환기와 provider. `refresh_token` 요청과 `/oauth2/revoke`에만 적용한다.

### 4. 동시 갱신

토큰 수명은 60초로 줄였다. 모두 Claude Code 2.1.355의 결과다.

| 조건 | 결과 |
|---|---|
| 지연 없음, 갱신 3번 | 겹치지 않음 |
| 갱신 5초 지연, 두 세션에서 동시에 조회 | 갱신은 1번만 왔고 두 세션 모두 성공 |
| 위와 같은 지연에서 유효한 새 토큰이 401을 받음 | 갱신 2번이 겹쳐 위임이 철회되고 두 세션 모두 실패 |

- 두 번째 결과로 보아, 만료 때문에 하는 갱신은 세션끼리 조율되는 것으로 보인다. 한 번 실행한 결과다.
- 세 번째의 401은 실험 서버의 결함으로 보인다(아래 "서명 키 ID"). 401을 받고 하는 갱신은 다른 세션의 갱신과 겹칠 수 있다.
- 확인하지 않은 것: 갱신 응답을 잃었을 때의 동작, 그리고 거절된 client가 스스로 회복하는지. 30초 유예를 준비했지만 갱신이 겹치지 않아 쓰이지 않았다.
- 받아들인 한계: 드물게 정상 연결이 끊길 수 있고, 그때는 다시 로그인한다.

### 5. 한 번 사용

같은 값으로 동시에 20번 요청한 결과다. code는 3회, refresh token은 1회 반복했다.

| | 기본 구현 | 행 잠금 추가 |
|---|---|---|
| 같은 code | 0건 성공 | 1건 성공, 19건 거절 |
| 같은 refresh token | 0건 성공 | 1건 성공, 19건 거절 |
| 교체된 refresh token 재사용 | 거절하지만 새 token은 계속 유효 | 거절하고 위임을 철회 |

- 기본 구현의 재사용 기록은 서버 메모리에 있다. R19가 요구하는 "재사용이면 위임 종료"도 하지 않는다.
- 행 잠금 방식은 `oauth2_authorization` 행을 `FOR UPDATE`로 잠근 트랜잭션 안에서 기본 provider를 호출한다. 교체된 refresh token은 해시로 남겨 재사용을 알아본다.
- 거절할 때도 철회는 커밋해야 한다. 예외로 롤백되면 철회가 사라진다.
- 동시 요청에서 성공한 1건의 token도 나머지 19건이 재사용으로 판정되어 곧 무효가 된다. R19대로의 동작이다.

### 6. 토큰 교환

기본 구현을 그대로 쓰면 안 된다. 실험에서 다음이 그대로 발급됐다.

- 회원이 `member:read`만 허용했는데 `member:profile:update` 토큰을 발급했다.
- `resource`가 달라도 발급했고, audience는 `svc-mcp`였다.
- 만료가 원래 토큰보다 늦었다.

교환 처리를 직접 만들었을 때는 권한 확대가 `invalid_scope`, 다른 대상이 `invalid_target`으로 거절됐다. 만료는 60초, 원래 토큰, 위임의 만료 중 가장 이른 값이 됐고 `act.sub=svc-mcp`가 들어갔다. 철회 뒤 교환은 거절됐다.

### 7. MCP

| 전송 방식 | MCP 버전 | session | 결과 |
|---|---|---|---|
| `STATELESS` | 2025-11-25 | 없음 | 됨 |
| `STREAMABLE` | 2025-11-25 | 있음 | 됨 |
| `MODERN` | 2026-07-28 | 없음 | 됨. 2025-11-25 방식의 요청은 400으로 거절 |

- 회원 두 명이 섞인 요청 400개를 32개씩 동시에 보냈다. 세 방식 모두 tool이 받은 회원이 전부 맞았다. tool은 요청 스레드에서 실행됐다.
- `STREAMABLE`에서 회원 B가 회원 A의 session ID를 써도 B로 처리됐다. session ID는 신원에 영향을 주지 않는다.
- 내부용 토큰을 MCP에 보내면 401이다.
- `STATELESS`를 쓴다. Claude Code가 이 방식으로 연결됐다(항목 2).

## 구현할 때 주의할 것

- **서명 키 ID**: 키가 바뀌면 키 ID도 바뀌어야 한다. 같으면 자원 서버가 저장해 둔 옛 키로 검사해 새 토큰을 거절할 수 있다.
- **인가 요청의 `resource`**: 기본 구현은 검사하지 않는다. provider가 아니라 `authorizationCodeRequestAuthenticationValidator`로 넣어야 한다. 7.2에서는 필터가 먼저 검사하므로 provider에 넣은 검사는 실행되지 않는다.
- **`/oauth2/revoke`**: 기본 구현은 토큰만 무효로 한다. 위임까지 끝내려면(Q6) provider를 감싼다.
- **동의 저장**: 기본 구현은 이전 동의를 기억해 다음 연결에서 동의 화면을 건너뛸 수 있다. 저장하지 않게 바꾸자, 두 번째 연결에서 더 좁은 권한만 고를 수 있었다.
- **gateway 전달 헤더**: `trusted-proxies`를 설정하지 않으면 401 응답의 메타데이터 주소가 내부 포트(8083)를 가리킨다.
- **보호 자원 메타데이터**: `tls_client_certificate_bound_access_tokens`의 기본값이 `true`다. 쓰지 않으므로 `false`로 바꾼다.
- **claim 자료형**: 저장되는 claim에 `List.of(...)`를 넣으면 다시 읽을 때 실패한다. `ArrayList`를 쓴다.
