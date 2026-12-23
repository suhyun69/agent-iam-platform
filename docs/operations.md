# 운영

로컬 스택은 그대로 배포하지 않는다. `local` 프로필의 비밀번호와 secret은 공개된 값이고 서명 키도 켤 때마다 바뀐다.

이 문서에서 실제로 실행해 본 것은 계정 정지와 복원 뒤의 철회 SQL이다. 키 교체, `private_key_jwt`, TLS 구성은 로컬 스택 전체로 확인하지 않았다.

## 배포 전 점검표

- [ ] `local` 프로필을 켜지 않았다.
- [ ] 아래 설정을 모두 넣었고 비밀은 저장소가 아니라 비밀 관리 도구에 있다.
- [ ] gateway 앞에서 TLS를 끝내고 `PUBLIC_URL`이 `https://`다. 내부 통신도 사설망이나 TLS로 보호한다.
- [ ] 밖에서는 gateway의 8080만 닿는다. 8081~8083과 PostgreSQL은 닿지 않는다.
- [ ] gateway 앞에 프록시를 둔다면, gateway가 밖에서 온 전달 헤더를 지우므로 원래 주소와 `https`를 어떻게 알릴지 정했다.
- [ ] rate limit 값을 정했다. 앱은 하나씩만 띄운다(A2).
- [ ] DB의 `iam`, `member` role이 서로의 schema에 접근하지 못한다(`infra/check.sh`가 로컬에서 하는 검사).
- [ ] 백업과 복원을 연습했고, 복원 뒤 모든 위임을 철회하는 절차를 안다.
- [ ] 감사 테이블(`iam.auth_audit_events`, `member.member_audit_events`)의 보존 기간과 접근 권한을 정했다.
- [ ] `./gradlew clean check`, `spec/tlc.sh`, end-to-end가 배포할 커밋에서 통과했다.

## 설정

| 앱 | 환경 변수 |
|---|---|
| 모두 | `PUBLIC_URL`: 밖에서 보는 주소. 토큰의 발급자와 MCP 주소가 된다 |
| gateway | `AUTH_URL`, `MEMBER_URL`, `MCP_URL`, `RATE_LIMIT_PER_MINUTE` |
| auth-server | `DB_URL`, `DB_PASSWORD`, `SIGNING_KEY_FILE`, `SVC_MCP_JWK_SET_FILE`, `SVC_MEMBER_JWK_SET_FILE`, `CLAUDE_CODE_REDIRECT_URIS`, `WEB_REDIRECT_URIS` |
| member-api | `AUTH_URL`, `DB_URL`, `DB_PASSWORD`, `SVC_MEMBER_PRIVATE_KEY_FILE` |
| mcp-server | `AUTH_URL`, `MEMBER_URL`, `SVC_MCP_PRIVATE_KEY_FILE` |

- 서명 키는 2048비트 이상의 RSA 개인 키이고 PKCS#8 PEM 형식이다. 없으면 `auth-server`가 뜨지 않는다.
- 서비스 인증은 운영에서 `private_key_jwt`를 쓴다(A4). 개인 키는 그 서비스에만, 공개 키(JWK Set)는 `auth-server`에 둔다. `SVC_*_SECRET`은 넣지 않는다.
- `SESSION_COOKIE_SECURE`는 기본이 `true`다. 끄지 않는다.

## 키 교체

**토큰 서명 키.** 한 번에 하나만 쓰므로 바꾸는 순간 이미 발급한 access token이 모두 무효가 된다. 위임과 refresh token은 남는다.

1. 새 키를 만들어 비밀 관리 도구에 넣는다.

   ```bash
   openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out signing-key.pem
   ```

2. `SIGNING_KEY_FILE`을 바꾸고 `auth-server`를 다시 켠다.
3. client는 401을 받고 토큰을 갱신한다. 한 연결을 여러 세션이 함께 쓰면 갱신이 겹쳐 연결이 끊길 수 있다(`docs/compatibility.md` 항목 4). 이용이 적은 때 한다.

키가 샜다면 기다리지 않고 바꾼다. 누군가 만든 토큰은 새 키로 바꾸는 즉시 거절된다.

**서비스 키.** JWK Set에 새 공개 키를 더해 `auth-server`를 다시 켜고, 서비스의 개인 키를 바꿔 다시 켠 뒤, 옛 공개 키를 지우고 `auth-server`를 다시 켠다.

## 백업 복원

과거의 백업에는 그 뒤에 철회한 위임이 ACTIVE로 남아 있다. **서비스를 열기 전에** 모두 철회한다(Q18).

1. 네 앱을 모두 끄고 DB를 복원한다.
2. `iam` role로 아래를 실행한다. 다시 실행해도 결과가 같다. 감사의 `trace_id`가 `backup-restore`인 것이 이 작업이다.

   ```sql
   BEGIN;
   WITH ended AS (
       UPDATE iam.delegations
       SET status = 'REVOKED', version = version + 1, ended_at = clock_timestamp(), end_reason = 'CONNECTION_DISCONNECTED'
       WHERE status = 'ACTIVE'
       RETURNING delegation_id, connection_id
   ), closed AS (
       UPDATE iam.connections c
       SET status = 'DISCONNECTED', disconnected_at = clock_timestamp()
       FROM ended WHERE c.connection_id = ended.connection_id AND c.status = 'ACTIVE'
   )
   INSERT INTO iam.auth_audit_events
       (event_id, type, member_id, client_id, connection_id, delegation_id, reason_code, trace_id)
   SELECT gen_random_uuid(), 'DELEGATION_ENDED', c.member_id, r.client_id, c.connection_id, ended.delegation_id,
          'CONNECTION_DISCONNECTED', 'backup-restore'
   FROM ended JOIN iam.connections c USING (connection_id)
       JOIN iam.oauth2_registered_client r ON r.id = c.registered_client_id;
   COMMIT;
   ```

3. 남은 것이 없는지 확인한다. 0이어야 한다.

   ```sql
   SELECT count(*) FROM iam.delegations WHERE status = 'ACTIVE';
   ```

4. 백업 뒤에 정지한 계정은 다시 ACTIVE다. 정지 기록을 보고 다시 정지한다.
5. 앱을 켠다. 회원은 다시 연결한다. 백업 뒤의 가입, 변경, 감사, 멱등 기록은 없다. 그때의 키로 재시도하면 변경이 한 번 더 일어날 수 있다.

## 계정 정지

HTTP로는 열지 않는다. `auth-server`의 이미지에서 명령으로 실행하며 `DB_URL`과 `DB_PASSWORD`가 필요하다.

```bash
java -Dloader.main=io.agentiam.auth.account.AccountCommand -cp /app/app.jar org.springframework.boot.loader.launch.PropertiesLauncher disable '회원 ID나 이메일'
```

- `enable`로 푼다. 정지할 때 끝난 위임은 되살아나지 않는다.
- 종료 코드는 0 성공, 1 실패 또는 결과를 모름(다시 실행), 2 사용법 오류, 3 계정 없음이다.
- 정지 전의 로그인 session과 아직 쓰지 않은 웹 code는 정지가 풀려도 쓸 수 없다. 회원이 다시 로그인한다.
- 웹 access token은 5분 동안 남는다. 정지된 동안은 거절되지만, 5분 안에 정지를 풀면 만료될 때까지 다시 쓸 수 있다.

## 장애 때의 동작

| 멈춘 것 | 보이는 것 | 할 일 |
|---|---|---|
| auth-server | 모든 도구와 회원 API가 거절된다. 철회도 할 수 없다 | 다시 켠다. 로그인은 풀리고 위임은 남는다 |
| PostgreSQL | 모든 요청이 실패한다 | 다시 켠다. DB가 healthy가 된 뒤에도 앱이 다시 붙는 데 10초쯤 걸릴 수 있다 |
| member-api | 프로필 도구가 실패한다 | 다시 켠다. client는 같은 `idempotency_key`로 다시 부른다 |
| mcp-server | 도구를 부를 수 없다. gateway는 1초 안에 연결하지 못하면 500을 준다 | 다시 켠다 |

상태는 앱마다 `/actuator/health`에서 본다.

지표는 아직 HTTP로 볼 수 없다. `/actuator/metrics`는 모든 앱에서 거절된다(auth-server 403, member-api 401, mcp-server와 gateway 404). 설정의 `management.endpoints.web.exposure`에 `metrics`가 있는 앱도 보안 설정이 health만 연다. 지표를 수집하려면 누가 어떻게 읽을지 먼저 정하고 그 경로를 연다.
