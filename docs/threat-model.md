# 위협 모델

설계서 §11의 위협마다 막는 방법과 확인하는 테스트를 적는다. `e2e`는 [RequiredCasesTest](../e2e/src/test/java/io/agentiam/e2e/RequiredCasesTest.java)와 [CrashTest](../e2e/src/test/java/io/agentiam/e2e/CrashTest.java)이고, R 번호는 [requirements.md](requirements.md)의 규칙이다. 규칙별 테스트는 [spec-mapping.md](spec-mapping.md)에 있다.

## 믿는 것과 믿지 않는 것

- 믿는다: 검증된 토큰의 claim, DB의 기록, 서비스 자격 증명으로 인증된 내부 서비스.
- 믿지 않는다: 도구 인자, `X-Member-Id` 같은 헤더, MCP session ID, client가 말하는 자기 이름.
- 경계: 밖에서는 gateway만 닿는다. 내부망에 들어온 요청도 서비스마다 토큰을 다시 검사한다.

## 위협과 제어

| 위협 | 막는 방법 | 확인 |
|---|---|---|
| 다른 회원의 ID를 넣는다 | 회원은 토큰의 `sub`로만 정한다. 도구에 회원을 고르는 인자가 없고, 모르는 인자는 거절한다 | R01, e2e "다른 회원 대상 요청" |
| agent나 연결 ID를 위조한다 | 서명된 claim이 DB의 위임 기록과 모두 같아야 한다. `agent_id`가 든 토큰은 거절한다 | R02, e2e "위조" |
| 훔친 code나 refresh token을 쓴다 | PKCE, 한 번만 사용. 다시 쓰이면 위임을 끝낸다 | R04, R11, R19, e2e "code replay" |
| 훔친 access token을 쓴다 | 5분 뒤 만료되고, 철회하면 바로 거절한다. 그 전에는 막지 못한다 | R08, e2e "철회" |
| 동의보다 큰 권한을 얻는다 | 교환한 토큰의 권한은 외부 토큰, 위임, 호출 서비스의 허용 범위의 교집합이다 | R05, e2e "scope 확대" |
| 토큰을 다른 서비스에 쓴다 | 서비스마다 자기 audience와 토큰 종류만 받는다 | e2e "직접 사용", "web token" |
| 다른 서비스가 토큰을 교환한다 | 인증된 `svc-mcp`만 교환할 수 있다 | e2e "권한 없는 client" |
| 철회한 뒤에도 JWT를 쓴다 | 요청마다 Auth에 묻는다. 답이 없으면 거절한다 | R07, R08, e2e "Auth policy timeout" |
| 훔친 로그인 session을 정지가 풀린 뒤 다시 쓴다 | 정지할 때 그 전의 session을 모두 무효로 만든다 | R13, e2e "계정 정지" |
| 회원 몰래 연결한다 | 미리 등록한 client와 정확한 redirect URI만 받는다. 연결마다 새로 동의받고 CSRF를 막는다 | R03, e2e "잘못된 redirect" |
| 프롬프트 주입으로 도구를 부르게 한다 | 위임한 권한 안에서만 가능하다. 서버는 사람의 뜻인지 구별하지 못한다 | 아래 "막지 못하는 것" |
| session을 통해 남의 정보가 샌다 | MCP session을 두지 않고 요청마다 토큰으로 신원을 정한다 | R02, e2e "서로 다른 사용자" |
| 로그에 비밀이 남는다 | 토큰, code, 비밀번호를 기록하지 않는다 | e2e `nothingLeaks` |
| 앱이나 DB가 도중에 죽는다 | 변경, 멱등 결과, 감사를 한 트랜잭션에 저장한다 | R14, R15, e2e `CrashTest` |

## 막지 못하는 것

- **누가 시켰는지**: 정상 토큰은 모델의 정체나 사람의 의사를 증명하지 않는다. 프롬프트 주입으로 불린 도구도 위임 범위 안이면 실행된다.
- **토큰 소지자**: access token을 훔치면 만료나 철회 전까지 쓸 수 있다. DPoP나 mTLS는 MVP 밖이다.
- **이미 허용된 요청**: 철회 직전에 허용된 요청은 5초 안에서 완료될 수 있다(R18).
- **정지를 곧바로 푼 때의 웹 토큰**: 정지 전에 받은 웹 access token은 5분 안에 정지를 풀면 만료될 때까지 다시 쓸 수 있다.
- **정상 client의 재사용**: 응답을 잃은 정상 client가 옛 refresh token을 다시 쓰면 탈취로 보고 연결을 끊는다. 다시 로그인해야 한다(Q5).
- **DB 관리자**: DB를 직접 고치면 위임과 감사를 바꿀 수 있다.
- **많은 요청**: gateway의 한도(분당 300)는 임시 값이고 메모리에서 센다. gateway 앞에 프록시를 두면 로그인하지 않은 요청이 모두 한 주소로 세진다.

## 남은 일

- 화면 없이 API만 쓰는 웹 client가 CSRF 토큰을 얻는 방법은 웹 화면을 만들 때 정한다(Q21).
