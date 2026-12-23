----------------------- MODULE R08_NoAllowAfterRevoke -----------------------
(* R08: 위임의 철회가 커밋된 뒤 내려진 인가 결정 중 그 위임을 ALLOW한 것은 없다.
   결정 시각은 Auth가 결정을 내리는 순간이다. *)
CONSTANTS Reqs,
          Check          \* "db": 위임을 DB에서 읽는다 / "token": 토큰만 검사한다
                         \* "cache": Auth가 전에 읽어 둔 상태를 쓴다

VARIABLES status,        \* DB의 위임 상태
          cached,        \* Auth 메모리에 읽어 둔 상태. none이면 없음
          pc,            \* new, allowed, denied, executed
          allowedAfter,  \* 철회 커밋 뒤에 ALLOW를 받은 요청
          executedAfter  \* 철회 커밋 뒤에 실행된 요청
vars == <<status, cached, pc, allowedAfter, executedAfter>>

TypeOK ==
  /\ status \in {"ACTIVE", "REVOKED"}
  /\ cached \in {"none", "ACTIVE", "REVOKED"}
  /\ pc \in [Reqs -> {"new", "allowed", "denied", "executed"}]
  /\ allowedAfter \subseteq Reqs /\ executedAfter \subseteq Reqs

Init ==
  /\ status = "ACTIVE" /\ cached = "none"
  /\ pc = [r \in Reqs |-> "new"]
  /\ allowedAfter = {} /\ executedAfter = {}

\* 회원의 철회와 client의 토큰 폐기는 같은 효과를 낸다.
Revoke ==
  /\ status = "ACTIVE"
  /\ status' = "REVOKED"
  /\ UNCHANGED <<cached, pc, allowedAfter, executedAfter>>

Decide(r) ==
  /\ pc[r] = "new"
  /\ LET seen == CASE Check = "db"    -> status
                   [] Check = "token" -> "ACTIVE"
                   [] Check = "cache" -> IF cached = "none" THEN status ELSE cached
         ok   == seen = "ACTIVE"
     IN  /\ pc' = [pc EXCEPT ![r] = IF ok THEN "allowed" ELSE "denied"]
         /\ cached' = IF Check = "cache" THEN seen ELSE cached
         /\ allowedAfter' = IF ok /\ status = "REVOKED"
                            THEN allowedAfter \cup {r} ELSE allowedAfter
  /\ UNCHANGED <<status, executedAfter>>

Execute(r) ==
  /\ pc[r] = "allowed"
  /\ pc' = [pc EXCEPT ![r] = "executed"]
  /\ executedAfter' = IF status = "REVOKED" THEN executedAfter \cup {r} ELSE executedAfter
  /\ UNCHANGED <<status, cached, allowedAfter>>

Next == Revoke \/ \E r \in Reqs : Decide(r) \/ Execute(r)
Spec == Init /\ [][Next]_vars

NoAuthorizationAfterRevocation == allowedAfter = {}

\* 도달 확인이자 보장하지 않는 것: 이미 허용된 요청은 철회 뒤에 실행될 수 있다.
\* 안전한 설계에서도 거짓이 되어야 한다. 시간 상한은 R18이 다룬다.
NoExecutionAfterRevocation == executedAfter = {}
=============================================================================
