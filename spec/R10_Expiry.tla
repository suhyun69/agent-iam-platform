----------------------------- MODULE R10_Expiry -----------------------------
(* R10: 결정 시각이 위임의 expires_at 이상인 인가 결정 중 ALLOW는 없다. *)
EXTENDS Naturals
CONSTANTS MaxTime,
          Check          \* "time": 상태와 시각 / "status": 상태만 / "inclusive": now <= 만료

VARIABLES now, expiresAt, status,
          allowed        \* ALLOW를 낸 시각
vars == <<now, expiresAt, status, allowed>>

TypeOK ==
  /\ now \in 0..MaxTime /\ expiresAt \in 1..MaxTime
  /\ status \in {"ACTIVE", "EXPIRED"}
  /\ allowed \subseteq 0..MaxTime

Init == now = 0 /\ expiresAt \in 1..MaxTime /\ status = "ACTIVE" /\ allowed = {}

Tick == now < MaxTime /\ now' = now + 1 /\ UNCHANGED <<expiresAt, status, allowed>>

\* 만료 표시는 얼마든지 늦을 수 있다.
MarkExpired ==
  /\ status = "ACTIVE" /\ now >= expiresAt
  /\ status' = "EXPIRED"
  /\ UNCHANGED <<now, expiresAt, allowed>>

Decide ==
  /\ status = "ACTIVE"
  /\ CASE Check = "time"      -> now < expiresAt
       [] Check = "inclusive" -> now <= expiresAt
       [] Check = "status"    -> TRUE
  /\ allowed' = allowed \cup {now}
  /\ UNCHANGED <<now, expiresAt, status>>

Next == Tick \/ MarkExpired \/ Decide
Spec == Init /\ [][Next]_vars

NoAllowAfterExpiry == \A t \in allowed : t < expiresAt

\* 도달 확인: 허용된 적이 있고, 만료됐지만 아직 표시되지 않은 상태가 있다.
NeverLateMark == ~(allowed # {} /\ now >= expiresAt /\ status = "ACTIVE")
=============================================================================
