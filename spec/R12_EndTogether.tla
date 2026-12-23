-------------------------- MODULE R12_EndTogether --------------------------
(* R12: 저장된 상태에서 연결과 그 위임은 항상 둘 다 ACTIVE이거나 둘 다 끝나 있다. *)
EXTENDS Naturals
CONSTANTS Conns,         \* 연결. 위임은 연결마다 하나다
          Atomic,        \* TRUE: 연결과 위임을 한 트랜잭션에서 바꾼다
          Causes,        \* 끝나는 이유
          MaxCrashes

VARIABLES conn, dlg,
          half,          \* 하나만 바꾸고 나머지를 바꾸려는 연결
          crashes
vars == <<conn, dlg, half, crashes>>

EndState(c) == IF c = "expire" THEN "EXPIRED" ELSE "REVOKED"

TypeOK ==
  /\ conn \in [Conns -> {"none", "ACTIVE", "DISCONNECTED"}]
  /\ dlg \in [Conns -> {"none", "ACTIVE", "REVOKED", "EXPIRED"}]
  /\ half \subseteq (Conns \X Causes)
  /\ crashes \in 0..MaxCrashes

Init ==
  /\ conn = [c \in Conns |-> "none"] /\ dlg = [c \in Conns |-> "none"]
  /\ half = {} /\ crashes = 0

Create(c) ==
  /\ conn[c] = "none"
  /\ conn' = [conn EXCEPT ![c] = "ACTIVE"]
  /\ dlg' = [dlg EXCEPT ![c] = "ACTIVE"]
  /\ UNCHANGED <<half, crashes>>

\* 연결 해제, 위임 철회, 만료 표시가 모두 이 액션이다.
End(c, cause) ==
  /\ Atomic
  /\ dlg[c] = "ACTIVE"
  /\ conn' = [conn EXCEPT ![c] = "DISCONNECTED"]
  /\ dlg' = [dlg EXCEPT ![c] = EndState(cause)]
  /\ UNCHANGED <<half, crashes>>

\* 잘못된 설계: 먼저 한쪽만 커밋한다.
EndFirstHalf(c, cause) ==
  /\ ~Atomic
  /\ conn[c] = "ACTIVE" /\ dlg[c] = "ACTIVE"
  /\ IF cause = "disconnect"
     THEN conn' = [conn EXCEPT ![c] = "DISCONNECTED"] /\ UNCHANGED dlg
     ELSE dlg' = [dlg EXCEPT ![c] = EndState(cause)] /\ UNCHANGED conn
  /\ half' = half \cup {<<c, cause>>}
  /\ UNCHANGED crashes

EndSecondHalf(c, cause) ==
  /\ <<c, cause>> \in half
  /\ conn' = [conn EXCEPT ![c] = "DISCONNECTED"]
  /\ dlg' = IF dlg[c] = "ACTIVE" THEN [dlg EXCEPT ![c] = EndState(cause)] ELSE dlg
  /\ half' = half \ {<<c, cause>>}
  /\ UNCHANGED crashes

Crash ==
  /\ crashes < MaxCrashes
  /\ crashes' = crashes + 1
  /\ half' = {}
  /\ UNCHANGED <<conn, dlg>>

Next ==
  \/ Crash
  \/ \E c \in Conns : Create(c)
       \/ \E cause \in Causes : End(c, cause) \/ EndFirstHalf(c, cause) \/ EndSecondHalf(c, cause)
Spec == Init /\ [][Next]_vars

EndTogether == \A c \in Conns : (conn[c] = "ACTIVE") <=> (dlg[c] = "ACTIVE")

\* 도달 확인: 철회로 끝난 것과 만료로 끝난 것이 함께 있다.
NeverBothEndings ==
  ~ \E c, e \in Conns : dlg[c] = "REVOKED" /\ dlg[e] = "EXPIRED"
=============================================================================
