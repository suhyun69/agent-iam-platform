------------------------- MODULE R09_TerminalState -------------------------
(* R09: 한 번 REVOKED나 EXPIRED가 된 위임의 상태는 그 뒤로 바뀌지 않는다. *)
CONSTANTS Dlgs,
          Reconnect,     \* "new": 새 위임을 만든다 / "reuse": 끝난 위임을 다시 켠다
          Guarded        \* TRUE: status가 ACTIVE일 때만 바꾸는 조건부 UPDATE

VARIABLES status
vars == <<status>>
Terminal == {"REVOKED", "EXPIRED"}

TypeOK == status \in [Dlgs -> {"none", "ACTIVE"} \cup Terminal]
Init == status = [d \in Dlgs |-> "none"]

Create(d) == status[d] = "none" /\ status' = [status EXCEPT ![d] = "ACTIVE"]

\* 이미 끝난 위임의 철회는 상태를 그대로 두고 성공으로 답한다.
Revoke(d) ==
  /\ status[d] # "none"
  /\ status' = IF Guarded /\ status[d] # "ACTIVE"
               THEN status ELSE [status EXCEPT ![d] = "REVOKED"]

MarkExpired(d) == status[d] = "ACTIVE" /\ status' = [status EXCEPT ![d] = "EXPIRED"]

\* refresh는 위임 상태를 바꾸지 않는다.
Refresh(d) == status[d] = "ACTIVE" /\ UNCHANGED status

\* 잘못된 설계: 같은 client의 재연결이 끝난 위임을 다시 켠다.
Reactivate(d) ==
  /\ Reconnect = "reuse"
  /\ status[d] \in Terminal
  /\ status' = [status EXCEPT ![d] = "ACTIVE"]

Next == \E d \in Dlgs : Create(d) \/ Revoke(d) \/ MarkExpired(d) \/ Refresh(d) \/ Reactivate(d)
Spec == Init /\ [][Next]_vars

TerminalIsFinal ==
  [][\A d \in Dlgs : status[d] \in Terminal => status'[d] = status[d]]_vars

\* 도달 확인: 위임 하나가 끝난 뒤 새 위임이 생긴다.
NeverReconnected ==
  ~ \E d, e \in Dlgs : status[d] \in Terminal /\ status[e] = "ACTIVE"
=============================================================================
