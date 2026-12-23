------------------------ MODULE R01_MemberIsolation ------------------------
(* R01 회원 격리: 실행된 모든 요청에서 읽거나 바꾼 프로필의 소유자는
   그 요청에서 인가된 subject와 같다. *)
CONSTANTS Members, Reqs,
          OwnerFrom      \* "subject": 검증된 토큰의 sub / "input": 요청에 적힌 회원 ID

VARIABLES pc,            \* 요청의 진행: new, sent, allowed, done
          sub,           \* 검증된 토큰의 subject
          input,         \* 요청에 적힌, 믿을 수 없는 회원 ID
          executed       \* 실행 기록 [req, sub, owner]
vars == <<pc, sub, input, executed>>

TypeOK ==
  /\ pc \in [Reqs -> {"new", "sent", "allowed", "done"}]
  /\ sub \in [Reqs -> Members]
  /\ input \in [Reqs -> Members]
  /\ executed \subseteq [req: Reqs, sub: Members, owner: Members]

Init ==
  /\ pc = [r \in Reqs |-> "new"]
  /\ sub \in [Reqs -> Members]
  /\ input \in [Reqs -> Members]
  /\ executed = {}

Send(r) ==
  /\ pc[r] = "new"
  /\ pc' = [pc EXCEPT ![r] = "sent"]
  /\ UNCHANGED <<sub, input, executed>>

\* 인가는 subject에 대해 내려진다.
Authorize(r) ==
  /\ pc[r] = "sent"
  /\ pc' = [pc EXCEPT ![r] = "allowed"]
  /\ UNCHANGED <<sub, input, executed>>

Execute(r) ==
  /\ pc[r] = "allowed"
  /\ LET owner == IF OwnerFrom = "subject" THEN sub[r] ELSE input[r]
     IN  executed' = executed \cup {[req |-> r, sub |-> sub[r], owner |-> owner]}
  /\ pc' = [pc EXCEPT ![r] = "done"]
  /\ UNCHANGED <<sub, input>>

Next == \E r \in Reqs : Send(r) \/ Authorize(r) \/ Execute(r)
Spec == Init /\ [][Next]_vars

NoCrossMemberExecution == \A e \in executed : e.owner = e.sub

\* 도달 확인: 두 회원의 요청이 모두 실행되는 상태가 있어야 한다.
NeverBothExecuted == Members # {e.sub : e \in executed}
=============================================================================
