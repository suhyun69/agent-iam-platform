---------------------------- MODULE R04_CodeOnce ----------------------------
(* R04: authorization code 하나로 성공한 토큰 발급은 최대 한 번이다. *)
EXTENDS Naturals
CONSTANTS Reqs,          \* 같은 code로 들어온 토큰 요청
          Atomic,        \* TRUE: 확인과 사용 표시를 조건부 UPDATE 하나로 한다
          MaxCrashes

VARIABLES pc,            \* new, checked, issued, rejected, lost
          used,          \* DB의 code 사용 표시
          issued,        \* 성공한 발급 횟수
          crashes
vars == <<pc, used, issued, crashes>>

TypeOK ==
  /\ pc \in [Reqs -> {"new", "checked", "issued", "rejected", "lost"}]
  /\ used \in BOOLEAN
  /\ issued \in Nat
  /\ crashes \in 0..MaxCrashes

Init ==
  /\ pc = [r \in Reqs |-> "new"]
  /\ used = FALSE
  /\ issued = 0
  /\ crashes = 0

Exchange(r) ==
  /\ Atomic
  /\ pc[r] = "new"
  /\ IF used
     THEN /\ pc' = [pc EXCEPT ![r] = "rejected"]
          /\ UNCHANGED <<used, issued>>
     ELSE /\ pc' = [pc EXCEPT ![r] = "issued"]
          /\ used' = TRUE
          /\ issued' = issued + 1
  /\ UNCHANGED crashes

\* 잘못된 설계: 먼저 읽고, 나중에 표시한다.
Check(r) ==
  /\ ~Atomic
  /\ pc[r] = "new"
  /\ pc' = [pc EXCEPT ![r] = IF used THEN "rejected" ELSE "checked"]
  /\ UNCHANGED <<used, issued, crashes>>

MarkAndIssue(r) ==
  /\ pc[r] = "checked"
  /\ pc' = [pc EXCEPT ![r] = "issued"]
  /\ used' = TRUE
  /\ issued' = issued + 1
  /\ UNCHANGED crashes

\* Auth가 죽으면 커밋하지 않은 요청은 사라진다.
Crash ==
  /\ crashes < MaxCrashes
  /\ crashes' = crashes + 1
  /\ pc' = [r \in Reqs |-> IF pc[r] = "checked" THEN "lost" ELSE pc[r]]
  /\ UNCHANGED <<used, issued>>

Next == Crash \/ \E r \in Reqs : Exchange(r) \/ Check(r) \/ MarkAndIssue(r)
Spec == Init /\ [][Next]_vars

CodeIssuesAtMostOnce == issued <= 1

\* 도달 확인: 하나는 발급되고 나머지는 거절된다.
NeverReplayRejected ==
  ~(issued = 1 /\ \E r \in Reqs : pc[r] = "rejected")
=============================================================================
