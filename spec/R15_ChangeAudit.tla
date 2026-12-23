-------------------------- MODULE R15_ChangeAudit --------------------------
(* R15: 커밋된 프로필 변경과 성공으로 기록된 변경 감사는 일대일로 대응한다. *)
EXTENDS Naturals
CONSTANTS Reqs,
          Design,        \* "atomic" / "auditlater": 변경 뒤 감사 / "auditfirst": 감사 뒤 변경
          MaxCrashes

VARIABLES pc,            \* new, half(하나만 커밋됨), done, rolledback, lost
          changes, audits,   \* 요청마다 커밋된 변경과 감사의 수
          crashes
vars == <<pc, changes, audits, crashes>>

TypeOK ==
  /\ pc \in [Reqs -> {"new", "half", "done", "rolledback", "lost"}]
  /\ changes \in [Reqs -> Nat] /\ audits \in [Reqs -> Nat]
  /\ crashes \in 0..MaxCrashes

Init ==
  /\ pc = [r \in Reqs |-> "new"]
  /\ changes = [r \in Reqs |-> 0] /\ audits = [r \in Reqs |-> 0]
  /\ crashes = 0

Commit(r) ==
  /\ Design = "atomic" /\ pc[r] = "new"
  /\ changes' = [changes EXCEPT ![r] = @ + 1]
  /\ audits' = [audits EXCEPT ![r] = @ + 1]
  /\ pc' = [pc EXCEPT ![r] = "done"]
  /\ UNCHANGED crashes

\* 커밋 전에 실패하면 변경도 감사도 남지 않는다.
Rollback(r) ==
  /\ pc[r] = "new"
  /\ pc' = [pc EXCEPT ![r] = "rolledback"]
  /\ UNCHANGED <<changes, audits, crashes>>

FirstCommit(r) ==
  /\ Design # "atomic" /\ pc[r] = "new"
  /\ IF Design = "auditlater"
     THEN changes' = [changes EXCEPT ![r] = @ + 1] /\ UNCHANGED audits
     ELSE audits' = [audits EXCEPT ![r] = @ + 1] /\ UNCHANGED changes
  /\ pc' = [pc EXCEPT ![r] = "half"]
  /\ UNCHANGED crashes

SecondCommit(r) ==
  /\ pc[r] = "half"
  /\ IF Design = "auditlater"
     THEN audits' = [audits EXCEPT ![r] = @ + 1] /\ UNCHANGED changes
     ELSE changes' = [changes EXCEPT ![r] = @ + 1] /\ UNCHANGED audits
  /\ pc' = [pc EXCEPT ![r] = "done"]
  /\ UNCHANGED crashes

Crash ==
  /\ crashes < MaxCrashes
  /\ crashes' = crashes + 1
  /\ pc' = [r \in Reqs |-> IF pc[r] = "half" THEN "lost" ELSE pc[r]]
  /\ UNCHANGED <<changes, audits>>

Next ==
  \/ Crash
  \/ \E r \in Reqs : Commit(r) \/ Rollback(r) \/ FirstCommit(r) \/ SecondCommit(r)
Spec == Init /\ [][Next]_vars

\* 두 커밋 사이의 짧은 불일치는 눈감아 주고, 끝난 뒤에도 남는 불일치만 잡는다.
AuditMatchesEffect == \A r \in Reqs : pc[r] # "half" => changes[r] = audits[r]

NeverCommitAndRollback ==
  ~ \E r, o \in Reqs : pc[r] = "done" /\ pc[o] = "rolledback"
=============================================================================
