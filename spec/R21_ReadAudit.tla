--------------------------- MODULE R21_ReadAudit ---------------------------
(* R21: 프로필을 돌려준 모든 조회에는 응답 전에 커밋된 조회 감사가 있다. *)
EXTENDS Naturals
CONSTANTS Reqs,
          Design,        \* "auditfirst" / "respondfirst": 응답한 뒤 감사
                         \* "ignorefail": 감사에 실패해도 응답
          MaxCrashes

VARIABLES pc,            \* new, read, audited, responded, failed
          audited,       \* 감사가 커밋된 조회
          before,        \* 응답할 때 감사가 이미 커밋되어 있던 조회
          crashes
vars == <<pc, audited, before, crashes>>

TypeOK ==
  /\ pc \in [Reqs -> {"new", "read", "audited", "responded", "failed"}]
  /\ audited \subseteq Reqs /\ before \subseteq Reqs
  /\ crashes \in 0..MaxCrashes

Init ==
  /\ pc = [r \in Reqs |-> "new"]
  /\ audited = {} /\ before = {} /\ crashes = 0

Read(r) ==
  /\ pc[r] = "new" /\ pc' = [pc EXCEPT ![r] = "read"]
  /\ UNCHANGED <<audited, before, crashes>>

Audit(r) ==
  /\ pc[r] = "read" /\ Design # "respondfirst"
  /\ audited' = audited \cup {r}
  /\ pc' = [pc EXCEPT ![r] = "audited"]
  /\ UNCHANGED <<before, crashes>>

AuditFails(r) ==
  /\ pc[r] = "read" /\ Design # "respondfirst"
  /\ pc' = [pc EXCEPT ![r] = IF Design = "ignorefail" THEN "audited" ELSE "failed"]
  /\ UNCHANGED <<audited, before, crashes>>

Respond(r) ==
  /\ pc[r] = (IF Design = "respondfirst" THEN "read" ELSE "audited")
  /\ pc' = [pc EXCEPT ![r] = "responded"]
  /\ before' = IF r \in audited THEN before \cup {r} ELSE before
  /\ UNCHANGED <<audited, crashes>>

AuditLater(r) ==
  /\ Design = "respondfirst" /\ pc[r] = "responded" /\ r \notin audited
  /\ audited' = audited \cup {r}
  /\ UNCHANGED <<pc, before, crashes>>

Crash ==
  /\ crashes < MaxCrashes
  /\ crashes' = crashes + 1
  /\ pc' = [r \in Reqs |-> IF pc[r] \in {"read", "audited"} THEN "failed" ELSE pc[r]]
  /\ UNCHANGED <<audited, before>>

Next ==
  \/ Crash
  \/ \E r \in Reqs : Read(r) \/ Audit(r) \/ AuditFails(r) \/ Respond(r) \/ AuditLater(r)
Spec == Init /\ [][Next]_vars

RespondedHasPriorAudit == \A r \in Reqs : pc[r] = "responded" => r \in before

\* 도달 확인: 응답한 조회와, 감사만 남고 응답하지 못한 조회가 함께 있다.
NeverAuditWithoutResponse ==
  ~ \E r, o \in Reqs : pc[r] = "responded" /\ pc[o] = "failed" /\ o \in audited
=============================================================================
