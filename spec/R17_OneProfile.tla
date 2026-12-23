--------------------------- MODULE R17_OneProfile ---------------------------
(* R17: 생성이 몇 번 시도되어도 한 회원에게 만들어진 프로필은 최대 하나이고,
   이미 있는 프로필을 초기값으로 덮어쓰지 않는다. *)
EXTENDS Naturals
CONSTANTS Reqs,          \* 프로필이 필요한 첫 요청들 (조회 또는 변경)
          Names,
          Design         \* "insertonce": 없을 때만 만드는 INSERT 하나
                         \* "checktheninsert": 유일 제약 없이 확인 뒤 만든다
                         \* "overwrite": 있으면 초기값으로 덮어쓴다

VARIABLES pc,            \* new, missing, ready, done
          rows,          \* 회원의 프로필 행 수
          name,          \* 저장된 표시명
          lastSet        \* 회원이 마지막으로 바꾼 표시명. none이면 바꾼 적 없음
vars == <<pc, rows, name, lastSet>>

TypeOK ==
  /\ pc \in [Reqs -> {"new", "missing", "ready", "done"}]
  /\ rows \in Nat
  /\ name \in Names \cup {"none", "default"}
  /\ lastSet \in Names \cup {"none"}

Init ==
  /\ pc = [r \in Reqs |-> "new"]
  /\ rows = 0 /\ name = "none" /\ lastSet = "none"

Ensure(r) ==
  /\ Design = "insertonce" /\ pc[r] = "new"
  /\ rows' = IF rows = 0 THEN 1 ELSE rows
  /\ name' = IF rows = 0 THEN "default" ELSE name
  /\ pc' = [pc EXCEPT ![r] = "ready"]
  /\ UNCHANGED lastSet

LookUp(r) ==
  /\ Design # "insertonce" /\ pc[r] = "new"
  /\ pc' = [pc EXCEPT ![r] = IF rows = 0 THEN "missing" ELSE "ready"]
  /\ UNCHANGED <<rows, name, lastSet>>

CreateMissing(r) ==
  /\ pc[r] = "missing"
  /\ rows' = IF Design = "overwrite" THEN 1 ELSE rows + 1
  /\ name' = "default"
  /\ pc' = [pc EXCEPT ![r] = "ready"]
  /\ UNCHANGED lastSet

Read(r) ==
  /\ pc[r] = "ready"
  /\ pc' = [pc EXCEPT ![r] = "done"]
  /\ UNCHANGED <<rows, name, lastSet>>

Update(r, n) ==
  /\ pc[r] = "ready"
  /\ name' = n /\ lastSet' = n
  /\ pc' = [pc EXCEPT ![r] = "done"]
  /\ UNCHANGED rows

Next ==
  \E r \in Reqs : \/ Ensure(r) \/ LookUp(r) \/ CreateMissing(r) \/ Read(r)
                  \/ \E n \in Names : Update(r, n)
Spec == Init /\ [][Next]_vars

AtMostOneProfile == rows <= 1
DefaultNeverOverwrites == lastSet # "none" => name = lastSet

\* 도달 확인: 변경이 끝난 뒤 다른 요청의 생성 시도도 지나갔다.
NeverAllDoneWithChange == ~(lastSet # "none" /\ \A r \in Reqs : pc[r] = "done")
=============================================================================
