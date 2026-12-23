--------------------------- MODULE R16_GrantAudit ---------------------------
(* R16: 커밋된 위임의 생성과 철회마다 그에 대응하는 인증 감사가 정확히 한 건 있다. *)
EXTENDS Naturals
CONSTANTS Dlgs,
          Design,        \* "atomic": 상태를 실제로 바꿀 때만, 같은 트랜잭션에서 감사한다
                         \* "later": 감사를 메모리 큐에 넣고 나중에 저장한다
                         \* "everyrequest": 이미 끝난 위임의 철회 요청도 감사한다
          MaxRevokes, MaxCrashes

VARIABLES status,
          created, revoked,   \* 저장된 감사의 수
          queue,              \* 아직 저장하지 않은 감사 <<위임, 종류>>
          revokes, crashes
vars == <<status, created, revoked, queue, revokes, crashes>>

TypeOK ==
  /\ status \in [Dlgs -> {"none", "ACTIVE", "REVOKED"}]
  /\ created \in [Dlgs -> Nat] /\ revoked \in [Dlgs -> Nat]
  /\ queue \subseteq (Dlgs \X {"create", "revoke"})
  /\ revokes \in 0..MaxRevokes /\ crashes \in 0..MaxCrashes

Init ==
  /\ status = [d \in Dlgs |-> "none"]
  /\ created = [d \in Dlgs |-> 0] /\ revoked = [d \in Dlgs |-> 0]
  /\ queue = {} /\ revokes = 0 /\ crashes = 0

Create(d) ==
  /\ status[d] = "none"
  /\ status' = [status EXCEPT ![d] = "ACTIVE"]
  /\ IF Design = "later"
     THEN queue' = queue \cup {<<d, "create">>} /\ UNCHANGED created
     ELSE created' = [created EXCEPT ![d] = @ + 1] /\ UNCHANGED queue
  /\ UNCHANGED <<revoked, revokes, crashes>>

\* 회원, client의 폐기, 재사용 탐지, 연결 해제, 계정 정지가 겹쳐 올 수 있다.
Revoke(d) ==
  /\ revokes < MaxRevokes
  /\ status[d] # "none"
  /\ revokes' = revokes + 1
  /\ status' = [status EXCEPT ![d] = "REVOKED"]
  /\ LET changed == status[d] = "ACTIVE"
     IN CASE Design = "later" ->
               /\ queue' = IF changed THEN queue \cup {<<d, "revoke">>} ELSE queue
               /\ UNCHANGED revoked
          [] Design = "atomic" ->
               /\ revoked' = IF changed THEN [revoked EXCEPT ![d] = @ + 1] ELSE revoked
               /\ UNCHANGED queue
          [] Design = "everyrequest" ->
               /\ revoked' = [revoked EXCEPT ![d] = @ + 1]
               /\ UNCHANGED queue
  /\ UNCHANGED <<created, crashes>>

Flush ==
  \E q \in queue :
    /\ queue' = queue \ {q}
    /\ IF q[2] = "create"
       THEN created' = [created EXCEPT ![q[1]] = @ + 1] /\ UNCHANGED revoked
       ELSE revoked' = [revoked EXCEPT ![q[1]] = @ + 1] /\ UNCHANGED created
    /\ UNCHANGED <<status, revokes, crashes>>

Crash ==
  /\ crashes < MaxCrashes
  /\ crashes' = crashes + 1
  /\ queue' = {}
  /\ UNCHANGED <<status, created, revoked, revokes>>

Next == Flush \/ Crash \/ \E d \in Dlgs : Create(d) \/ Revoke(d)
Spec == Init /\ [][Next]_vars

\* 큐에 남아 곧 저장될 감사는 있는 것으로 친다. 죽어서 잃어버린 것만 잡는다.
Pending(d, kind) == IF <<d, kind>> \in queue THEN 1 ELSE 0
GrantChangeHasOneAudit ==
  \A d \in Dlgs :
    /\ created[d] + Pending(d, "create") = (IF status[d] = "none" THEN 0 ELSE 1)
    /\ revoked[d] + Pending(d, "revoke") = (IF status[d] = "REVOKED" THEN 1 ELSE 0)

\* 도달 확인: 같은 위임에 철회가 두 번 왔다.
NeverRevokedTwice == ~(revokes = 2 /\ \A d \in Dlgs : status[d] # "ACTIVE" /\ created[d] = 1)
=============================================================================
