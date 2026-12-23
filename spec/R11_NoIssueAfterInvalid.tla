---------------------- MODULE R11_NoIssueAfterInvalid ----------------------
(* R11: 위임이 유효하지 않게 된 뒤 그 위임으로 새로 발급된 토큰은 없다. *)
EXTENDS Naturals
CONSTANTS Reqs,          \* refresh 요청
          Design,        \* "atomic": 위임 행을 잠그고 확인과 발급을 한 트랜잭션에서 한다
                         \* "tokenonly": refresh token만 확인한다
                         \* "checkthenissue": 위임을 확인한 뒤 따로 발급한다
          MaxCrashes

VARIABLES valid,         \* 위임이 유효한가 (철회, 만료, 정지, 해제를 모두 나타낸다)
          rtLive,        \* DB의 refresh token이 살아 있는가
          blocking,      \* 철회 뒤 refresh token을 차단하려는 중
          pc,            \* new, checked, issued, rejected, lost
          issuedAfter,   \* 유효하지 않게 된 뒤 발급된 요청
          crashes
vars == <<valid, rtLive, blocking, pc, issuedAfter, crashes>>

TypeOK ==
  /\ valid \in BOOLEAN /\ rtLive \in BOOLEAN /\ blocking \in BOOLEAN
  /\ pc \in [Reqs -> {"new", "checked", "issued", "rejected", "lost"}]
  /\ issuedAfter \subseteq Reqs
  /\ crashes \in 0..MaxCrashes

Init ==
  /\ valid = TRUE /\ rtLive = TRUE /\ blocking = FALSE
  /\ pc = [r \in Reqs |-> "new"]
  /\ issuedAfter = {} /\ crashes = 0

\* 철회와 refresh token 차단은 따로 커밋될 수 있다. 안전한 설계는 그래도 지켜야 한다.
Invalidate ==
  /\ valid
  /\ valid' = FALSE /\ blocking' = TRUE
  /\ UNCHANGED <<rtLive, pc, issuedAfter, crashes>>

BlockRefreshToken ==
  /\ blocking
  /\ rtLive' = FALSE /\ blocking' = FALSE
  /\ UNCHANGED <<valid, pc, issuedAfter, crashes>>

Issue(r) ==
  /\ pc' = [pc EXCEPT ![r] = "issued"]
  /\ issuedAfter' = IF valid THEN issuedAfter ELSE issuedAfter \cup {r}

Refresh(r) ==
  /\ Design # "checkthenissue"
  /\ pc[r] = "new"
  /\ IF rtLive /\ (Design = "tokenonly" \/ valid)
     THEN Issue(r)
     ELSE pc' = [pc EXCEPT ![r] = "rejected"] /\ UNCHANGED issuedAfter
  /\ UNCHANGED <<valid, rtLive, blocking, crashes>>

CheckFirst(r) ==
  /\ Design = "checkthenissue"
  /\ pc[r] = "new"
  /\ pc' = [pc EXCEPT ![r] = IF valid /\ rtLive THEN "checked" ELSE "rejected"]
  /\ UNCHANGED <<valid, rtLive, blocking, issuedAfter, crashes>>

IssueLater(r) ==
  /\ pc[r] = "checked"
  /\ Issue(r)
  /\ UNCHANGED <<valid, rtLive, blocking, crashes>>

Crash ==
  /\ crashes < MaxCrashes
  /\ crashes' = crashes + 1
  /\ blocking' = FALSE
  /\ pc' = [r \in Reqs |-> IF pc[r] = "checked" THEN "lost" ELSE pc[r]]
  /\ UNCHANGED <<valid, rtLive, issuedAfter>>

Next ==
  \/ Invalidate \/ BlockRefreshToken \/ Crash
  \/ \E r \in Reqs : Refresh(r) \/ CheckFirst(r) \/ IssueLater(r)
Spec == Init /\ [][Next]_vars

NoRefreshAfterInvalid == issuedAfter = {}

\* 도달 확인: 철회 뒤 차단 전에 죽어 refresh token이 남았고, 요청은 거절된다.
NeverRejectedWithLiveToken ==
  ~(~valid /\ rtLive /\ ~blocking /\ \E r \in Reqs : pc[r] = "rejected")
=============================================================================
