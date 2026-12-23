--------------------------- MODULE R14_AtMostOnce ---------------------------
(* R14: 회원, 호출 주체, 작업, 멱등 키가 모두 같은 요청들이 커밋한 변경은
   최대 한 번이다. *)
EXTENDS Naturals, FiniteSets
CONSTANTS Reqs, Keys,    \* Keys는 (회원, 호출 주체, 작업, 멱등 키) 묶음이다
          Payloads,
          Design,        \* "atomic": 변경과 결과를 한 트랜잭션에, 키는 유일하게
                         \* "checkthensave": 키를 확인한 뒤 따로 변경한다
                         \* "resultlater": 변경을 커밋한 뒤 결과를 따로 저장한다
          MaxCrashes

VARIABLES key, payload,  \* 요청의 내용
          pc,            \* new, checked, saving, ok, conflict
          saved,         \* 키마다 저장된 결과. none이면 없음
          reply,         \* 요청이 받은 결과
          effects,       \* 키마다 커밋된 변경 횟수
          crashes
vars == <<key, payload, pc, saved, reply, effects, crashes>>

TypeOK ==
  /\ key \in [Reqs -> Keys] /\ payload \in [Reqs -> Payloads]
  /\ pc \in [Reqs -> {"new", "checked", "saving", "ok", "conflict"}]
  /\ saved \in [Keys -> Payloads \cup {"none"}]
  /\ reply \in [Reqs -> Payloads \cup {"none"}]
  /\ effects \in [Keys -> Nat]
  /\ crashes \in 0..MaxCrashes

Init ==
  /\ key \in [Reqs -> Keys] /\ payload \in [Reqs -> Payloads]
  /\ pc = [r \in Reqs |-> "new"]
  /\ saved = [k \in Keys |-> "none"] /\ reply = [r \in Reqs |-> "none"]
  /\ effects = [k \in Keys |-> 0]
  /\ crashes = 0

\* 이미 저장된 키: 내용이 같으면 처음 결과, 다르면 오류.
Replay(r) ==
  /\ pc[r] = "new" /\ saved[key[r]] # "none"
  /\ IF saved[key[r]] = payload[r]
     THEN /\ pc' = [pc EXCEPT ![r] = "ok"]
          /\ reply' = [reply EXCEPT ![r] = saved[key[r]]]
     ELSE pc' = [pc EXCEPT ![r] = "conflict"] /\ UNCHANGED reply
  /\ UNCHANGED <<key, payload, saved, effects, crashes>>

Save(r) ==
  /\ saved' = [saved EXCEPT ![key[r]] = payload[r]]
  /\ reply' = [reply EXCEPT ![r] = payload[r]]
  /\ pc' = [pc EXCEPT ![r] = "ok"]

Apply(r) == effects' = [effects EXCEPT ![key[r]] = @ + 1]

\* 유일 제약이 있는 INSERT가 동시 요청을 줄 세운다.
Commit(r) ==
  /\ Design = "atomic"
  /\ pc[r] = "new" /\ saved[key[r]] = "none"
  /\ Save(r) /\ Apply(r)
  /\ UNCHANGED <<key, payload, crashes>>

CheckKey(r) ==
  /\ Design = "checkthensave"
  /\ pc[r] = "new" /\ saved[key[r]] = "none"
  /\ pc' = [pc EXCEPT ![r] = "checked"]
  /\ UNCHANGED <<key, payload, saved, reply, effects, crashes>>

CommitChecked(r) ==
  /\ pc[r] = "checked"
  /\ Save(r) /\ Apply(r)
  /\ UNCHANGED <<key, payload, crashes>>

ApplyOnly(r) ==
  /\ Design = "resultlater"
  /\ \A o \in Reqs : pc[o] # "saving"      \* 동시 요청은 막았다고 가정한다
  /\ pc[r] = "new" /\ saved[key[r]] = "none"
  /\ Apply(r)
  /\ pc' = [pc EXCEPT ![r] = "saving"]
  /\ UNCHANGED <<key, payload, saved, reply, crashes>>

SaveResult(r) ==
  /\ pc[r] = "saving"
  /\ Save(r)
  /\ UNCHANGED <<key, payload, effects, crashes>>

\* Member가 죽거나 응답이 사라진다. 결과를 모르는 client는 같은 요청을 다시 보낸다.
CrashAndRetry ==
  /\ crashes < MaxCrashes
  /\ crashes' = crashes + 1
  /\ pc' = [r \in Reqs |-> "new"]
  /\ reply' = [r \in Reqs |-> "none"]
  /\ UNCHANGED <<key, payload, saved, effects>>

Next ==
  \/ CrashAndRetry
  \/ \E r \in Reqs : Replay(r) \/ Commit(r) \/ CheckKey(r) \/ CommitChecked(r)
                     \/ ApplyOnly(r) \/ SaveResult(r)
Spec == Init /\ [][Next]_vars

AtMostOnceEffect == \A k \in Keys : effects[k] <= 1

\* 정한 것: 같은 키로 성공한 요청은 모두 처음 결과를 받는다.
SameKeySameResult ==
  \A r, o \in Reqs :
    (pc[r] = "ok" /\ pc[o] = "ok" /\ key[r] = key[o]) => reply[r] = reply[o]

\* 도달 확인: 재시도가 처음 결과를 받고, 내용이 다른 요청은 오류를 받는다.
NeverReplayAndConflict ==
  ~(/\ crashes = 1
    /\ \E r, o, x \in Reqs :
         /\ r # o /\ key[r] = key[o] /\ key[o] = key[x]
         /\ pc[r] = "ok" /\ pc[o] = "ok" /\ pc[x] = "conflict")
=============================================================================
