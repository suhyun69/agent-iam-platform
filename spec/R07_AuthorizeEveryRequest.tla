--------------------- MODULE R07_AuthorizeEveryRequest ---------------------
(* R07: 실행된 모든 요청에는 바로 그 요청에 대해 Auth가 내린 ALLOW 결정이 있다. *)
CONSTANTS Reqs,
          OnTimeout,     \* "deny": 거절 / "allow": 허용(fail-open)
          UseCache       \* TRUE: 다른 요청이 받은 ALLOW를 재사용한다

VARIABLES authUp,
          valid,         \* 지금 위임이 유효한가
          decision,      \* Auth가 그 요청에 내린 결정: none, allow, deny
          pc             \* new, asked, executed, denied
vars == <<authUp, valid, decision, pc>>

TypeOK ==
  /\ authUp \in BOOLEAN /\ valid \in BOOLEAN
  /\ decision \in [Reqs -> {"none", "allow", "deny"}]
  /\ pc \in [Reqs -> {"new", "asked", "executed", "denied"}]

Init ==
  /\ authUp = TRUE /\ valid = TRUE
  /\ decision = [r \in Reqs |-> "none"]
  /\ pc = [r \in Reqs |-> "new"]

Ask(r) ==
  /\ pc[r] = "new"
  /\ pc' = [pc EXCEPT ![r] = "asked"]
  /\ UNCHANGED <<authUp, valid, decision>>

Decide(r) ==
  /\ authUp
  /\ pc[r] = "asked" /\ decision[r] = "none"
  /\ decision' = [decision EXCEPT ![r] = IF valid THEN "allow" ELSE "deny"]
  /\ UNCHANGED <<authUp, valid, pc>>

\* 결정이 Member에 도착한다.
Receive(r) ==
  /\ pc[r] = "asked" /\ decision[r] # "none"
  /\ pc' = [pc EXCEPT ![r] = IF decision[r] = "allow" THEN "executed" ELSE "denied"]
  /\ UNCHANGED <<authUp, valid, decision>>

\* 요청이나 응답이 사라지거나 늦는다. 결정이 났는지 Member는 모른다.
Timeout(r) ==
  /\ pc[r] = "asked"
  /\ pc' = [pc EXCEPT ![r] = IF OnTimeout = "allow" THEN "executed" ELSE "denied"]
  /\ UNCHANGED <<authUp, valid, decision>>

\* 잘못된 설계: 앞 요청의 ALLOW를 캐시에서 꺼내 쓴다.
UseCachedAllow(r) ==
  /\ UseCache
  /\ pc[r] = "new"
  /\ \E o \in Reqs : pc[o] = "executed"
  /\ pc' = [pc EXCEPT ![r] = "executed"]
  /\ UNCHANGED <<authUp, valid, decision>>

AuthDown == authUp /\ authUp' = FALSE /\ UNCHANGED <<valid, decision, pc>>
AuthUp   == ~authUp /\ authUp' = TRUE /\ UNCHANGED <<valid, decision, pc>>
Invalidate == valid /\ valid' = FALSE /\ UNCHANGED <<authUp, decision, pc>>

Next ==
  \/ AuthDown \/ AuthUp \/ Invalidate
  \/ \E r \in Reqs : Ask(r) \/ Decide(r) \/ Receive(r) \/ Timeout(r) \/ UseCachedAllow(r)
Spec == Init /\ [][Next]_vars

ExecutedHasOwnAllow == \A r \in Reqs : pc[r] = "executed" => decision[r] = "allow"

NeverExecuted == \A r \in Reqs : pc[r] # "executed"
=============================================================================
