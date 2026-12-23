------------------------- MODULE R05_ScopeNarrowing -------------------------
(* R05: 실행된 모든 위임 요청에 필요한 scope는 외부 토큰, 위임, 호출 서비스의
   허용 목록, 교환 요청의 scope에 모두 들어 있다. *)
CONSTANTS Scopes,
          Exchange       \* "intersect": 네 집합의 교집합 / "requested": 요청 그대로
                         \* "nocaller": 호출 서비스의 허용 목록을 빠뜨림

VARIABLES external, delegated, caller, requested,   \* 네 scope 집합
          need,          \* 이 작업에 필요한 scope
          internal,      \* 발급된 내부 토큰의 scope
          pc             \* called, exchanged, executed, denied
vars == <<external, delegated, caller, requested, need, internal, pc>>
inputs == <<external, delegated, caller, requested, need>>

TypeOK ==
  /\ external \subseteq Scopes /\ delegated \subseteq Scopes
  /\ caller \subseteq Scopes /\ requested \subseteq Scopes
  /\ internal \subseteq Scopes
  /\ need \in Scopes
  /\ pc \in {"called", "exchanged", "executed", "denied"}

Init ==
  /\ external \in SUBSET Scopes /\ delegated \in SUBSET Scopes
  /\ caller \in SUBSET Scopes /\ requested \in SUBSET Scopes
  /\ need \in Scopes
  /\ internal = {}
  /\ pc = "called"

ExchangeToken ==
  /\ pc = "called"
  /\ internal' = CASE Exchange = "intersect" -> external \cap delegated \cap caller \cap requested
                   [] Exchange = "nocaller"  -> external \cap delegated \cap requested
                   [] Exchange = "requested" -> requested
  /\ pc' = "exchanged"
  /\ UNCHANGED inputs

\* Member API는 토큰 scope와 DB의 위임 scope를 모두 확인한다.
Execute ==
  /\ pc = "exchanged"
  /\ pc' = IF need \in internal /\ need \in delegated THEN "executed" ELSE "denied"
  /\ UNCHANGED <<inputs, internal>>

Next == ExchangeToken \/ Execute
Spec == Init /\ [][Next]_vars

NoPrivilegeEscalation ==
  pc = "executed" => need \in external \cap delegated \cap caller \cap requested

NeverExecuted == pc # "executed"
=============================================================================
