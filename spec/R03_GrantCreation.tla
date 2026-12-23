------------------------- MODULE R03_GrantCreation -------------------------
(* R03 연결과 위임 생성: 발급된 모든 authorization code와 MCP 토큰은,
   같은 트랜잭션에서 만든 연결과 위임에 grant binding으로 정확히 하나씩 이어져 있다. *)
EXTENDS Naturals, FiniteSets
CONSTANTS Auths,         \* OAuth authorization. 같은 회원과 client의 재연결도 각각 하나다
          Design,        \* "atomic" / "split": code를 먼저 저장 / "reuse": 기존 연결 재사용
          MaxCrashes

VARIABLES pc,            \* new, saving(나눠 저장하는 중), aborted, coded, tokened
          conns,         \* 만들어진 연결. by는 만든 authorization
          dlgs,          \* 만들어진 위임 [by, conn]
          bindings,      \* <<authorization, 위임을 만든 authorization>>
          crashes
vars == <<pc, conns, dlgs, bindings, crashes>>

TypeOK ==
  /\ pc \in [Auths -> {"new", "saving", "aborted", "coded", "tokened"}]
  /\ conns \subseteq Auths
  /\ dlgs \subseteq [by: Auths, conn: Auths]
  /\ bindings \subseteq (Auths \X Auths)
  /\ crashes \in 0..MaxCrashes

Init ==
  /\ pc = [a \in Auths |-> "new"]
  /\ conns = {}
  /\ dlgs = {}
  /\ bindings = {}
  /\ crashes = 0

\* 회원이 동의하면 authorization, 연결, 위임, binding을 한 트랜잭션에 저장한다.
Consent(a) ==
  /\ pc[a] = "new"
  /\ Design # "split"
  /\ LET c == IF Design = "reuse" /\ conns # {} THEN CHOOSE x \in conns : TRUE ELSE a
     IN  /\ conns' = conns \cup {c}
         /\ dlgs' = dlgs \cup {[by |-> a, conn |-> c]}
  /\ bindings' = bindings \cup {<<a, a>>}
  /\ pc' = [pc EXCEPT ![a] = "coded"]
  /\ UNCHANGED crashes

\* 잘못된 설계: 프레임워크가 code를 먼저 커밋하고 위임은 다음 트랜잭션에서 만든다.
SaveCodeFirst(a) ==
  /\ Design = "split"
  /\ pc[a] = "new"
  /\ pc' = [pc EXCEPT ![a] = "saving"]
  /\ UNCHANGED <<conns, dlgs, bindings, crashes>>

SaveGrantLater(a) ==
  /\ pc[a] = "saving"
  /\ conns' = conns \cup {a}
  /\ dlgs' = dlgs \cup {[by |-> a, conn |-> a]}
  /\ bindings' = bindings \cup {<<a, a>>}
  /\ pc' = [pc EXCEPT ![a] = "coded"]
  /\ UNCHANGED crashes

\* Auth가 죽는다. 저장하던 요청은 남은 단계를 잃지만, 커밋된 code는 그대로 통한다.
Crash ==
  /\ crashes < MaxCrashes
  /\ crashes' = crashes + 1
  /\ pc' = [a \in Auths |->
              CASE pc[a] = "saving" -> "coded"
                [] OTHER -> pc[a]]
  /\ UNCHANGED <<conns, dlgs, bindings>>

\* 커밋 전에 실패하면 모두 롤백된다. code도 없다.
Abort(a) ==
  /\ pc[a] = "new"
  /\ pc' = [pc EXCEPT ![a] = "aborted"]
  /\ UNCHANGED <<conns, dlgs, bindings, crashes>>

IssueToken(a) ==
  /\ pc[a] = "coded"
  /\ pc' = [pc EXCEPT ![a] = "tokened"]
  /\ UNCHANGED <<conns, dlgs, bindings, crashes>>

Next ==
  \/ Crash
  \/ \E a \in Auths : Consent(a) \/ SaveCodeFirst(a) \/ SaveGrantLater(a)
                      \/ Abort(a) \/ IssueToken(a)
Spec == Init /\ [][Next]_vars

IssuedHasOneGrant ==
  \A a \in Auths : pc[a] \in {"coded", "tokened"} =>
    LET bs == {b \in bindings : b[1] = a}
    IN  /\ Cardinality(bs) = 1
        /\ \A b \in bs :
             LET ds == {d \in dlgs : d.by = b[2]}
             IN  /\ Cardinality(ds) = 1
                 /\ \A d \in ds : d.by = a /\ d.conn = a /\ a \in conns

\* 도달 확인: 모든 authorization이 토큰까지 받는다.
NeverAllTokened == \E a \in Auths : pc[a] # "tokened"
=============================================================================
