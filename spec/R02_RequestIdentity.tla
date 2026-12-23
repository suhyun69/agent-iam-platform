------------------------ MODULE R02_RequestIdentity ------------------------
(* R02 요청 신원의 출처: 실행된 모든 위임 요청의 회원, 연결, client, 위임은
   그 HTTP 요청에 실린 토큰이 가리키는 위임의 DB 기록과 모두 일치한다. *)
CONSTANTS Dlgs, Members, Clients, Reqs,
          IdentityFrom,  \* "token": 요청의 토큰 / "session": MCP session을 연 신원
          CheckClaims    \* TRUE: 토큰의 claim을 DB 기록과 대조한다

VARIABLES grant,         \* DB의 위임 기록. 연결은 위임마다 하나이므로 위임 ID로 나타낸다
          session,       \* MCP session을 연 신원 (없으면 빈 집합)
          token,         \* 요청에 실린 토큰의 claim
          pc,
          executed       \* [token가 가리킨 위임, 실제로 쓴 신원]
vars == <<grant, session, token, pc, executed>>

Identity == [dlg: Dlgs, conn: Dlgs, member: Members, client: Clients]
Record(d) == [dlg |-> d, conn |-> d, member |-> grant[d].member, client |-> grant[d].client]

TypeOK ==
  /\ grant \in [Dlgs -> [member: Members, client: Clients]]
  /\ session \in SUBSET Identity
  /\ token \in [Reqs -> Identity]
  /\ pc \in [Reqs -> {"new", "done", "rejected"}]
  /\ executed \subseteq [dlg: Dlgs, used: Identity]

Init ==
  /\ grant \in [Dlgs -> [member: Members, client: Clients]]
  /\ session = {}
  /\ token \in [Reqs -> Identity]
  /\ pc = [r \in Reqs |-> "new"]
  /\ executed = {}

OpenSession(d) ==
  /\ session = {}
  /\ session' = {Record(d)}
  /\ UNCHANGED <<grant, token, pc, executed>>

\* 여러 회원의 요청이 같은 session으로 들어올 수 있다.
Call(r) ==
  /\ pc[r] = "new"
  /\ session # {}
  /\ LET used == IF IdentityFrom = "token" THEN token[r] ELSE CHOOSE i \in session : TRUE
         ok   == ~CheckClaims \/ token[r] = Record(token[r].dlg)
     IN IF ok
        THEN /\ executed' = executed \cup {[dlg |-> token[r].dlg, used |-> used]}
             /\ pc' = [pc EXCEPT ![r] = "done"]
        ELSE /\ pc' = [pc EXCEPT ![r] = "rejected"]
             /\ UNCHANGED executed
  /\ UNCHANGED <<grant, session, token>>

Next == (\E d \in Dlgs : OpenSession(d)) \/ (\E r \in Reqs : Call(r))
Spec == Init /\ [][Next]_vars

IdentityMatchesGrant == \A e \in executed : e.used = Record(e.dlg)

\* 도달 확인: 한 session에서 서로 다른 회원의 요청이 모두 실행된다.
NeverMixedSession ==
  ~ \E e1, e2 \in executed : e1.used.member # e2.used.member
=============================================================================
