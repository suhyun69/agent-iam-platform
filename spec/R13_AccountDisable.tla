------------------------- MODULE R13_AccountDisable -------------------------
(* R13: 계정이 DISABLED인 동안 그 회원에게는 ALLOW로 내려진 인가 결정도,
   ACTIVE인 위임도 없다. 정지 전에 로그인한 session은 정지가 풀려도 쓸 수 없다. *)
CONSTANTS Dlgs, Sessions,
          EndOnDisable,  \* TRUE: 정지와 같은 트랜잭션에서 모든 위임을 끝낸다
          CheckAccount,  \* TRUE: 인가할 때 계정 상태도 확인한다
          LockOnConsent, \* TRUE: 동의할 때 계정 행을 잠그고 확인과 생성을 함께 한다
          EndSessions    \* TRUE: 정지하면 그 전의 로그인 session이 모두 무효가 된다

VARIABLES account, dlg,
          consenting,    \* 계정 확인은 끝났고 아직 위임을 만들지 않은 동의
          allowed,       \* ALLOW 기록 [누구의 요청, 그때의 계정 상태]
          login,         \* 로그인 session의 상태. stale은 정지 전에 로그인한 것이다
          used           \* 회원으로 받아들인 session의 그때 상태
vars == <<account, dlg, consenting, allowed, login, used>>

Callers == Dlgs \cup {"web"}   \* web은 회원이 직접 부른 요청

TypeOK ==
  /\ account \in {"ACTIVE", "DISABLED"}
  /\ dlg \in [Dlgs -> {"none", "ACTIVE", "REVOKED"}]
  /\ consenting \subseteq Dlgs
  /\ allowed \subseteq [caller: Callers, account: {"ACTIVE", "DISABLED"}]
  /\ login \in [Sessions -> {"none", "fresh", "stale"}]
  /\ used \subseteq {"fresh", "stale"}

Init ==
  /\ account = "ACTIVE" /\ dlg = [d \in Dlgs |-> "none"]
  /\ consenting = {} /\ allowed = {}
  /\ login = [s \in Sessions |-> "none"] /\ used = {}

\* 서버가 이 session을 로그인한 회원으로 받아들이는 조건.
Accepts(s) == IF EndSessions THEN login[s] = "fresh" ELSE login[s] # "none"

Login(s) ==
  /\ account = "ACTIVE" /\ login[s] = "none"
  /\ login' = [login EXCEPT ![s] = "fresh"]
  /\ UNCHANGED <<account, dlg, consenting, allowed, used>>

\* 연결 관리 API. 동의는 Consent에서 같은 조건을 본다.
Manage(s) ==
  /\ account = "ACTIVE" /\ Accepts(s)
  /\ used' = used \cup {login[s]}
  /\ UNCHANGED <<account, dlg, consenting, allowed, login>>

Consent(d, s) ==
  /\ LockOnConsent
  /\ account = "ACTIVE" /\ Accepts(s) /\ dlg[d] = "none"
  /\ dlg' = [dlg EXCEPT ![d] = "ACTIVE"]
  /\ used' = used \cup {login[s]}
  /\ UNCHANGED <<account, consenting, allowed, login>>

\* 잘못된 설계: 계정을 확인한 뒤 따로 위임을 만든다.
ConsentCheck(d) ==
  /\ ~LockOnConsent
  /\ account = "ACTIVE" /\ dlg[d] = "none"
  /\ consenting' = consenting \cup {d}
  /\ UNCHANGED <<account, dlg, allowed, login, used>>

ConsentSave(d) ==
  /\ d \in consenting
  /\ dlg' = [dlg EXCEPT ![d] = "ACTIVE"]
  /\ consenting' = consenting \ {d}
  /\ UNCHANGED <<account, allowed, login, used>>

Disable ==
  /\ account = "ACTIVE"
  /\ account' = "DISABLED"
  /\ dlg' = IF EndOnDisable
            THEN [d \in Dlgs |-> IF dlg[d] = "ACTIVE" THEN "REVOKED" ELSE dlg[d]]
            ELSE dlg
  /\ login' = [s \in Sessions |-> IF login[s] = "none" THEN "none" ELSE "stale"]
  /\ UNCHANGED <<consenting, allowed, used>>

Enable ==
  /\ account = "DISABLED"
  /\ account' = "ACTIVE"
  /\ UNCHANGED <<dlg, consenting, allowed, login, used>>

Decide(c) ==
  /\ CheckAccount => account = "ACTIVE"
  /\ IF c = "web" THEN TRUE ELSE dlg[c] = "ACTIVE"
  /\ allowed' = allowed \cup {[caller |-> c, account |-> account]}
  /\ UNCHANGED <<account, dlg, consenting, login, used>>

Next ==
  \/ Disable \/ Enable
  \/ \E s \in Sessions : Login(s) \/ Manage(s)
  \/ \E d \in Dlgs : \/ \E s \in Sessions : Consent(d, s)
                   \/ ConsentCheck(d) \/ ConsentSave(d)
  \/ \E c \in Callers : Decide(c)
Spec == Init /\ [][Next]_vars

DisabledMeansNothing ==
  /\ \A a \in allowed : a.account = "ACTIVE"
  /\ account = "DISABLED" => \A d \in Dlgs : dlg[d] # "ACTIVE"

OldLoginNeverUsed == "stale" \notin used

\* 도달 확인: 정지가 풀린 뒤 옛 위임은 끝나 있고 새 위임이 허용된다.
NeverReconnectedAfterEnable ==
  ~ \E d, e \in Dlgs : /\ dlg[d] = "REVOKED" /\ dlg[e] = "ACTIVE"
                       /\ [caller |-> e, account |-> "ACTIVE"] \in allowed
=============================================================================
