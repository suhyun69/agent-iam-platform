------------------------- MODULE R13_AccountDisable -------------------------
(* R13: 계정이 DISABLED인 동안 그 회원에게는 ALLOW로 내려진 인가 결정도,
   ACTIVE인 위임도 없다. *)
CONSTANTS Dlgs,
          EndOnDisable,  \* TRUE: 정지와 같은 트랜잭션에서 모든 위임을 끝낸다
          CheckAccount,  \* TRUE: 인가할 때 계정 상태도 확인한다
          LockOnConsent  \* TRUE: 동의할 때 계정 행을 잠그고 확인과 생성을 함께 한다

VARIABLES account, dlg,
          consenting,    \* 계정 확인은 끝났고 아직 위임을 만들지 않은 동의
          allowed        \* ALLOW 기록 [누구의 요청, 그때의 계정 상태]
vars == <<account, dlg, consenting, allowed>>

Callers == Dlgs \cup {"web"}   \* web은 회원이 직접 부른 요청

TypeOK ==
  /\ account \in {"ACTIVE", "DISABLED"}
  /\ dlg \in [Dlgs -> {"none", "ACTIVE", "REVOKED"}]
  /\ consenting \subseteq Dlgs
  /\ allowed \subseteq [caller: Callers, account: {"ACTIVE", "DISABLED"}]

Init ==
  /\ account = "ACTIVE" /\ dlg = [d \in Dlgs |-> "none"]
  /\ consenting = {} /\ allowed = {}

Consent(d) ==
  /\ LockOnConsent
  /\ account = "ACTIVE" /\ dlg[d] = "none"
  /\ dlg' = [dlg EXCEPT ![d] = "ACTIVE"]
  /\ UNCHANGED <<account, consenting, allowed>>

\* 잘못된 설계: 계정을 확인한 뒤 따로 위임을 만든다.
ConsentCheck(d) ==
  /\ ~LockOnConsent
  /\ account = "ACTIVE" /\ dlg[d] = "none"
  /\ consenting' = consenting \cup {d}
  /\ UNCHANGED <<account, dlg, allowed>>

ConsentSave(d) ==
  /\ d \in consenting
  /\ dlg' = [dlg EXCEPT ![d] = "ACTIVE"]
  /\ consenting' = consenting \ {d}
  /\ UNCHANGED <<account, allowed>>

Disable ==
  /\ account = "ACTIVE"
  /\ account' = "DISABLED"
  /\ dlg' = IF EndOnDisable
            THEN [d \in Dlgs |-> IF dlg[d] = "ACTIVE" THEN "REVOKED" ELSE dlg[d]]
            ELSE dlg
  /\ UNCHANGED <<consenting, allowed>>

Enable ==
  /\ account = "DISABLED"
  /\ account' = "ACTIVE"
  /\ UNCHANGED <<dlg, consenting, allowed>>

Decide(c) ==
  /\ CheckAccount => account = "ACTIVE"
  /\ IF c = "web" THEN TRUE ELSE dlg[c] = "ACTIVE"
  /\ allowed' = allowed \cup {[caller |-> c, account |-> account]}
  /\ UNCHANGED <<account, dlg, consenting>>

Next ==
  \/ Disable \/ Enable
  \/ \E d \in Dlgs : Consent(d) \/ ConsentCheck(d) \/ ConsentSave(d)
  \/ \E c \in Callers : Decide(c)
Spec == Init /\ [][Next]_vars

DisabledMeansNothing ==
  /\ \A a \in allowed : a.account = "ACTIVE"
  /\ account = "DISABLED" => \A d \in Dlgs : dlg[d] # "ACTIVE"

\* 도달 확인: 정지가 풀린 뒤 옛 위임은 끝나 있고 새 위임이 허용된다.
NeverReconnectedAfterEnable ==
  ~ \E d, e \in Dlgs : /\ dlg[d] = "REVOKED" /\ dlg[e] = "ACTIVE"
                       /\ [caller |-> e, account |-> "ACTIVE"] \in allowed
=============================================================================
