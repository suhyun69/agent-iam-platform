------------------------- MODULE R19_ReuseEndsGrant -------------------------
(* R19: 이미 쓴 authorization code나 refresh token이 다시 와서 거절되었다면
   그 위임은 끝난 상태다. 0번 토큰이 authorization code, 1번부터 refresh token이다. *)
EXTENDS Naturals
CONSTANTS Parties,       \* 정상 client와 탈취범
          MaxGen,
          Design,        \* "endgrant": 거절과 철회를 한 트랜잭션에서 / "rejectonly" / "endlater"
                         \* / "forgetactive": 위임이 끝나기 전에도 쓴 토큰의 기록을 지운다
          MaxCrashes

VARIABLES dlg,           \* ACTIVE, REVOKED
          current,       \* 지금 쓸 수 있는 토큰 번호
          known,         \* 각자 가진 토큰 번호
          rejected,      \* 재사용이 거절된 적이 있는가
          ending,        \* 거절은 했고 철회는 아직인 상태
          forgotten,     \* 쓴 기록을 지워 재사용인지 알 수 없는 토큰 번호
          crashes
vars == <<dlg, current, known, rejected, ending, forgotten, crashes>>

TypeOK ==
  /\ dlg \in {"ACTIVE", "REVOKED"}
  /\ current \in 0..MaxGen
  /\ known \in [Parties -> SUBSET (0..MaxGen)]
  /\ rejected \in BOOLEAN /\ ending \in BOOLEAN
  /\ forgotten \subseteq 0..MaxGen
  /\ crashes \in 0..MaxCrashes

Init ==
  /\ dlg = "ACTIVE" /\ current = 0
  /\ known = [p \in Parties |-> IF p = "client" THEN {0} ELSE {}]
  /\ rejected = FALSE /\ ending = FALSE /\ forgotten = {} /\ crashes = 0

Steal(g) ==
  /\ g \in known["client"]
  /\ known' = [known EXCEPT !["thief"] = @ \cup {g}]
  /\ UNCHANGED <<dlg, current, rejected, ending, forgotten, crashes>>

\* 정상 교체. 응답이 사라지면 새 토큰을 아무도 받지 못한다.
Rotate(p) ==
  /\ dlg = "ACTIVE" /\ current \in known[p] /\ current < MaxGen
  /\ current' = current + 1
  /\ \/ known' = [known EXCEPT ![p] = @ \cup {current + 1}]
     \/ UNCHANGED known
  /\ UNCHANGED <<dlg, rejected, ending, forgotten, crashes>>

Reuse(p, g) ==
  /\ g \in known[p] /\ g < current
  /\ rejected' = TRUE
  /\ dlg' = IF Design \in {"endgrant", "forgetactive"} /\ g \notin forgotten
            THEN "REVOKED" ELSE dlg
  /\ ending' = (Design = "endlater" /\ dlg = "ACTIVE")
  /\ UNCHANGED <<current, known, forgotten, crashes>>

EndLater ==
  /\ ending
  /\ dlg' = "REVOKED" /\ ending' = FALSE
  /\ UNCHANGED <<current, known, rejected, forgotten, crashes>>

\* 끝난 위임의 기록을 지운다. 그 뒤에 온 옛 토큰은 모르는 토큰으로 거절된다.
Forget ==
  /\ dlg = "REVOKED" \/ Design = "forgetactive"
  /\ forgotten' = 0..(current - 1)
  /\ UNCHANGED <<dlg, current, known, rejected, ending, crashes>>

Crash ==
  /\ crashes < MaxCrashes
  /\ crashes' = crashes + 1
  /\ ending' = FALSE
  /\ UNCHANGED <<dlg, current, known, rejected, forgotten>>

Next ==
  \/ EndLater \/ Crash \/ Forget
  \/ \E g \in 0..MaxGen : Steal(g)
  \/ \E p \in Parties : Rotate(p) \/ \E g \in 0..MaxGen : Reuse(p, g)
Spec == Init /\ [][Next]_vars

\* "endlater"에서 철회가 곧 이어질 짧은 틈은 눈감아 주고, 죽어서 잃어버린 것만 잡는다.
ReuseEndsGrant == (rejected /\ ~ending) => dlg = "REVOKED"

\* 도달 확인: 탈취범이 먼저 새 토큰을 받았고, 정상 client의 재사용으로 위임이 끝난다.
NeverThiefCut ==
  ~(/\ dlg = "REVOKED"
    /\ current \in known["thief"] /\ current \notin known["client"] /\ current > 0)
=============================================================================
