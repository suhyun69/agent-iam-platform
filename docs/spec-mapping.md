# 명세와 코드의 대응

코드의 `@Tla*` 애노테이션에서 만든 표다. 직접 고치지 말고 `./gradlew :spec-conformance:test -PwriteSpecMapping`으로 다시 만든다. `SpecConformanceTest`가 코드와 같은지 확인한다.

이름이 대응한다는 뜻이며, 코드가 명세대로 동작한다는 증명은 아니다. 동작은 규칙마다 적힌 테스트와 end-to-end가 확인한다.

## R01_MemberIsolation

| 액션 | 구현 |
|---|---|
| Authorize | `DelegationPolicy.decide` |
| Execute | `ProfileService.read`, `ProfileService.update` |
| Send | 구현 없음 (환경) |

| 규칙 | 테스트 |
|---|---|
| NoCrossMemberExecution | `ProfileTest.everyRequestTouchesOnlyItsOwnSubject` |

## R02_RequestIdentity

| 액션 | 구현 |
|---|---|
| Call | `ToolConfiguration.call` |
| OpenSession | 구현 없음 (환경) |

| 규칙 | 테스트 |
|---|---|
| IdentityMatchesGrant | `IdentityTest.anotherMembersSessionIdIsIgnored`, `IdentityTest.answersAboutSomeoneElseAreNotReturned`, `IdentityTest.tokenThatDiffersFromTheGrantIsDenied`, `IdentityTest.twoMembersOnOneConnectionNeverMix`, `PolicyApiTest.everyClaimMustMatchTheGrant` |

| 변수와 상수 | 코드 |
|---|---|
| grant | `DelegationState.delegation` |
| token | `McpCaller` |
| IdentityFrom | `SecurityConfiguration.identityFromToken` |

## R03_GrantCreation

| 액션 | 구현 |
|---|---|
| Abort | `ConsentDecision.authenticate` |
| Consent | `ConsentDecision.authenticate` |
| Crash | 구현 없음 (환경) |
| IssueToken | `AuthorizationCodeGrant.authenticate` |
| SaveCodeFirst | 구현 없음 (잘못된 설계) |
| SaveGrantLater | 구현 없음 (잘못된 설계) |

| 규칙 | 테스트 |
|---|---|
| IssuedHasOneGrant | `AuthorizationCodeTest.동의를_저장하다_DB_연결이_끊기면_아무것도_남지_않는다`, `AuthorizationCodeTest.동의마다_새_연결과_위임이_하나씩_생기고_code_만료가_저장된다` |

## R04_CodeOnce

| 액션 | 구현 |
|---|---|
| Check | 구현 없음 (잘못된 설계) |
| Crash | 구현 없음 (환경) |
| Exchange | `AuthorizationCodeGrant.authenticate` |
| MarkAndIssue | 구현 없음 (잘못된 설계) |

| 규칙 | 테스트 |
|---|---|
| CodeIssuesAtMostOnce | `AuthorizationCodeTest.같은_code를_동시에_20번_바꿔도_토큰은_한_번만_나온다`, `AuthorizationCodeTest.토큰을_저장하다_DB_연결이_끊기면_code는_아직_쓰지_않은_것이다` |

## R05_ScopeNarrowing

| 액션 | 구현 |
|---|---|
| ExchangeToken | `InternalTokenIssuer.exchange` |
| Execute | `RequiredScope.authorize` |

| 규칙 | 테스트 |
|---|---|
| NoPrivilegeEscalation | `AuthorizationTest.bothTheTokenAndTheDelegationMustHaveTheScope`, `TokenExchangeTest.everyScopeCombinationGivesOnlyTheIntersection` |

| 변수와 상수 | 코드 |
|---|---|
| caller | `InternalTokenIssuer.narrow` |
| delegated | `InternalTokenIssuer.narrow` |
| external | `InternalTokenIssuer.narrow` |
| internal | `InternalTokenIssuer.narrow` |
| requested | `InternalTokenIssuer.narrow` |

## R06_InternalTokenLifetime

| 액션 | 구현 |
|---|---|
| ExchangeToken | `InternalTokenIssuer.exchange` |
| Tick | 구현 없음 (환경) |

| 규칙 | 테스트 |
|---|---|
| InternalNotLongerThanSource | `TokenExchangeTest.clockSkewDoesNotExtendAnExpiredToken`, `TokenExchangeTest.delegationIsTheEarliest`, `TokenExchangeTest.mcpTokenIsTheEarliest`, `TokenExchangeTest.sixtySecondsIsTheEarliest`, `TokenExchangeTest.timeSpentWaitingForTheLockCounts` |

| 변수와 상수 | 코드 |
|---|---|
| dlgExp | `InternalTokenIssuer.expiry` |
| issued | `InternalTokenIssuer.expiry` |
| mcpExp | `InternalTokenIssuer.expiry` |
| now | `InternalTokenIssuer.expiry` |
| Ttl | `InternalTokenIssuer.ttl` |

## R07_AuthorizeEveryRequest

| 액션 | 구현 |
|---|---|
| Ask | `Authorizer.authorize` |
| AuthDown | 구현 없음 (환경) |
| AuthUp | 구현 없음 (환경) |
| Decide | `DelegationPolicy.decide` |
| Invalidate | 구현 없음 (대표): R08 Revoke, R12 End, R13 Disable |
| Receive | `Authorizer.receive` |
| Timeout | `Authorizer.timeout` |
| UseCachedAllow | 구현 없음 (잘못된 설계) |

| 규칙 | 테스트 |
|---|---|
| ExecutedHasOwnAllow | `AuthorizationTest.everyExecutionHasItsOwnDecision`, `AuthorizationTest.nothingRunsWithoutAnAllow`, `PolicyApiTest.everyRequestGetsItsOwnDecision` |

| 변수와 상수 | 코드 |
|---|---|
| decision | `Authorizer.receive` |

## R08_NoAllowAfterRevoke

| 액션 | 구현 |
|---|---|
| Decide | `DelegationPolicy.decide` |
| Execute | `ProfileService.read`, `ProfileService.update` |
| Revoke | `JdbcDelegationLifecycle.end` |

| 규칙 | 테스트 |
|---|---|
| NoAuthorizationAfterRevocation | `DelegationLifecycleTest.nothingIsValidAfterRevocation`, `PolicyApiTest.decisionsStartedAfterRevocationAreDenied` |

| 변수와 상수 | 코드 |
|---|---|
| status | `DelegationRows.Row.status`, `DelegationState.Delegation.status` |

## R09_TerminalState

| 액션 | 구현 |
|---|---|
| Create | `JdbcDelegationLifecycle.create` |
| MarkExpired | `ExpiredDelegationMarker.markExpired` |
| Reactivate | 구현 없음 (잘못된 설계) |
| Refresh | `RefreshTokenGrant.rotate` |
| Revoke | `JdbcDelegationLifecycle.end` |

| 규칙 | 테스트 |
|---|---|
| TerminalIsFinal | `DelegationLifecycleTest.anEndedDelegationNeverChanges`, `DelegationLifecycleTest.concurrentEndingsLeaveOneAudit`, `RefreshTokenTest.정지되거나_만료된_위임은_refresh로_되살아나지_않는다`, `TokenRevocationTest.끝난_위임을_다시_철회해도_성공이고_바뀌지_않는다` |

| 변수와 상수 | 코드 |
|---|---|
| status | `DelegationRows.Row.status` |

## R10_Expiry

| 액션 | 구현 |
|---|---|
| Decide | `DelegationPolicy.decide` |
| MarkExpired | `ExpiredDelegationMarker.markExpired` |
| Tick | 구현 없음 (환경) |

| 규칙 | 테스트 |
|---|---|
| NoAllowAfterExpiry | `DelegationGuardTest.expiryDoesNotWaitForTheMark`, `DelegationGuardTest.timeSpentWaitingForTheLockCounts`, `DelegationStateTest.expiresAtTheExactInstant`, `PolicyApiTest.expiryIsJudgedByTheDatabaseClock` |

| 변수와 상수 | 코드 |
|---|---|
| expiresAt | `DelegationRows.Row.expiresAt`, `DelegationState.Delegation.expiresAt` |
| now | `DelegationState.readAt` |
| status | `DelegationRows.Row.status`, `DelegationState.Delegation.status` |

## R11_NoIssueAfterInvalid

| 액션 | 구현 |
|---|---|
| BlockRefreshToken | 구현 없음: 발급할 때 위임을 확인하므로 따로 차단하지 않는다. 없어도 규칙을 지킨다 |
| CheckFirst | 구현 없음 (잘못된 설계) |
| Crash | 구현 없음 (환경) |
| Invalidate | 구현 없음 (대표): R08 Revoke, R12 End, R13 Disable |
| IssueLater | 구현 없음 (잘못된 설계) |
| Refresh | `RefreshTokenGrant.rotate` |

| 규칙 | 테스트 |
|---|---|
| NoRefreshAfterInvalid | `RefreshTokenTest.정지되거나_만료된_위임은_refresh로_되살아나지_않는다`, `RefreshTokenTest.철회와_동시에_refresh해도_철회_뒤에는_발급되지_않는다`, `RefreshTokenTest.커밋되기_직전의_철회를_기다렸다가_거절한다`, `TokenExchangeTest.exchangeWaitsForTheRevocation`, `TokenExchangeTest.invalidGrantIsRefused`, `TokenExchangeTest.nothingIsSignedAfterTheRevocationCommits`, `TokenExchangeTest.revocationWaitsForTheSignature` |

## R12_EndTogether

| 액션 | 구현 |
|---|---|
| Crash | 구현 없음 (환경) |
| Create | `JdbcDelegationLifecycle.create` |
| End | `JdbcDelegationLifecycle.end` |
| EndFirstHalf | 구현 없음 (잘못된 설계) |
| EndSecondHalf | 구현 없음 (잘못된 설계) |

| 규칙 | 테스트 |
|---|---|
| EndTogether | `DelegationLifecycleTest.anEndedDelegationNeverChanges`, `DelegationLifecycleTest.concurrentEndingsLeaveOneAudit`, `DelegationLifecycleTest.crashInTheMiddleLeavesNothingHalfDone`, `ExpiredDelegationMarkerTest.concurrentRunsMarkOnlyTheExpiredOnce` |

| 변수와 상수 | 코드 |
|---|---|
| conn | `DelegationRows.Row.connectionStatus` |
| dlg | `DelegationRows.Row.status` |

## R13_AccountDisable

| 액션 | 구현 |
|---|---|
| Consent | `JdbcDelegationLifecycle.create` |
| ConsentCheck | 구현 없음 (잘못된 설계) |
| ConsentSave | 구현 없음 (잘못된 설계) |
| Decide | `DelegationPolicy.decide` |
| Disable | `JdbcDelegationLifecycle.disableAccount` |
| Enable | `JdbcDelegationLifecycle.enableAccount` |
| Login | `Accounts.loadForLogin` |
| Manage | `Accounts.accepts` |

| 규칙 | 테스트 |
|---|---|
| DisabledMeansNothing | `DelegationLifecycleTest.consentRacingWithDisablingLeavesNoActiveDelegation`, `DelegationLifecycleTest.disablingEndsEveryDelegationForGood`, `DelegationLifecycleTest.disablingWaitsForAConsentInProgress`, `PolicyApiTest.disabledAccountIsDeniedEvenIfTheDelegationIsActive` |
| OldLoginNeverUsed | `ConsentPageTest.로그인한_뒤_정지된_계정은_동의해도_아무것도_생기지_않는다`, `ConsentPageTest.정지_전의_session은_정지가_풀려도_다시_로그인해야_한다`, `ManagementApiTest.loginRacingWithDisablingIsUsableOnlyIfItCameLater`, `ManagementApiTest.sessionFromBeforeDisablingStaysDeadAfterEnabling`, `WebAndServiceTokenTest.정지_전에_받은_웹_code는_정지가_풀려도_쓸_수_없다` |

| 변수와 상수 | 코드 |
|---|---|
| account | `DelegationRows.Row.accountStatus`, `DelegationState.accountStatus` |
| dlg | `DelegationRows.Row.status`, `DelegationState.Delegation.status` |
| login | `LoginSessions.generationOf` |

## R14_AtMostOnce

| 액션 | 구현 |
|---|---|
| ApplyOnly | 구현 없음 (잘못된 설계) |
| CheckKey | 구현 없음 (잘못된 설계) |
| Commit | `ProfileService.update` |
| CommitChecked | 구현 없음 (잘못된 설계) |
| CrashAndRetry | 구현 없음 (환경) |
| Replay | `IdempotencyStore.replay` |
| SaveResult | 구현 없음 (잘못된 설계) |

| 규칙 | 테스트 |
|---|---|
| AtMostOnceEffect | `IdempotencyTest.twentyConcurrentRequestsWithOneKeyChangeOnce` |
| SameKeySameResult | `IdempotencyTest.replayReturnsTheFirstResultEvenAfterLaterChanges`, `IdempotencyTest.twentyConcurrentRequestsWithOneKeyChangeOnce` |

| 변수와 상수 | 코드 |
|---|---|
| key | `IdempotencyKey` |
| saved | `IdempotencyStore` |

## R15_ChangeAudit

| 액션 | 구현 |
|---|---|
| Commit | `ProfileService.update` |
| Crash | 구현 없음 (환경) |
| FirstCommit | 구현 없음 (잘못된 설계) |
| Rollback | `ProfileService.update` |
| SecondCommit | 구현 없음 (잘못된 설계) |

| 규칙 | 테스트 |
|---|---|
| AuditMatchesEffect | `CommitDeadlineTest.changeThatWaitedTooLongForALockIsRolledBack`, `MemberAuditTest.changeAndAuditAreCommittedOrRolledBackTogether` |

| 변수와 상수 | 코드 |
|---|---|
| audits | `MemberAudit` |
| changes | `ProfileStore` |

## R16_GrantAudit

| 액션 | 구현 |
|---|---|
| Crash | 구현 없음 (환경) |
| Create | `JdbcDelegationLifecycle.create` |
| Flush | 구현 없음 (잘못된 설계) |
| Revoke | `JdbcDelegationLifecycle.end` |

| 규칙 | 테스트 |
|---|---|
| GrantChangeHasOneAudit | `AbandonedConnectionSweeperTest.concurrentRunsEndOnlyTheAbandonedOnce`, `DelegationLifecycleTest.concurrentEndingsLeaveOneAudit`, `DelegationLifecycleTest.crashInTheMiddleLeavesNothingHalfDone`, `DelegationLifecycleTest.endJoinsTheCallersTransaction`, `ExpiredDelegationMarkerTest.concurrentRunsMarkOnlyTheExpiredOnce` |

| 변수와 상수 | 코드 |
|---|---|
| status | `DelegationRows.Row.status` |

## R17_OneProfile

| 액션 | 구현 |
|---|---|
| CreateMissing | 구현 없음 (잘못된 설계) |
| Ensure | `ProfileStore.ensure` |
| LookUp | 구현 없음 (잘못된 설계) |
| Read | `ProfileStore.read` |
| Update | `ProfileStore.rename` |

| 규칙 | 테스트 |
|---|---|
| AtMostOneProfile | `ProfileTest.concurrentFirstRequestsCreateOneProfile` |
| DefaultNeverOverwrites | `ProfileTest.creationNeverResetsAChangedName` |

| 변수와 상수 | 코드 |
|---|---|
| name | `ProfileStore` |
| rows | `ProfileStore` |

## R18_CommitDeadline

| 액션 | 구현 |
|---|---|
| Allow | `DelegationPolicy.decide` |
| Ask | `Authorizer.authorize` |
| Begin | `CommitDeadline.begin` |
| CheckBeforeCommit | `CommitDeadline.checkBeforeCommit` |
| Commit | `ProfileService.update` |
| Tick | 구현 없음 (환경) |

| 규칙 | 테스트 |
|---|---|
| CommittedWithinLimit | `CommitDeadlineTest.changeThatWaitedTooLongForALockIsRolledBack`, `CommitDeadlineTest.limitIsInclusiveAndUsesTheMonotonicClock`, `CommitDeadlineTest.timeSpentWaitingForAuthCounts` |

| 변수와 상수 | 코드 |
|---|---|
| askedAt | `Authorization.askedAt` |
| decidedAt | `DelegationState.readAt` |
| Limit | `CommitDeadline.limit` |

## R19_ReuseEndsGrant

| 액션 | 구현 |
|---|---|
| Crash | 구현 없음 (환경) |
| EndLater | 구현 없음 (잘못된 설계) |
| Forget | `AbandonedConnectionSweeper.deleteEndedBatch` |
| Reuse | `RefreshTokenGrant.reuse` |
| Rotate | `RefreshTokenGrant.rotate` |
| Steal | 구현 없음 (환경) |

| 규칙 | 테스트 |
|---|---|
| ReuseEndsGrant | `AbandonedConnectionSweeperTest.onlyRecordsOfEndedGrantsAreDeleted`, `RefreshTokenTest.같은_token을_동시에_쓰면_한_번만_발급하고_위임을_끝낸다`, `RefreshTokenTest.기록을_정리한_뒤에도_옛_token은_거절되고_살아_있는_위임을_끝낸다`, `RefreshTokenTest.옛_token이_다시_오면_거절하고_위임을_끝낸다` |

## R20_AbandonedCleanup

| 액션 | 구현 |
|---|---|
| CodeExpires | 구현 없음 (환경) |
| Consent | `JdbcDelegationLifecycle.create` |
| Crash | 구현 없음 (환경) |
| ExchangeCode | `AuthorizationCodeGrant.authenticate` |
| Restart | 구현 없음 (환경) |
| Sweep | `AbandonedConnectionSweeper.sweep` |

| 규칙 | 테스트 |
|---|---|
| AbandonedEventuallyEnds | `AbandonedConnectionSweeperTest.aRestartedAppFinishesTheSweep`, `AbandonedConnectionSweeperTest.concurrentRunsEndOnlyTheAbandonedOnce`, `AuthorizationCodeTest.만료된_code는_토큰이_되지_않는다` |

## R21_ReadAudit

| 액션 | 구현 |
|---|---|
| Audit | `MemberAudit.read` |
| AuditFails | `MemberAudit.read` |
| AuditLater | 구현 없음 (잘못된 설계) |
| Crash | 구현 없음 (환경) |
| Read | `ProfileStore.read` |
| Respond | `ProfileController.read` |

| 규칙 | 테스트 |
|---|---|
| RespondedHasPriorAudit | `ProfileTest.profileIsReturnedOnlyAfterItsAuditIsCommitted` |

| 변수와 상수 | 코드 |
|---|---|
| audited | `MemberAudit` |
