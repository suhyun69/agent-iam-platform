// Compose로 띄운 전체 스택을 검사한다. check에는 들어가지 않는다.
//   docker compose -f infra/compose.yaml up --build --wait
//   ./gradlew :e2e:test -Pe2e
plugins {
    id("agentiam.java")
}

dependencies {
    testImplementation(project(":libs:api-contract"))
    testImplementation(project(":libs:security-contract"))
    testImplementation(project(":libs:test-support"))
    testImplementation(libs.mcp.sdk)
    testImplementation("tools.jackson.core:jackson-databind")
}

val enabledByFlag = providers.gradleProperty("e2e").isPresent

tasks.test {
    enabled = enabledByFlag
    outputs.upToDateWhen { false }
}
