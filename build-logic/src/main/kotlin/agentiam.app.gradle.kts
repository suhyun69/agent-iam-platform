import org.springframework.boot.gradle.tasks.bundling.BootJar
import org.springframework.boot.gradle.tasks.run.BootRun

// 실행하는 앱. 앱끼리는 의존하지 않고 libs만 쓴다.
plugins {
    id("agentiam.java")
    id("org.springframework.boot")
}

dependencies {
    implementation(project(":libs:tla-annotations"))
    implementation(project(":libs:security-contract"))
    implementation(project(":libs:observability"))
    implementation("org.springframework.boot:spring-boot-starter-actuator")
    implementation("org.springframework.boot:spring-boot-starter-security-oauth2-resource-server")
    testImplementation(project(":libs:test-support"))
    testImplementation("org.springframework.boot:spring-boot-starter-security-oauth2-resource-server-test")
}

configurations.configureEach {
    incoming.beforeResolve {
        val apps = dependencies.withType<ProjectDependency>().filter { it.path.startsWith(":apps:") }
        // 자기 자신을 가리키는 테스트 구성은 괜찮다.
        val others = apps.filter { it.path != project.path }
        check(others.isEmpty()) { "${project.path}는 다른 앱에 의존할 수 없다: ${others.map { it.path }}" }
    }
}

tasks.named<BootJar>("bootJar") {
    archiveFileName = "app.jar"
}

tasks.named<BootRun>("bootRun") {
    systemProperty("spring.profiles.active", "local")
}
