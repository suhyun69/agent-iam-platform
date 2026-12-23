// 모든 모듈의 공통 설정: Java 21, Spring Boot BOM, lockfile, JUnit.
plugins {
    java
}

group = "io.agentiam"
version = "0.1.0"

java {
    toolchain {
        languageVersion = JavaLanguageVersion.of(21)
    }
}

dependencyLocking {
    lockAllConfigurations()
    lockMode = LockMode.STRICT
}

val libs = the<VersionCatalogsExtension>().named("libs")

dependencies {
    // 강제한다. 그러지 않으면 다른 라이브러리가 Boot가 검증한 버전을 올릴 수 있다.
    implementation(enforcedPlatform(libs.findLibrary("spring-boot-bom").get()))
    testImplementation("org.springframework.boot:spring-boot-starter-test")
    testRuntimeOnly("org.junit.platform:junit-platform-launcher")
}

tasks.withType<JavaCompile>().configureEach {
    options.encoding = "UTF-8"
    options.compilerArgs.addAll(listOf("-parameters", "-Xlint:all,-processing,-serial,-try"))
}

tasks.withType<Test>().configureEach {
    useJUnitPlatform()
}

tasks.register("resolveAndLockAll") {
    description = "모든 의존성을 해석한다. --write-locks와 함께 쓴다."
    notCompatibleWithConfigurationCache("구성을 실행 시점에 해석한다")
    doFirst {
        require(gradle.startParameter.isWriteDependencyLocks) { "--write-locks가 필요하다" }
    }
    doLast {
        configurations.filter { it.isCanBeResolved }.forEach { it.resolve() }
    }
}
