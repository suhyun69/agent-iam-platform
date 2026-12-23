// 서블릿 앱과 WebFlux 앱이 함께 쓴다. 웹 기술의 의존성을 전파하지 않는다.
plugins {
    id("agentiam.library")
}

dependencies {
    api("org.springframework.boot:spring-boot-starter-logging")
    api("io.micrometer:micrometer-tracing")
    implementation("org.springframework.boot:spring-boot-autoconfigure")
    runtimeOnly("org.springframework.boot:spring-boot-micrometer-tracing-brave")
    // 없으면 위의 자동 설정이 조용히 꺼져 trace ID가 비게 된다.
    runtimeOnly("io.micrometer:micrometer-tracing-bridge-brave")
}
