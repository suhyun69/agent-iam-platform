plugins {
    id("agentiam.library")
}

dependencies {
    api(project(":libs:security-contract"))
    api("org.springframework.boot:spring-boot-starter-test")
    api("org.springframework.boot:spring-boot-testcontainers")
    api("org.testcontainers:testcontainers-junit-jupiter")
    api("org.testcontainers:testcontainers-postgresql")
    api("org.springframework:spring-jdbc")
    runtimeOnly("org.postgresql:postgresql")
}
