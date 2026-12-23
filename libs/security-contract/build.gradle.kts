plugins {
    id("agentiam.library")
}

dependencies {
    api("org.springframework.security:spring-security-oauth2-jose")
    api("org.springframework.security:spring-security-oauth2-resource-server")
    testImplementation(project(":libs:test-support"))
}
