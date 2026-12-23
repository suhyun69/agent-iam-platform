plugins {
    id("agentiam.app")
}

dependencies {
    implementation(platform(libs.spring.ai.bom))
    implementation(project(":libs:api-contract"))
    implementation("org.springframework.boot:spring-boot-starter-webmvc")
    implementation("org.springframework.ai:spring-ai-starter-mcp-server-webmvc")
    implementation("org.springframework.boot:spring-boot-starter-restclient")
    implementation("org.springframework.boot:spring-boot-starter-security-oauth2-client")
    testImplementation("org.springframework.boot:spring-boot-starter-webmvc-test")
}
