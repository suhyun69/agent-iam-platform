plugins {
    id("agentiam.library")
}

dependencies {
    api("com.fasterxml.jackson.core:jackson-annotations")
    api("jakarta.validation:jakarta.validation-api")
    testImplementation(project(":libs:test-support"))
}

tasks.test {
    // 계약 파일과 DTO가 어긋나지 않는지 확인한다.
    inputs.dir(rootDir.resolve("contracts")).withPathSensitivity(PathSensitivity.RELATIVE)
}
