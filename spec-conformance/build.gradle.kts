// 앱의 @Tla* 애노테이션과 spec/의 이름을 대조한다. 앱을 의존성으로 두지 않고 컴파일된 클래스 파일만 읽는다.
plugins {
    id("agentiam.java")
}

dependencies {
    testImplementation(project(":libs:tla-annotations"))
    testImplementation("net.bytebuddy:byte-buddy") // 안에 든 ASM으로 클래스 파일을 읽는다
}

val apps = listOf("gateway", "auth-server", "member-api", "mcp-server")

tasks.test {
    apps.forEach { dependsOn(":apps:$it:testClasses") }
    val classDirs = files(apps.flatMap { app ->
        listOf("main", "test").map { rootDir.resolve("apps/$app/build/classes/java/$it") }
    })
    val specDir = rootDir.resolve("spec")
    val planFile = rootDir.resolve("docs/plan.md")
    val mappingFile = rootDir.resolve("docs/spec-mapping.md")
    val write = providers.gradleProperty("writeSpecMapping").isPresent
    inputs.files(classDirs).withPropertyName("appClasses").withPathSensitivity(PathSensitivity.RELATIVE)
    inputs.files(fileTree(specDir) { include("*.tla", "*.cfg") }, planFile, mappingFile)
        .withPropertyName("spec").withPathSensitivity(PathSensitivity.RELATIVE)
    systemProperty("spec.classDirs", classDirs.asPath)
    systemProperty("spec.dir", specDir.path)
    systemProperty("spec.plan", planFile.path)
    systemProperty("spec.mapping", mappingFile.path)
    systemProperty("spec.mapping.write", write)
    outputs.upToDateWhen { !write }
}
