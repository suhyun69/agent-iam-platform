pluginManagement {
    includeBuild("build-logic")
}

dependencyResolutionManagement {
    repositoriesMode = RepositoriesMode.FAIL_ON_PROJECT_REPOS
    repositories {
        mavenCentral()
    }
}

rootProject.name = "agent-iam-platform"

include("apps:gateway", "apps:auth-server", "apps:member-api", "apps:mcp-server")
include(
    "libs:tla-annotations",
    "libs:security-contract",
    "libs:api-contract",
    "libs:observability",
    "libs:test-support",
)
include("spec-conformance", "e2e")
