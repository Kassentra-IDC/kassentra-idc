pluginManagement {
    repositories { google(); mavenCentral(); gradlePluginPortal() }
    // Offline cache holds the AGP artifact but not every plugin marker: map com.android.* ids to it.
    resolutionStrategy { eachPlugin { if (requested.id.id.startsWith("com.android.")) useModule("com.android.tools.build:gradle:${requested.version}") } }
}
dependencyResolutionManagement { repositories { google(); mavenCentral() } }
rootProject.name = "KassentraIDC"
include(":app", ":core:data", ":core:model", ":core:design", ":core:security", ":core:reports", ":core:terminal-emulator", ":connect:ssh", ":feature:terminal", ":feature:monitor", ":feature:files", ":feature:editor")
