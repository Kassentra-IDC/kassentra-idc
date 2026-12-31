import com.android.build.gradle.tasks.MergeSourceSetFolders
import org.gradle.api.tasks.bundling.Compression
import org.gradle.api.tasks.bundling.Tar

plugins { id("com.android.application"); id("org.jetbrains.kotlin.android"); id("org.jetbrains.kotlin.plugin.compose") }
android {
    namespace = "com.kassentra.idc.app"
    compileSdk = 35
    defaultConfig {
        applicationId = "com.kassentra.idc"; minSdk = 29; targetSdk = 35
        // Build number = commits on the branch, so every installed build can be told apart (About screen).
        versionCode = git("rev-list", "--count", "HEAD").toIntOrNull() ?: 1
        versionName = "0.1.7"
        // C375: release channel: stable by default; daily and nightly builds pass -Pchannel=daily|nightly.
        buildConfigField("String", "CHANNEL", "\"${(project.findProperty("channel") as String?) ?: "stable"}\"")
        buildConfigField("String", "GIT_HASH", "\"${git("rev-parse", "--short", "HEAD").ifEmpty { "dev" }}\"")
        buildConfigField("String", "BUILD_DATE", "\"${git("log", "-1", "--format=%cd", "--date=format:%d.%m.%Y")}\"")
        val reportsUrl = (project.findProperty("reportsUrl") as String?) ?: ""
        buildConfigField("String", "REPORTS_URL", "\"" + reportsUrl.replace("\\", "\\\\").replace("\"", "\\\"") + "\"")
    }
    // C398: release signing from files outside the repository: -PreleaseKeystore=<.jks> -PreleaseKeystorePass=<file with the password>.
    val releaseKeystore = project.findProperty("releaseKeystore") as String?
    signingConfigs {
        if (releaseKeystore != null) create("release") {
            storeFile = file(releaseKeystore)
            storePassword = file(project.property("releaseKeystorePass") as String).readText().trim()
            keyAlias = "kassentra-idc"; keyPassword = storePassword
        }
    }
    buildTypes {
        getByName("release") {
            isMinifyEnabled = false
            if (releaseKeystore != null) signingConfig = signingConfigs.getByName("release")
        }
    }
    // C398: the backup rules list only two included files; the explicit excludes of secrets are kept on purpose
    // (defence in depth, checked by BackupRulesTest), which lint reports as excludes outside the included paths.
    lint { disable += "FullBackupContent" }
    buildFeatures { compose = true; buildConfig = true }
    compileOptions { sourceCompatibility = JavaVersion.VERSION_17; targetCompatibility = JavaVersion.VERSION_17 }
    kotlinOptions { jvmTarget = "17" }
    packaging.resources.excludes.addAll(listOf("META-INF/BC2048KE.SF", "META-INF/BC2048KE.DSA", "META-INF/versions/9/module-info.class", "META-INF/versions/9/OSGI-INF/MANIFEST.MF", "META-INF/BCRSA204.SF", "META-INF/BCRSA204.RSA"))
    // BouncyCastle 1.87: the same MIT license text in each of the three jars; keep one copy.
    packaging.resources.pickFirsts.add("META-INF/LICENSE.md")
}
dependencies {
    implementation(project(":core:model"))
    implementation(project(":core:data"))
    implementation(project(":core:design"))
    implementation(project(":core:security"))
    implementation(project(":core:reports"))
    implementation(project(":connect:ssh"))
    implementation(project(":feature:terminal"))
    implementation(project(":feature:monitor"))
    implementation(project(":feature:files"))
    implementation(project(":feature:editor"))
    implementation("androidx.activity:activity-compose:1.9.3")
    implementation("androidx.compose.ui:ui:1.7.6")
    implementation("androidx.compose.foundation:foundation:1.7.6")
    testImplementation("junit:junit:4.13.2")
}

// The repair engine ships inside the APK: repair/ -> assets/repair.tar.gz (without tests and caches).
val repairSourceDir = rootProject.projectDir.parentFile.resolve("repair")
val repairVersionSource = repairSourceDir.resolve("kassentra_repair/engine.py")
val repairVersion = Regex("version\\s*=\\s*\"([^\"]+)\"").find(repairVersionSource.readText())?.groupValues?.get(1)
    ?: error("repair version is not found in $repairVersionSource")
val packageRepairEngine = tasks.register<Tar>("packageRepairEngine") {
    group = "build"
    description = "Packs the repair engine into generated assets repair.tar.gz"
    from(repairSourceDir) {
        into("repair")
        exclude("tests/**", "**/tests/**", "**/__pycache__/**", "**/*.pyc")
    }
    compression = Compression.GZIP
    archiveFileName.set("repair.tar.gz")
    isReproducibleFileOrder = true
    isPreserveFileTimestamps = false
    inputs.property("repairVersion", repairVersion)
    doLast {
        val dir = destinationDirectory.get().asFile
        dir.mkdirs()
        dir.resolve("repair_version.txt").writeText(repairVersion + "\n")
    }
}

androidComponents {
    onVariants { variant ->
        variant.sources.assets?.addGeneratedSourceDirectory(packageRepairEngine) { it.destinationDirectory }
    }
}

tasks.matching { it.name == "preBuild" || (it.name.startsWith("merge") && it.name.endsWith("Assets")) }
    .configureEach {
        dependsOn(packageRepairEngine)
        // AGP un-gzips every asset whose name ends with .gz while merging; put the packed archive back
        // under the required name (assets/repair.tar.gz) and bytes before the APK is packaged.
        if (this is MergeSourceSetFolders) {
            val mergedDir = outputDir
            doLast {
                val dir = mergedDir.get().asFile
                val unpacked = dir.resolve("repair.tar")
                if (unpacked.exists()) unpacked.delete()
                val target = dir.resolve("repair.tar.gz")
                target.parentFile.mkdirs()
                packageRepairEngine.get().archiveFile.get().asFile.copyTo(target, overwrite = true)
            }
        }
    }

fun git(vararg args: String): String = providers.exec {
    commandLine("git", *args); isIgnoreExitValue = true
}.standardOutput.asText.get().trim()
