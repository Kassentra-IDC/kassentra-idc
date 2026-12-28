plugins { id("com.android.library"); id("org.jetbrains.kotlin.android") }
android {
    namespace = "com.kassentra.idc.core.security"
    compileSdk = 35
    defaultConfig { minSdk = 29 }
    compileOptions { sourceCompatibility = JavaVersion.VERSION_17; targetCompatibility = JavaVersion.VERSION_17 }
    kotlinOptions { jvmTarget = "17" }
    // Same BouncyCastle metadata duplicates as in :app; required when all modules assemble.
    packaging.resources.excludes.addAll(listOf("META-INF/BC2048KE.SF", "META-INF/BC2048KE.DSA", "META-INF/versions/9/module-info.class", "META-INF/versions/9/OSGI-INF/MANIFEST.MF", "META-INF/BCRSA204.SF", "META-INF/BCRSA204.RSA"))
    packaging.resources.pickFirsts.add("META-INF/LICENSE.md")
}
dependencies {
    api(files(listOf("sshj-0.40.0.jar", "asn-one-0.6.0.jar", "bcprov-jdk18on-1.87.jar", "bcpkix-jdk18on-1.87.jar", "bcutil-jdk18on-1.87.jar", "slf4j-api-2.0.17.jar").map { rootProject.layout.projectDirectory.file("libs/$it") }))
}
