plugins { id("com.android.library"); id("org.jetbrains.kotlin.android") }
android {
    namespace = "com.kassentra.idc.core.model"
    compileSdk = 35
    defaultConfig { minSdk = 29 }
    compileOptions { sourceCompatibility = JavaVersion.VERSION_17; targetCompatibility = JavaVersion.VERSION_17 }
    kotlinOptions { jvmTarget = "17" }
}
dependencies {
    implementation(files(rootProject.layout.projectDirectory.file("libs/bcprov-jdk18on-1.87.jar")))
    testImplementation("junit:junit:4.13.2")
}
