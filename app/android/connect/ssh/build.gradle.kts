plugins { id("com.android.library"); id("org.jetbrains.kotlin.android") }
android {
    namespace = "com.kassentra.idc.connect.ssh"
    compileSdk = 35
    defaultConfig { minSdk = 29 }
    compileOptions { sourceCompatibility = JavaVersion.VERSION_17; targetCompatibility = JavaVersion.VERSION_17 }
    kotlinOptions { jvmTarget = "17" }
}
dependencies {
    api(project(":core:design"))  // string resources of the interface (error texts of the SSH layer)
    api(project(":core:security"))
    api(project(":core:data"))
    implementation(project(":core:reports"))
    testImplementation("junit:junit:4.13.2")
    implementation("androidx.compose.runtime:runtime:1.7.6")  // brings the cached kotlinx-coroutines-android
}
