plugins { id("com.android.library") }
android {
    namespace = "com.kassentra.idc.core.terminal"
    compileSdk = 35
    defaultConfig { minSdk = 29 }
    compileOptions { sourceCompatibility = JavaVersion.VERSION_17; targetCompatibility = JavaVersion.VERSION_17 }
    testOptions { unitTests.isReturnDefaultValues = false }
}
dependencies {
    testImplementation("junit:junit:4.13.2")
}
