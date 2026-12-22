plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.plugin.compose")
}

android {
    namespace = "app.sentinelx.agent"
    compileSdk { version = release(37) { minorApiLevel = 2 } }
    defaultConfig {
        applicationId = "app.sentinelx.agent"
        minSdk = 28 // Android 9: sources disagree on whether the Hot 9 Play shipped with 9 or 10.
        targetSdk = 36
        versionCode = 1
        versionName = "0.1.0"
    }
    buildTypes {
        release {
            isMinifyEnabled = true
            isShrinkResources = true
            proguardFiles(getDefaultProguardFile("proguard-android-optimize.txt"))
        }
    }
    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
    buildFeatures { compose = true; buildConfig = true }
    testOptions.unitTests {
        isIncludeAndroidResources = true
        all { test ->
            test.setForkEvery(1)
            test.maxParallelForks = 2
            // Passed through for the contract test against a running backend.
            listOf("SENTINEL_TEST_URL", "SENTINEL_TEST_PIN", "SENTINEL_TEST_CODE", "SCREENSHOT_DIR").forEach { name ->
                System.getenv(name)?.let { test.environment(name, it) }
            }
            // Robolectric downloads Android itself; let it use the same proxy settings as Gradle.
            listOf("https.proxyHost", "https.proxyPort", "javax.net.ssl.trustStore", "javax.net.ssl.trustStoreType", "robolectric.dependency.repo.url", "robolectric.dependency.repo.id")
                .forEach { name -> System.getProperty(name)?.let { test.systemProperty(name, it) } }
        }
    }
    lint {
        warningsAsErrors = true
        // Version nags change daily. API 36 is the newest version the tests can simulate.
        disable += setOf("GradleDependency", "NewerVersionAvailable", "OldTargetApi", "AndroidGradlePluginVersion", "UseKtx")
    }
}

dependencies {
    implementation(platform("androidx.compose:compose-bom:2026.12.00"))
    implementation("androidx.compose.material3:material3")
    implementation("androidx.activity:activity-compose:1.13.1")
    implementation("androidx.lifecycle:lifecycle-viewmodel-compose:2.11.1")
    implementation("androidx.lifecycle:lifecycle-runtime-compose:2.11.1")
    implementation("androidx.work:work-runtime:2.12.0")
    implementation("androidx.biometric:biometric:1.4.0")

    testImplementation("junit:junit:4.13.2")
    testImplementation("org.robolectric:robolectric:4.18.1")
    testImplementation("androidx.test:core:1.7.0")
    testImplementation(platform("androidx.compose:compose-bom:2026.12.00"))
    testImplementation("androidx.compose.ui:ui-test-junit4")
    debugImplementation("androidx.compose.ui:ui-test-manifest")
}
