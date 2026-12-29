plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.plugin.compose")
    id("com.google.devtools.ksp")
}

// Kept in the repository, so that later versions can prove they still open today's history.
ksp { arg("room.schemaLocation", "$projectDir/schemas") }

android {
    namespace = "app.sentinelx.agent"
    compileSdk { version = release(37) { minorApiLevel = 2 } }
    defaultConfig {
        applicationId = "app.sentinelx.agent"
        minSdk = 28 // Android 9: sources disagree on whether the Hot 9 Play shipped with 9 or 10.
        targetSdk = 36
        versionCode = 2900
        versionName = "0.29.0"
        testInstrumentationRunner = "androidx.test.runner.AndroidJUnitRunner"
    }
    signingConfigs {
        create("own") {
            // Android accepts an update only with the same key. The key never belongs in this repository.
            System.getenv("SENTINEL_KEYSTORE")?.let {
                storeFile = file(it)
                storePassword = System.getenv("SENTINEL_KEYSTORE_PASSWORD")
                keyAlias = "sentinel-x"
                keyPassword = System.getenv("SENTINEL_KEYSTORE_PASSWORD")
            }
        }
    }
    buildTypes {
        release {
            signingConfig = signingConfigs.getByName(if (System.getenv("SENTINEL_KEYSTORE") != null) "own" else "debug")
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
            listOf("SENTINEL_TEST_URL", "SENTINEL_TEST_PIN", "SENTINEL_TEST_CODE", "SCREENSHOT_DIR", "SENTINEL_TEST_VAULT").forEach { name ->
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
    implementation("androidx.room:room-runtime:2.8.5")
    ksp("androidx.room:room-compiler:2.8.5")
    // Argon2id, which Android does not have. Everything else in the vault uses the encryption of Android.
    implementation("org.bouncycastle:bcprov-jdk18on:1.87")

    testImplementation("junit:junit:4.13.2")
    testImplementation("org.robolectric:robolectric:4.18.1")
    testImplementation("androidx.test:core:1.7.0")
    testImplementation("androidx.work:work-testing:2.12.0")
    testImplementation(platform("androidx.compose:compose-bom:2026.12.00"))
    testImplementation("androidx.compose.ui:ui-test-junit4")
    androidTestImplementation("junit:junit:4.13.2")
    androidTestImplementation("androidx.test:core:1.7.0")
    androidTestImplementation("androidx.test:runner:1.7.0")
    androidTestImplementation("androidx.test.ext:junit:1.3.0")
    debugImplementation("androidx.compose.ui:ui-test-manifest")
}
