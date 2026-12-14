import java.io.File

plugins {
    alias(libs.plugins.android.application)
    alias(libs.plugins.kotlin.compose)
    alias(libs.plugins.kotlin.serialization)
}

fun readLocalDevVar(root: File, key: String): String {
    val devVars = File(root.parentFile, ".dev.vars")
    if (!devVars.isFile) return ""
    val regex = Regex("""^\s*${Regex.escape(key)}\s*=\s*"?([^"\r\n#]+)"?""")
    return devVars.readLines()
        .firstNotNullOfOrNull { line -> regex.find(line)?.groupValues?.getOrNull(1)?.trim() }
        ?: ""
}

fun escapeBuildConfigString(value: String): String =
    "\"" + value.replace("\\", "\\\\").replace("\"", "\\\"") + "\""

android {
    namespace = "com.aegis.android"
    compileSdk = 37

    defaultConfig {
        applicationId = "com.aegis.android"
        minSdk = 26
        // Keep targetSdk at 36 while developing against emulator 10.0.2.2: targetSdk 37 blocks
        // RFC1918 addresses unless ACCESS_LOCAL_NETWORK (NEARBY_DEVICES) is granted at runtime.
        targetSdk = 36
        versionCode = 1
        versionName = "0.2.0"

        testInstrumentationRunner = "androidx.test.runner.AndroidJUnitRunner"
        buildConfigField("String", "CLERK_ISSUER", "\"https://next-pug-3354.clerk.accounts.dev\"")
    }

    buildTypes {
        debug {
            val localToken = readLocalDevVar(rootProject.projectDir, "AEGIS_TOKEN")
            buildConfigField("String", "DEFAULT_BASE_URL", "\"http://10.0.2.2:8787\"")
            buildConfigField("String", "DEBUG_AEGIS_TOKEN", escapeBuildConfigString(localToken))
        }
        release {
            isMinifyEnabled = true
            proguardFiles(
                getDefaultProguardFile("proguard-android-optimize.txt"),
                "proguard-rules.pro"
            )
            buildConfigField("String", "DEFAULT_BASE_URL", "\"https://aegis-ps05.workers.dev\"")
            buildConfigField("String", "DEBUG_AEGIS_TOKEN", "\"\"")
        }
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }

    buildFeatures {
        compose = true
        buildConfig = true
    }

    testOptions {
        unitTests.isReturnDefaultValues = true
    }
}

dependencies {
    implementation(libs.androidx.core.ktx)
    implementation(libs.androidx.lifecycle.runtime.ktx)
    implementation(libs.androidx.lifecycle.runtime.compose)
    implementation(libs.androidx.lifecycle.viewmodel.compose)
    implementation(libs.androidx.activity.compose)

    implementation(platform(libs.androidx.compose.bom))
    implementation(libs.androidx.compose.ui)
    implementation(libs.androidx.compose.ui.graphics)
    implementation(libs.androidx.compose.ui.tooling.preview)
    implementation(libs.androidx.compose.material3)
    implementation(libs.androidx.compose.material.icons.extended)

    implementation(libs.okhttp)
    implementation(libs.kotlinx.serialization.json)
    implementation(libs.kotlinx.coroutines.android)

    implementation(libs.androidx.camera.core)
    implementation(libs.androidx.camera.camera2)
    implementation(libs.androidx.camera.lifecycle)
    implementation(libs.androidx.camera.view)
    implementation(libs.zxing.core)

    implementation(libs.androidx.browser)
    implementation(libs.androidx.webkit)
    implementation(libs.androidx.security.crypto)

    debugImplementation(libs.androidx.compose.ui.tooling)
    debugImplementation(libs.androidx.compose.ui.test.manifest)

    testImplementation(libs.junit)
    testImplementation(libs.okhttp.mockwebserver)
    testImplementation(libs.kotlinx.coroutines.test)
}
