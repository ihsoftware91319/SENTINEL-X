#!/usr/bin/env bash
# Build the Android app and test it, including the Kotlin client against a real TLS backend.
# Needs JDK 17+ and the Android SDK (set ANDROID_HOME or agents/android/local.properties).
# Extra arguments go to Gradle.
source "$(dirname "$0")/common.sh"
source scripts/lib-backend.sh

export SENTINEL_TEST_URL="https://127.0.0.1:$SENTINEL_PHONE_PORT"
SENTINEL_TEST_CODE=$(as_owner code)
SENTINEL_TEST_PIN=$(as_owner pin)
export SENTINEL_TEST_PIN SENTINEL_TEST_CODE
export SENTINEL_TEST_VAULT="$work"
# "--rerun" because a stored result would come without the copy of the vault.
(cd agents/android && ./gradlew testDebugUnitTest --rerun lintDebug assembleDebug "$@")
open_phone_vault "$work/phone.zip" 3
