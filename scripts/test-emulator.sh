#!/usr/bin/env bash
# Run the app on an emulated phone with real Android, next to a real backend.
# Usage: scripts/test-emulator.sh 29      (28 is Android 9, 29 is Android 10)
# Needs a computer with hardware virtualisation (/dev/kvm) and ANDROID_HOME.
source "$(dirname "$0")/common.sh"
api="${1:?Android API level}"
sdk="$ANDROID_HOME/cmdline-tools/latest/bin"
image="system-images;android-$api;default;x86_64"
adb="$ANDROID_HOME/platform-tools/adb"
yes 2>/dev/null | "$sdk/sdkmanager" --install platform-tools emulator "$image" >/dev/null || [ -x "$ANDROID_HOME/emulator/emulator" ]
echo no | "$sdk/avdmanager" --silent create avd --force --name "sentinel$api" --package "$image" >/dev/null

(cd agents/android && ./gradlew --quiet assembleDebug assembleDebugAndroidTest assembleRelease)

source scripts/lib-backend.sh
"$ANDROID_HOME/emulator/emulator" -avd "sentinel$api" -no-window -no-audio -no-boot-anim -no-snapshot -gpu swiftshader_indirect >"$work/emulator.log" 2>&1 &
emulator=$!
stop() { kill "$emulator" 2>/dev/null || true; cleanup; }
trap stop EXIT
timeout 300 "$adb" wait-for-device shell 'while [ "$(getprop sys.boot_completed)" != 1 ]; do sleep 1; done' \
  || { tail -20 "$work/emulator.log" >&2; exit 1; }

out=agents/android/app/build/outputs/apk
app=app.sentinelx.agent
"$adb" install -r "$out/debug/app-debug.apk"
"$adb" install -r -g "$out/androidTest/debug/app-debug-androidTest.apk"
# 10.0.2.2 is this computer, seen from the emulated phone.
"$adb" shell am instrument -w -e server "https://10.0.2.2:$SENTINEL_PHONE_PORT" -e pin "$(as_owner pin)" -e code "$(as_owner code)" \
  "$app.test/androidx.test.runner.AndroidJUnitRunner" | tee "$work/result.txt"
grep -q "^OK (1 test)" "$work/result.txt"
echo "--- What the dashboard received"
as_owner report

echo "--- The release build, as it is installed on a phone"
"$adb" uninstall "$app" >/dev/null
"$adb" install "$out/release/app-release.apk"
"$adb" logcat -c
"$adb" shell am start -W -n "$app/.MainActivity"
sleep 15
"$adb" shell uiautomator dump /sdcard/screen.xml >/dev/null
"$adb" shell cat /sdcard/screen.xml | tr '>' '\n' | sed -n 's/.* text="\([^"][^"]*\)".*/\1/p' | tee "$work/screen.txt"
mkdir -p "agents/android/app/build/screens"
"$adb" exec-out screencap -p >"agents/android/app/build/screens/android-$api.png"
if "$adb" logcat -d | grep -A15 "FATAL EXCEPTION"; then exit 1; fi
grep -q "things to look at" "$work/screen.txt"
grep -q "has no icon but may use sensitive data" "$work/screen.txt"
