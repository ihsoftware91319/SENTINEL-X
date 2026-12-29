#!/usr/bin/env bash
# Run the app on an emulated phone with real Android, next to a real backend.
# Usage: scripts/test-emulator.sh 29      (28 is Android 9, 29 is Android 10)
# Needs a computer with hardware virtualisation (/dev/kvm) and ANDROID_HOME.
source "$(dirname "$0")/common.sh"
api="${1:?Android API level}"
sdk="$ANDROID_HOME/cmdline-tools/latest/bin"
image="system-images;android-$api;default;x86_64"
adb="$ANDROID_HOME/platform-tools/adb"
say() { echo "=== $(date -u +%T) $*"; }
# The two programs that make and start the phone look in different folders on some computers.
export ANDROID_AVD_HOME="$HOME/.android/avd"
mkdir -p "$ANDROID_AVD_HOME"
say "Installing Android $api"
yes 2>/dev/null | "$sdk/sdkmanager" --install platform-tools emulator "$image" >/dev/null || [ -x "$ANDROID_HOME/emulator/emulator" ]
echo no | "$sdk/avdmanager" --silent create avd --force --name "sentinel$api" --package "$image" >/dev/null

say "Building"
(cd agents/android && ./gradlew --quiet assembleDebug assembleDebugAndroidTest assembleRelease)

# The emulated phone calls this computer 10.0.2.2. A real phone uses its real address, which is allowed already.
export SENTINEL_ALLOWED_HOSTS=10.0.2.2
source scripts/lib-backend.sh
say "Starting the phone"
"$ANDROID_HOME/emulator/emulator" -avd "sentinel$api" -no-window -no-audio -no-boot-anim -no-snapshot -gpu swiftshader_indirect >"$work/emulator.log" 2>&1 &
emulator=$!
stop() {
  failed=$?
  # What the app and the phone said last, if something went wrong.
  [ $failed = 0 ] || { timeout 20 "$adb" logcat -d -t 400 | grep -iE "sentinel|AndroidRuntime|TestRunner|WM-" | tail -80; tail -20 "$work/emulator.log"; tail -20 "$work/server.log"; } || true
  timeout 20 "$adb" emu kill >/dev/null 2>&1 || true
  timeout 20 "$adb" kill-server >/dev/null 2>&1 || true
  kill "$emulator" 2>/dev/null || true
  cleanup
}
trap stop EXIT
sleep 5
kill -0 "$emulator" || exit 1
timeout 300 "$adb" wait-for-device shell 'while [ "$(getprop sys.boot_completed)" != 1 ]; do sleep 1; done' \
  || { echo "the emulated phone did not start" >&2; exit 1; }
say "Testing"

# adb sometimes never returns, although the phone has long installed the app. Installing again is harmless.
install() {
  for _ in 1 2 3; do
    timeout 90 "$adb" install -r "$@" && return
    echo "installing did not finish, so it is tried again" >&2
    timeout 60 "$adb" reconnect || true
    timeout 60 "$adb" wait-for-device
  done
  return 1
}
out=agents/android/app/build/outputs/apk
app=app.sentinelx.agent
install "$out/debug/app-debug.apk"
install -g "$out/androidTest/debug/app-debug-androidTest.apk"
# 10.0.2.2 is this computer, seen from the emulated phone.
timeout 300 "$adb" shell am instrument -w -e server "https://10.0.2.2:$SENTINEL_PHONE_PORT" -e pin "$(as_owner pin)" -e code "$(as_owner code)" \
  -e class "$app.OnDeviceTest" "$app.test/androidx.test.runner.AndroidJUnitRunner" | tee "$work/result.txt"
grep -q "^OK (1 test)" "$work/result.txt"
say "The look around, with the Wi-Fi of the emulated phone"
look() { for right in ACCESS_FINE_LOCATION ACCESS_COARSE_LOCATION; do "$adb" shell pm grant "$app" "android.permission.$right"; done; }
look
"$adb" shell settings put secure location_mode 3 || true
"$adb" shell settings put secure location_providers_allowed +gps,+network || true
timeout 180 "$adb" shell am instrument -w -r -e class "$app.AroundOnDeviceTest" "$app.test/androidx.test.runner.AndroidJUnitRunner" | tee "$work/around.txt"
grep -q "^OK (1 test)" "$work/around.txt"
say "The lookout, with the app closed"
timeout 300 "$adb" shell am instrument -w -r -e class "$app.LookoutOnDeviceTest" "$app.test/androidx.test.runner.AndroidJUnitRunner" | tee "$work/lookout.txt"
grep -q "^OK (1 test)" "$work/lookout.txt"
say "The vault, and its copy opened on this computer"
timeout 400 "$adb" shell am instrument -w -r -e class "$app.VaultOnDeviceTest" "$app.test/androidx.test.runner.AndroidJUnitRunner" | tee "$work/vault.txt"
grep -q "^OK (1 test)" "$work/vault.txt"
"$adb" pull "/sdcard/Android/data/$app/files/phone-vault.zip" "$work/phone-vault.zip"
open_phone_vault "$work/phone-vault.zip" 2
say "The names that apps ask for, with the network of the emulated phone"
# What the owner answers with a tap in Android's own question.
allow_names() { "$adb" shell appops set "$app" ACTIVATE_VPN allow; "$adb" shell appops set "$app" GET_USAGE_STATS allow; }
allow_names
timeout 300 "$adb" shell am instrument -w -r -e class "$app.NamesOnDeviceTest" "$app.test/androidx.test.runner.AndroidJUnitRunner" | tee "$work/names.txt"
grep -q "^OK (1 test)" "$work/names.txt"
say "The guard, with a locked and dark phone that is then moved"
timeout 400 "$adb" shell am instrument -w -e console "$(cat "$HOME/.emulator_console_auth_token")" \
  -e class "$app.GuardOnDeviceTest" "$app.test/androidx.test.runner.AndroidJUnitRunner" | tee "$work/guard.txt"
grep -q "^OK (1 test)" "$work/guard.txt"
say "What the dashboard received"
as_owner report

say "The release build, as it is installed on a phone"
"$adb" uninstall "$app" >/dev/null
install "$out/release/app-release.apk"
look
"$adb" logcat -c
"$adb" shell am start -W -n "$app/.MainActivity"
sleep 15
# Android can answer "null root node" for a moment although the app is on the screen, and then writes no file.
read_screen() {
  for _ in 1 2 3 4 5; do
    "$adb" shell "rm -f /sdcard/screen.xml; uiautomator dump /sdcard/screen.xml >/dev/null; test -s /sdcard/screen.xml" && return
    sleep 3
  done
  echo "the screen could not be read" >&2
  return 1
}
words() { "$adb" shell cat /sdcard/screen.xml | tr '>' '\n' | sed -n 's/.* text="\([^"][^"]*\)".*/\1/p'; }
mkdir -p "agents/android/app/build/screens"
# The first screen looks around by itself. It says how much it found, and what the check of the phone found.
read_screen
words | tee "$work/around-screen.txt"
"$adb" exec-out screencap -p >"agents/android/app/build/screens/android-$api-around.png"
grep -qE "signals? around you|Looking around" "$work/around-screen.txt"
grep -q "On this phone: " "$work/around-screen.txt"
# Taps what matches, by where it stands on the screen. The screen is small, so it scrolls down until that comes into sight.
tap() {
  local spot left top right bottom
  for _ in $(seq 14); do
    read_screen
    spot=$("$adb" shell cat /sdcard/screen.xml | tr '>' '\n' | grep -E -- "$1" | sed -n 's/.* bounds="\[\([0-9]*\),\([0-9]*\)\]\[\([0-9]*\),\([0-9]*\)\]".*/\1 \2 \3 \4/p' | sed -n "${2:-1}p" || true)
    read -r left top right bottom <<<"$spot" || true
    if [ -n "$spot" ] && [ $((bottom - top)) -gt 8 ]; then
      "$adb" shell input tap $(((left + right) / 2)) $(((top + bottom) / 2))
      sleep 2
      return
    fi
    "$adb" shell input swipe 160 270 160 150 300
  done
  echo "nothing to tap: $1" >&2
  words >&2
  return 1
}
# Waits for words on the screen.
see() {
  for _ in $(seq 25); do
    read_screen
    ! words | grep -- "$1" >/dev/null || return 0
    sleep 1
  done
  echo "never seen: $1" >&2
  words >&2
  return 1
}
tap ' text="Island"'
sleep 2
# The emulated screen is small, so scroll and read it in parts.
for _ in 1 2 3 4; do
  read_screen
  words | tee -a "$work/screen.txt"
  "$adb" shell input swipe 160 540 160 160 400
done
"$adb" exec-out screencap -p >"agents/android/app/build/screens/android-$api.png"
if "$adb" logcat -d | grep -A15 "FATAL EXCEPTION"; then exit 1; fi
grep -q "things to look at" "$work/screen.txt"
grep -q "has no icon but may use sensitive data" "$work/screen.txt"

say "The vault in the release build"
# The same words as a person would tap. A shrunk app can lose parts that its tests still had.
"$adb" shell am start -W -S -n "$app/.MainActivity"
sleep 8
tap ' text="Island"'
tap ' text="Secure Vault"'
see "It has a password of its own"
# Without the keyboard on the screen, which would hide half of this small one. Typing works all the same.
"$adb" shell 'for i in $(ime list -s); do ime disable $i; done'
tap 'class="android.widget.EditText"' 1
# While a password field has the focus, Android 9 says that the screen never rests, and lets nobody read it. So on by keys.
type_and_go_on() { "$adb" shell input text "correct%shorse%sbattery"; sleep 1; "$adb" shell input keyevent KEYCODE_TAB; sleep 1; }
type_and_go_on
type_and_go_on
"$adb" shell input keyevent KEYCODE_ENTER
see "Your recovery code"
tap ' text="I wrote all eight groups on paper"'
tap ' text="Go to the vault"'
see "The vault is open"
"$adb" shell input keyevent KEYCODE_HOME
sleep 3
"$adb" shell am start -W -n "$app/.MainActivity"
see "The vault is locked"
"$adb" exec-out screencap -p >"agents/android/app/build/screens/android-$api-vault.png"
tap 'class="android.widget.EditText"' 1
type_and_go_on
"$adb" shell input keyevent KEYCODE_ENTER
see "The vault is open"
if "$adb" logcat -d | grep -A15 "FATAL EXCEPTION"; then exit 1; fi

say "The names in the release build"
allow_names
"$adb" shell am start -W -S -n "$app/.MainActivity"
sleep 8
tap ' text="Island"'
tap ' text="What your apps talk to"'
see "Before an app reaches a server"
tap ' text="Turn it on"'
see "Turn it off"
"$adb" shell ping -c 1 -W 1 example.com || true
# Without typing into the search: Android 9 cannot read the screen while a field has the cursor.
tap ' text="example.com"'
tap ' text="Block"'
if "$adb" shell ping -c 1 -W 1 www.example.com 2>&1 | grep "^PING"; then
  echo "a blocked name was still found" >&2
  exit 1
fi
"$adb" exec-out screencap -p >"agents/android/app/build/screens/android-$api-names.png"
if "$adb" logcat -d | grep -A15 "FATAL EXCEPTION"; then exit 1; fi
