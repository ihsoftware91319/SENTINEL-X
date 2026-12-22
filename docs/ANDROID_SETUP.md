# Android app

Supports Android 9 and later. It enrolls the phone, reports status, security settings and the sensor
list, and shows what the phone supports. Everything else for Android is still planned.

**It has not run on a real phone yet.** Its logic is tested on simulated Android versions, and its
network code against the real backend.

## Build and install

1. Install [Android Studio](https://developer.android.com/studio) and open `agents/android`.
2. On the phone, turn on Developer options and USB debugging, then connect it.
3. Press Run. Turn USB debugging off again afterwards.

Without Android Studio, with JDK 17 and the SDK installed:

```bash
cd agents/android && ./gradlew installDebug
```

This is a debug build signed with your local debug key. A release needs your own signing key, which
must never be committed.

## Enroll the phone

1. Start the backend with TLS, as described under "Devices on your home network" in
   [INSTALLATION.md](INSTALLATION.md).
2. In the dashboard, choose **Enroll a device**.
3. In the app, enter the address shown.
4. Compare the fingerprint in the app with the one in the dashboard. Continue only if they match.
5. Enter the code.

## What to expect

| Topic | Behaviour |
|---|---|
| Reporting | Every minute while the app is open, about every 15 minutes otherwise |
| Infinix battery saving | May delay or stop background reports. Allow the app to run in the background in the battery settings. |
| Total CPU use | Hidden by Android, so shown as "Not measured" |
| Device key | Created in Android Keystore. The dashboard shows whether the phone used secure hardware. |
| Permissions | None that need your approval. Later modules will ask when you turn them on. |

## Please check on your phone

- [ ] The app opens and lists what the phone supports
- [ ] The sensor list in the dashboard matches the phone
- [ ] Where the device key is held
- [ ] Reports still arrive after an hour with the screen off
