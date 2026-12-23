# Android app

Supports Android 9 and later. It checks the phone by itself, without a computer or internet, and can
send what it finds to your dashboard.

**On a real phone only the start is tried so far:** it installed and finished its first check on an
Infinix with Android 10. Connecting that phone, its notifications and its battery saving are not tried
yet. The app is tested on simulated Android 9, 10, 14 and 16, and on emulated Android 9 and 10 together
with the real backend.

## What it checks

| Checked | It points out |
|---|---|
| Apps you added that are not from a known store | Control over the screen, reading notifications, being the keyboard or SMS app, no icon but sensitive permissions, a name like a part of Android |
| All apps you added | Device administrators, and an app replaced by one from another maker |
| New apps | Those that did not come from a known store |
| The phone | No screen lock, an old security patch, USB debugging, added certificates |

It does not look inside apps and does not replace Google Play Protect. Keep that on.

## Build and install

With JDK 17 or newer and the Android SDK, and the phone connected with USB debugging on:

```bash
cd agents/android && ./gradlew installDebug
```

Turn USB debugging off again afterwards. The app reminds you.

Android accepts an update only when it is signed with the same key as the installed app. For your own
release build, set `SENTINEL_KEYSTORE` to your keystore file with a key called `sentinel-x`, set
`SENTINEL_KEYSTORE_PASSWORD`, and run `./gradlew assembleRelease`. Never commit the keystore.

When you open an app file on the phone, Android asks whether to allow installing from that source, and
Play Protect may warn about an app it does not know. Turn the permission off again afterwards. Google is
introducing extra steps for apps from unverified developers. They began in four countries in September
2026 and are planned everywhere for 2027. Installing over USB stays possible.
([Google](https://android-developers.googleblog.com/2026/06/android-developer-verification.html))

## Connect it to the dashboard (optional)

1. Start the computer with `bash scripts/start.sh --phone`. It prints an address.
2. In the dashboard, choose **Enroll a device**.
3. In the app, open **Laptop** and enter the address.
4. Compare the fingerprint in the app with the one in the dashboard. Continue only if they match.
5. Enter the code.

If the computer gets another address later, choose **The laptop has a new address** in the app. It
accepts only the same computer, so nobody else can take its place.

## What to expect

| Topic | Behaviour |
|---|---|
| Checks | When you open the app, and about every 15 minutes otherwise |
| Infinix battery saving | May delay or stop checks. The app shows when more than two hours were missed, and has a button for the battery settings. |
| Away from home | Findings wait on the phone and are sent once when it is back |
| Permissions | It may see which apps are installed. That is granted with the installation. From Android 13 on it asks for notifications. |
| What is sent | Findings, readings and what the phone supports. Not the list of apps. |
| Total CPU use | Hidden by Android, so shown as "Not measured" |
| Device key | Created in Android Keystore. The dashboard shows whether the phone used secure hardware. |

## Please check on your phone

- [ ] The app opens and the first check finishes
- [ ] The Apps tab shows the right store for your apps. If apps from the phone's own store are called unknown, that is a mistake to report.
- [ ] A notification appears for something important
- [ ] No gap is shown after a night with the screen off
- [ ] It enrolls, and the dashboard shows where the device key is held
