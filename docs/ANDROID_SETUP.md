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

## Look around

The first screen. Each time you open the app it searches for about 15 seconds.

| Way | What it finds |
|---|---|
| Wi-Fi | Networks nearby, their protection, and names or makers that are typical of cameras |
| Bluetooth | Headphones, watches, TVs and computers, and tracking tags such as AirTag, SmartTag and Tile |
| Your own Wi-Fi | Every device that answers: cameras, TVs, printers, your laptop. Only after you say that the network is yours |

| Limit | Why |
|---|---|
| An empty list does not prove that there is no camera | One that records to a card, uses mobile data or is on another network cannot be heard |
| "Possible" means a guess | Names and makers can mislead. Tap a device to see the reasons. |
| The direction in the picture means nothing | A phone cannot tell where a signal comes from |
| It asks for your location | Android ties nearby names to it. The app does not read your position. |
| Four Wi-Fi searches in two minutes | A limit of Android. The app says when it shows older results. |

It connects to nobody's camera. Say that a Wi-Fi is yours only if it is, or if you have permission.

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

## Anti-theft (optional)

Off until you turn it on under **Guard**. A notification shows as long as it is on.

1. Set a screen lock first. Only that can tell you from others.
2. Under **Phone**, choose **Test the sensors** and move the phone while it runs.
3. Under **Guard**, turn it on. If you like, choose a paired watch or headphones as a sign that you are near.
4. To guard the phone, choose **Start guarding**, lock it and put it down.

If it is then moved, taken out of a pocket or unplugged, it vibrates. Unlock it within 10 seconds, or the
alarm sounds for up to two minutes. Unlocking always ends the guard.

| Limit | Why |
|---|---|
| Whoever switches the phone off ends the guard | No app can prevent that. It is recorded, and shown after the restart. |
| Whoever knows your PIN counts as you | The estimate rests on unlocking |
| The volume keys can make the alarm quieter | Android leaves them to whoever holds the phone |
| The battery drains faster while guarding | The phone must stay awake. The app shows what it used. |
| Battery saving may stop it | The app shows from when to when. Turn battery saving off for it. |
| It does not find a lost phone | Location is not recorded. Use Google's Find Hub for that. |

## Connect it to the dashboard (optional)

1. Start SENTINEL X on the computer with its icon, or with `bash scripts/start.sh --phone`.
2. In the dashboard, choose **Enroll a device**. It shows the address for the phone.
3. In the app, open **Laptop** and enter the address.
4. Compare the fingerprint in the app with the one in the dashboard. Continue only if they match.
5. Enter the code.

If the router gives the computer another address, the phone finds it by itself:

- When a report fails, it tries one door of each address on the Wi-Fi, and accepts only the certificate that you confirmed.
  Nobody else can take the computer's place, and nobody else gets a report.
- It does so only on a Wi-Fi with the same kind of addresses as where the computer was last reached. Another Wi-Fi can
  use the same ones. Its devices then see a connection that closes again.
- While the app is open it searches at once, in the background at most once an hour.
- On another Wi-Fi of yours, open **Laptop** and choose **Search this Wi-Fi for the laptop**, or enter the address.
- Of a large network, only the 254 addresses nearest to the phone are tried.

## What to expect

| Topic | Behaviour |
|---|---|
| Look around | Each time you open the app, never in the background |
| Checks | When you open the app, and about every 15 minutes otherwise |
| Infinix battery saving | May delay or stop checks. The app shows when more than two hours were missed, and has a button for the battery settings. |
| Away from home | Findings wait on the phone and are sent once when it is back |
| Permissions | It may see which apps are installed. That is granted with the installation. For the look around it asks for your location, and from Android 12 on for nearby devices. From Android 13 on it asks for notifications. |
| What is sent | Findings, readings, what the phone supports and, with anti-theft on, the estimate with its signs. Not the list of apps, and not which Bluetooth device you chose. |
| Total CPU use | Hidden by Android, so shown as "Not measured" |
| Device key | Created in Android Keystore. The dashboard shows whether the phone used secure hardware. |

## Please check on your phone

- [ ] The app opens and the first check finishes
- [ ] The island turns smoothly under your finger, and the flight to a landmark does not stutter
- [ ] Apps shows the right store for your apps. If apps from the phone's own store are called unknown, that is a mistake to report.
- [ ] Around finds your own Wi-Fi, your headphones and your laptop, and turns smoothly
- [ ] A notification appears for something important
- [ ] No gap is shown after a night with the screen off
- [ ] It enrolls, and the dashboard shows where the device key is held
- [ ] After the laptop got another address, the phone reports again by itself
- [ ] The sensor test says "works" for the accelerometer
- [ ] The guard sounds the alarm with the screen off, and stops when you unlock the phone
- [ ] After a night of guarding, no line says that Android stopped it
