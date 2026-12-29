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

## Lookout (optional)

Off until you turn it on under **Around**. It goes on when the app is closed, and a notification shows as long as it is on.

1. At home, open **Around** and say that the Wi-Fi is yours.
2. Choose **Turn the lookout on**.
3. Under **Safety**, turn battery saving off for the app, or the phone may stop the lookout.

| Warning | When |
|---|---|
| A new device on your Wi-Fi | A hardware address that was never there before. The first day is for learning, without warnings. |
| Another device answers as your router | The router's hardware address changed behind the same transmitter |
| A tag moves with you | The same tag was near in three different places, at least 30 minutes apart from first to last |
| A Wi-Fi without a password, or with WEP or the first WPA | When you join it, once for each network |
| This Wi-Fi may be a copy | It is open, while a network with the same name has a password, or had one when you used it before |

| Limit | Why |
|---|---|
| A tag is noticed after half an hour or more, not at once | One place proves nothing, because most tags belong to somebody nearby |
| A tag beside its owner is not noticed | It changes its address every 15 minutes. So a companion's keys cause no warning, and neither does a follower who stays near. |
| Tags that do not follow the known formats stay invisible | So do trackers with their own SIM card, which use no Bluetooth |
| Tags are judged only where at least three Wi-Fi networks are heard | That is how it tells places apart without your position |
| A device you know can look new | Phones make up a new address after they forget a Wi-Fi, and some repeaters change addresses |
| A device can be missed | One that copies a known address, that hides behind a repeater, or that left again between two looks |
| New devices are noticed up to Android 12 | Later versions hide hardware addresses from apps. The app says so. |
| From Android 11 on, open the app after a restart | Only then may it look around again |
| It uses battery | About every 10 minutes it searches for some seconds. How much that costs on an Infinix is not measured. |

## Attack drill

Open **Safety**, then **Attack drill**, then **Start the drill**. It takes about 15 seconds.

- It imitates 21 attacks: apps, Wi-Fi, tracking tags, and theft. Nothing is installed, sent or changed, and no alarm sounds.
- Orange is missed for now, because something is off or the lookout is still learning. A button leads to the switch.
- Red gets past in any case, and the drill says what helps instead.
- At the end one notification must arrive. If it does not, a real warning would not reach you either.
- It tests how the phone judges, not whether its radio hears a real tag or its sensor feels a real thief. For that, try the guard
  yourself, and carry a tag of somebody who agrees.

## Secure Vault (optional)

Open **Island**, then **Secure Vault**. It works without a laptop, and nothing is sent.

1. Choose a password of at least 12 characters that you use nowhere else.
2. Write the recovery code on paper. It is shown once. If you lose both, nobody can open the vault.
3. Tap the lit door and choose photos or documents.
4. Look at one, or take one out, to see that it is fine. Then delete the original yourself, also from the bin of the gallery.
5. Choose **Save a copy**, and move the copy to your laptop. Without a copy, a broken phone takes the vault with it.

| What | How |
|---|---|
| It locks | When you leave its page or the app, when the screen goes dark, and after three minutes without use |
| Screenshots | Blocked while it is open |
| A new phone | Install the app, open **Secure Vault** and choose **Bring a copy back** |
| On the laptop | `open-vault`, see [INSTALLATION.md](INSTALLATION.md) |

| Limit | Why |
|---|---|
| Only pictures can be looked at inside | Other files must be taken out, and are then readable for everyone who has the phone |
| The laptop's vault cannot be brought to the phone | It asks for more memory than an app may use on every phone |
| Anyone who can use the unlocked phone can delete the vault | Android lets them remove the whole app too |
| Opening takes some seconds on slow phones | Each guess must cost work. How long it takes on an Infinix is not measured. |

## A lock for the app (optional)

Open **Phone** and choose **Turn the lock on**. It needs a screen lock on the phone.

- When the app was closed for a minute, it asks for your fingerprint or the screen lock, and shows nothing until then.
- Screenshots of the app are not possible while the lock is on.
- Android does the asking and answers only yes or no. Whoever knows your PIN gets in too.
- Checks, warnings and their notifications go on behind the lock.

## What your apps talk to (optional)

Open **Island**, then **What your apps talk to**, then **Turn it on**. Android asks whether the app may set up a VPN. Say yes only if
no other VPN is needed on this phone, because Android allows one at a time.

- You see the names that the phone looks up, such as `ads.example.com`, and can block one. Names that end with it are blocked too.
- Only these questions pass through the app. They go on to the same server as before, and nothing goes to another computer.
- For the data each app used, choose **Open usage access** and allow SENTINEL X there.

| Limit | Why |
|---|---|
| It shows names, not what was said | Apps encrypt that, and this app does not break it open |
| Some names are missing | Browsers with "secure DNS" ask under their own encryption, and "Private DNS" with a fixed server hides all of them |
| It cannot tell which app asked | Android asks on behalf of every app, and names itself as the one who asks |
| Blocking a name can break an app | Allow it again on the same page |
| It ends when another VPN starts | The page then says so |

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
| Carried away level and in a straight line, it notices nothing | Then no sensor changes enough. Lay it on a slope, or plug it in |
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
| Lookout | Off at first. When on, about every 10 minutes and when you join a Wi-Fi |
| Checks | When you open the app, and about every 15 minutes otherwise |
| Infinix battery saving | May delay or stop checks. The app shows when more than two hours were missed, and has a button for the battery settings. |
| Away from home | Findings wait on the phone and are sent once when it is back |
| Permissions | It may see which apps are installed. That is granted with the installation. For the look around and the lookout it asks for your location, and from Android 12 on for nearby devices. From Android 13 on it asks for notifications. |
| What is sent | Findings, readings, what the phone supports and, with anti-theft on, the estimate with its signs. Not the list of apps, and not which Bluetooth device you chose. Of the lookout, only its warnings, which name the device, tag or Wi-Fi, and when it last looked. |
| Total CPU use | Hidden by Android, so shown as "Not measured" |
| Device key | Created in Android Keystore. The dashboard shows whether the phone used secure hardware. |

## Please check on your phone

- [ ] The app opens and the first check finishes
- [ ] The island turns smoothly under your finger, and the flight to a landmark does not stutter
- [ ] Apps shows the right store for your apps. If apps from the phone's own store are called unknown, that is a mistake to report.
- [ ] Around finds your own Wi-Fi, your headphones and your laptop, and turns smoothly
- [ ] A notification appears for something important
- [ ] The lookout knows the devices you have at home, and after a day it warns of a visitor's phone
- [ ] After a night, the lookout's last look was a few minutes ago
- [ ] No gap is shown after a night with the screen off
- [ ] It enrolls, and the dashboard shows where the device key is held
- [ ] After the laptop got another address, the phone reports again by itself
- [ ] The sensor test says "works" for the accelerometer
- [ ] The guard sounds the alarm with the screen off, and stops when you unlock the phone
- [ ] The vault opens in a few seconds, shows a photo, and is locked after you leave the app
- [ ] A saved copy of the vault opens on the laptop
- [ ] After a night of guarding, no line says that Android stopped it
