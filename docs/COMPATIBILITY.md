# Device research

Researched 22 December 2026. **Verified** means read on the official page. **Reported** means a
search summary only. Apart from the Windows section, nothing here was tested on your devices.

## Infinix Hot 9 and Hot 9 Play

| | Hot 9 (X655) | Hot 9 Play (X680) |
|---|---|---|
| Android | 10, XOS 6 ([GSMArena](https://m.gsmarena.com/infinix_hot_9-10156.php)) | 9, on the 2 GB model the Go edition ([GSMArena](https://m.gsmarena.com/infinix_hot_9_play-10285.php)). Other sources say 10. |
| Can the app be installed | Yes, it needs Android 9 | Yes, it needs Android 9 |
| Motion sensors | Accelerometer, gyroscope, proximity, compass (reported) | The same (reported) |
| Fingerprint | Rear (reported) | Rear (reported) |

These are two different phones, so confirm which one you have. The app will detect sensors at run
time and will not assume any of this.

## Zero Lifestyle Qube

| Question | Finding |
|---|---|
| Companion app | A "ZERO LIFESTYLE" app exists for iOS (reported). Whether the Qube uses it is not confirmed. |
| Public API or SDK | None found |
| Bluetooth version and services | Not stated in any source found |
| Protocol | Unknown. Some low-cost watches share protocols that Gadgetbridge supports. No link to the Qube was found. |

So the adapter will rely only on standard Bluetooth. Three things need the actual watch:

1. Does Android keep it bonded and report connect and disconnect?
2. Does it expose the standard Battery Service (`0x180F`)?
3. Does its app mirror another app's notifications?

A free scanner such as nRF Connect answers the first two in a few minutes.

## Android limits that shape the design

| Fact | Source |
|---|---|
| Since Android 9, background apps receive no accelerometer or gyroscope events. A visible foreground service is needed. | [Verified](https://developer.android.com/develop/sensors-and-location/sensors/sensors_overview) |
| Apps targeting Android 11+ see a filtered app list without `QUERY_ALL_PACKAGES`, which Google Play must approve | [Verified](https://developer.android.com/training/package-visibility) |
| Linking a connection to an app needs Android 10 and the active VPN service | [Reported from the reference](https://developer.android.com/reference/android/net/ConnectivityManager) |
| Apps targeting Android 12+ generally cannot start a foreground service from the background | [Verified](https://developer.android.com/develop/background-work/services/fgs/restrictions-bg-start) |
| System callbacks for a companion device's presence start at Android 12. Android 10 needs its own Bluetooth monitoring. | [Reported from the reference](https://developer.android.com/reference/android/companion/CompanionDeviceManager) |
| `/proc/net/arp` is closed to apps since Android 10. `ip neigh` still shows hardware addresses, until Android 13 closes that too for apps that target Android 12L or later. | [Reported from Android's source](https://android.googlesource.com/platform/packages/modules/NetworkStack/+/84221d99%5E%21) |
| Tags away from their owner keep one Bluetooth address for 24 hours. Near the owner they change it every 15 minutes. | [Verified in the draft standard](https://www.ietf.org/archive/id/draft-ledvina-apple-google-unwanted-trackers-02.html) |
| BiometricPrompt returns a result, not biometric data | [Verified](https://developer.android.com/reference/android/hardware/biometrics/BiometricPrompt) |

| A sensor that does not wake the phone loses events while it sleeps, unless the app keeps it awake | [Verified](https://source.android.com/docs/core/interaction/sensors/suspend-mode) |
| A foreground service of the type "special use" has no runtime condition and is not on the list of types that may not start after a restart | [Verified](https://developer.android.com/develop/background-work/services/fgs/service-types) |

So the guard keeps the phone awake while it is on. The estimate of who has the phone does not. For that it
uses the phone's own "significant motion" detector, which cheaper phones may not have. The app says if it is missing.

GSMArena lists the X680B with an accelerometer, a gyroscope, a proximity sensor and a compass
([GSMArena](https://m.gsmarena.com/infinix_hot_9_play-10285.php)). The sensor test in the app shows what is true.

Still to confirm against official pages before use: the exact rules for `lockNow` and for wiping a
device on recent Android versions.

Manufacturer battery managers often stop background apps. Continuous monitoring on the Infinix must
be measured on the phone and is not promised.

## Windows

The checks run on Windows Server in CI. On 22 December 2026 version 0.3.0 also ran on one Windows 10
laptop (22H2), for about 13 minutes at the time of this record:

| Check | On Windows 10 |
|---|---|
| Services, startup items, sign-ins and accounts | Read completely |
| Running programs | 264 read. Windows hid the file path of 3. |
| Connections | 120 read. 17 were not linked to a program, which is normal for closing ones. |
| Defender and firewall state | Read. Not yet compared with the Windows Security app. |
| Detection rules | Ran and found nothing, so no false alarm and also no proof that they catch something |
| Change history | No change happened, so not shown to work there |
| Installed software | Not looked at |

Version 0.4.0 ran on the same laptop later that day. It read Defender's detections completely, 273
running programs (3 without a file path) and 121 connections (13 not linked to a program). Again no
rule found anything, so a real detection or incident has not been seen on Windows 10.

Version 0.5.0 ran there on 23 December 2026. It read all 623 firewall rules, blocked one address and
took the block back. Blocking a port or a program has not been tried on Windows 10.

Windows 11 has not been tried. Any check that fails reports "Not tested" with the reason.

Microsoft documents Defender's severity 3 as high and 4 as severe, while Defender itself is known to
use 4 and 5. SENTINEL X therefore says "high or severe" for all three.

## Threat databases

| Service | What the page says | Source |
|---|---|---|
| AbuseIPDB | 1,000 checks a day on the free plan. Recommends 75 to 100 for blocking. | [Verified](https://docs.abuseipdb.com/) |
| URLhaus | Free under fair use, with a key. No number is given for lookups. | [Verified](https://urlhaus.abuse.ch/api/) |
| AlienVault OTX | Address and header taken from the official SDK. No limit was found. | [Verified](https://github.com/AlienVault-OTX/OTX-Python-SDK) |

The format of URLhaus and OTX answers comes from other open-source clients, because the official pages
could not be read. No service has been tried with a real key yet. An answer in another format is shown
as a problem, never as "not listed".
