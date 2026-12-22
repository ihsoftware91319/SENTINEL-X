# Device research

Researched 22 December 2026. **Verified** means read on the official page. **Reported** means a
search summary only. Nothing here was tested on your devices.

## Infinix Hot 9 and Hot 9 Play

| | Hot 9 (X655) | Hot 9 Play (X680) |
|---|---|---|
| Android | 10, XOS 6 (reported) | Sources disagree: 9 or 10 |
| Motion sensors | Accelerometer, gyroscope, proximity, compass (reported) | Not established |
| Fingerprint | Rear (reported) | Not established |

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
| BiometricPrompt returns a result, not biometric data | [Verified](https://developer.android.com/reference/android/hardware/biometrics/BiometricPrompt) |

Still to confirm against official pages before use: the exact rules for `lockNow` and for wiping a
device on recent Android versions.

Manufacturer battery managers often stop background apps. Continuous monitoring on the Infinix must
be measured on the phone and is not promised.

## Windows

Microsoft's documentation could not be reached during research. The Windows checks were written from
established knowledge of PowerShell and the registry and **have not run on Windows**. CI includes a
Windows job for this. Any check that fails reports "Not tested" with the reason.
