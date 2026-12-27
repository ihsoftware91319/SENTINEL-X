package app.sentinelx.agent

import java.time.LocalDate
import java.time.format.DateTimeParseException
import java.time.temporal.ChronoUnit
import org.json.JSONArray

/** Names as the backend stores them. No rule on the phone can say "malicious". */
enum class Level(val key: String) { SUSPICIOUS("suspicious"), UNUSUAL("unusual") }

data class Finding(
    val rule: String,
    val level: Level,
    /** False when the title only repeats what Android said, true when it draws a conclusion. */
    val inferred: Boolean,
    val title: String,
    val reason: String,
    val action: String,
    val facts: List<Pair<String, String>>,
    /** What makes this the same finding next time. */
    val identity: List<String>,
    /** The app it is about. Findings about the same app belong together. */
    val app: String? = null,
) {
    val fingerprint: String get() = sha256(JSONArray(listOf(rule) + identity).toString().toByteArray()).hex()
}

/**
 * Fixed rules, with no Android calls, so that every one can be tested with made-up phones.
 * They judge what an app may do and where it came from. They do not look inside apps.
 */
object Rules {
    /** Shown on the phone and in the dashboard, so that it is clear what was looked for. */
    val NAMES = linkedMapOf(
        "app.accessibility" to "An app not from a known store may read and control the screen",
        "app.notifications" to "An app not from a known store may read all notifications",
        "app.keyboard" to "The keyboard is not from a known store",
        "app.sms_app" to "The SMS app is not from a known store",
        "app.admin" to "An added app is a device administrator",
        "app.hidden" to "An app not from a known store has sensitive permissions but no icon",
        "app.imitation" to "An app not from a known store has the name of a part of Android",
        "app.many_permissions" to "An app not from a known store can read messages or calls, and more",
        "app.signer_changed" to "An app was replaced by one from another maker",
        "app.new_outside" to "A new app did not come from a known store",
        "phone.no_lock" to "No screen lock is set",
        "phone.certificate" to "Somebody added a certificate that can open encrypted traffic",
        "phone.usb_debugging" to "USB debugging is on",
        "phone.old_patch" to "The Android security patch is older than six months",
        "theft.moved" to "The phone was moved while you had it guarded",
        "theft.restarted" to "The phone was off or restarted while you had it guarded",
        "theft.sim_changed" to "A SIM card was taken out, put in or changed, while the anti-theft watch is on",
        "wifi.new_device" to "A new device is on your own Wi-Fi, while the lookout is on",
        "wifi.router_changed" to "Another device answers as your router, while the lookout is on",
        "wifi.imitation" to "You joined an open copy of a protected Wi-Fi, while the lookout is on",
        "wifi.open" to "You joined a Wi-Fi without a password, while the lookout is on",
        "wifi.weak" to "You joined a Wi-Fi with outdated protection, while the lookout is on",
        "tag.follows" to "A tracking tag was near you in several places, while the lookout is on",
    )

    /** These happen once. For the others it matters whether they are still true. */
    val ONCE = setOf("app.signer_changed", "app.new_outside", "theft.moved", "theft.restarted", "theft.sim_changed") +
        setOf("wifi.new_device", "wifi.router_changed", "wifi.imitation", "wifi.open", "wifi.weak", "tag.follows")

    /** Announced although they are merely unusual, because the owner turned the lookout on to hear of them. */
    val TELL = setOf("wifi.new_device", "wifi.open", "wifi.weak")

    private val SYSTEM_NAMES = setOf(
        "android", "android system", "android system webview", "system", "system ui", "system update", "system service",
        "settings", "security", "google", "google play", "google play store", "google play services", "play store",
        "play protect", "google play protect", "phone", "messages", "contacts", "package installer", "software update",
    )

    private const val CHECK_APP =
        "If you do not know this app, open its settings below and uninstall it. If Android refuses, first take away its special access."

    /**
     * @param known signers of each app seen before. Null on the first check, which only sets the
     *   starting point: apps that were already there are not "new".
     */
    fun judge(phone: Snapshot, known: Map<String, Set<String>>?, today: LocalDate): List<Finding> = buildList {
        phone.apps?.forEach { app ->
            if (app.origin == Origin.OUTSIDE) outside(app, known)
            if (Power.ADMIN in app.powers) admin(app)
            val before = known?.get(app.id)
            // An update by the same maker keeps a signer or proves the change with its history.
            if (!before.isNullOrEmpty() && app.lineage.isNotEmpty() && before.none(app.lineage::contains)) {
                add(
                    app.finding(
                        "app.signer_changed", Level.SUSPICIOUS, true, "${app.name} was replaced by an app from another maker",
                        "The app has the same internal name but another signature. Android allows that only after the old app was " +
                            "removed. A copy with added code looks like this, and so does the same app from another store.",
                        "If you did not do this on purpose, uninstall it and install it again from Google Play.",
                        listOf(app.signers.sorted().joinToString()),
                    ),
                )
            }
        }
        settings(phone, today)
    }

    private fun InstalledApp.finding(
        rule: String, level: Level, inferred: Boolean, title: String, reason: String, action: String, extra: List<String> = emptyList(),
    ) = Finding(
        rule, level, inferred, title, reason, action,
        listOfNotNull(
            "App" to id, ("Version" to version).takeIf { version.isNotEmpty() },
            "Installed by" to (installer ?: "Android does not say"),
            ("May use" to granted.joinToString()).takeIf { granted.isNotEmpty() },
            ("Special access" to powers.joinToString { it.text }).takeIf { powers.isNotEmpty() },
        ),
        listOf(id) + extra, id,
    )

    private fun MutableList<Finding>.outside(app: InstalledApp, known: Map<String, Set<String>>?) {
        val origin = if (app.installer == null) "Android does not know which store it came from."
        else "It came through ${app.installer}, which is not a known store."
        fun power(power: Power, rule: String, title: String, reason: String) {
            if (power in app.powers) add(app.finding(rule, Level.SUSPICIOUS, true, title, "$reason $origin", CHECK_APP))
        }
        power(
            Power.ACCESSIBILITY, "app.accessibility", "${app.name} may read and control the screen",
            "This access is meant for people who need help using the phone. Banking malware asks for it first, because it can then read and tap everything.",
        )
        power(
            Power.NOTIFICATIONS, "app.notifications", "${app.name} may read all notifications",
            "Notifications contain messages and one-time codes. Watch and car apps need this access, and spying apps want it.",
        )
        power(Power.KEYBOARD, "app.keyboard", "${app.name} is your keyboard", "A keyboard sees everything you type, including passwords.")
        power(Power.SMS_APP, "app.sms_app", "${app.name} is your SMS app", "It can read, hide and send text messages, including one-time codes.")

        val messages = app.granted.any { it == "SMS" || it == "call history" }
        if (!app.visible && app.granted.isNotEmpty()) {
            add(
                app.finding(
                    "app.hidden", Level.SUSPICIOUS, true, "${app.name} has no icon but may use sensitive data",
                    "You cannot see or open it from the home screen, yet it may use: ${app.granted.joinToString()}. Spying apps hide like " +
                        "this. Add-ons of other apps have no icon either. $origin",
                    CHECK_APP,
                ),
            )
        } else if (messages && app.granted.size >= 4) {
            add(
                app.finding(
                    "app.many_permissions", Level.UNUSUAL, true, "${app.name} may read messages or calls, and much more",
                    "It may use: ${app.granted.joinToString()}. Together these show who you talk to and where you are. Messengers can need them. $origin",
                    "Take away what it does not need in its settings, or uninstall it.",
                ),
            )
        }
        if (app.name.lowercase() in SYSTEM_NAMES) {
            add(
                app.finding(
                    "app.imitation", Level.SUSPICIOUS, true, "An added app calls itself \"${app.name}\"",
                    "That is the name of a part of Android, which would not be an added app. Malware uses such names so that nobody removes it. $origin",
                    CHECK_APP,
                ),
            )
        }
        if (known != null && app.id !in known) {
            add(
                app.finding(
                    "app.new_outside", Level.UNUSUAL, false, "New app, not from a known store: ${app.name}",
                    "Most malware on phones arrives as a file or link outside a store. Many good apps do too.",
                    "If you did not install it yourself, uninstall it.", listOf(app.signers.sorted().joinToString()),
                ),
            )
        }
    }

    private fun MutableList<Finding>.admin(app: InstalledApp) = add(
        app.finding(
            "app.admin", if (app.origin == Origin.OUTSIDE) Level.SUSPICIOUS else Level.UNUSUAL, false, "${app.name} is a device administrator",
            "It may lock the phone or erase it, and cannot be uninstalled while it has this right. Work and find-my-phone apps use it, and so does malware.",
            "If you did not choose this, switch it off in the phone's settings under device admin apps, then uninstall the app.",
        ),
    )

    private fun MutableList<Finding>.settings(phone: Snapshot, today: LocalDate) {
        if (phone.screenLock == false) {
            add(
                Finding(
                    "phone.no_lock", Level.SUSPICIOUS, false, "No screen lock is set",
                    "Whoever picks up the phone can open everything on it.",
                    "Set a PIN, pattern or password in the phone's security settings.", emptyList(), emptyList(),
                ),
            )
        }
        phone.certificates.orEmpty().forEach {
            add(
                Finding(
                    "phone.certificate", Level.SUSPICIOUS, false, "A certificate was added to this phone",
                    "Whoever holds its key can read the encrypted traffic of some apps. Workplaces and ad blockers use this, and so do attackers.",
                    "If you did not add it, remove it in the security settings under user credentials.",
                    listOf("Certificate" to it.name, "Fingerprint" to it.fingerprint), listOf(it.fingerprint),
                ),
            )
        }
        if (phone.usbDebugging == true) {
            add(
                Finding(
                    "phone.usb_debugging", Level.UNUSUAL, false, "USB debugging is on",
                    "A computer you allowed can then install apps and copy data over the cable.",
                    "Turn it off in the developer options when you do not need it.", emptyList(), emptyList(),
                ),
            )
        }
        val patch = try {
            phone.securityPatch?.let(LocalDate::parse)
        } catch (_: DateTimeParseException) {
            null
        }
        if (patch != null && ChronoUnit.MONTHS.between(patch, today) >= 6) {
            add(
                Finding(
                    "phone.old_patch", Level.UNUSUAL, false, "The security patch is from $patch",
                    "Holes found in Android since then stay open on this phone.",
                    "Look for a system update. If there is none, keep to apps from Google Play and do not use this phone for what matters most.",
                    listOf("Security patch" to patch.toString()), listOf(patch.toString()),
                ),
            )
        }
    }
}
