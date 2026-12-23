package app.sentinelx.agent

import android.Manifest
import android.app.admin.DevicePolicyManager
import android.app.KeyguardManager
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.content.pm.ApplicationInfo
import android.content.pm.PackageInfo
import android.content.pm.PackageManager
import android.content.pm.Signature
import android.os.Build
import android.provider.Settings
import android.provider.Telephony
import androidx.core.app.NotificationManagerCompat
import java.security.KeyStore
import java.security.cert.X509Certificate

/** Where an app came from, as far as Android says. */
enum class Origin { SYSTEM, STORE, OUTSIDE }

/** Powers that are switched on one by one in the settings, and that say more than any permission. */
enum class Power(val text: String) {
    ACCESSIBILITY("reads and controls the screen"),
    NOTIFICATIONS("reads all notifications"),
    ADMIN("device administrator"),
    KEYBOARD("is the keyboard"),
    SMS_APP("is the SMS app"),
}

data class InstalledApp(
    val id: String,
    val name: String,
    val version: String,
    val origin: Origin,
    /** Name of the store or program that installed it, if Android knows. */
    val installer: String?,
    /** Whether it can be opened from the home screen. */
    val visible: Boolean,
    /** Sensitive kinds of data it may use now, such as "SMS". Only what was granted. */
    val granted: List<String>,
    val powers: Set<Power>,
    /** SHA-256 of the certificates it is signed with now. */
    val signers: Set<String>,
    /** The same with the older ones that its maker replaced properly. */
    val lineage: Set<String>,
)

data class UserCertificate(val name: String, val fingerprint: String)

/** One look at the phone. A null means that this part could not be read, never that it is fine. */
data class Snapshot(
    /** Without this app, which does not judge itself. */
    val apps: List<InstalledApp>?,
    val systemApps: Int,
    val screenLock: Boolean?,
    val usbDebugging: Boolean?,
    val securityPatch: String?,
    val certificates: List<UserCertificate>?,
    val missing: List<String>,
    val selfFromStore: Boolean = false,
)

private val SENSITIVE = linkedMapOf(
    "SMS" to listOf(Manifest.permission.READ_SMS, Manifest.permission.RECEIVE_SMS, Manifest.permission.SEND_SMS),
    "call history" to listOf(Manifest.permission.READ_CALL_LOG),
    "microphone" to listOf(Manifest.permission.RECORD_AUDIO),
    "camera" to listOf(Manifest.permission.CAMERA),
    "location" to listOf(Manifest.permission.ACCESS_FINE_LOCATION, Manifest.permission.ACCESS_COARSE_LOCATION),
    "contacts" to listOf(Manifest.permission.READ_CONTACTS),
    "calendar" to listOf(Manifest.permission.READ_CALENDAR),
)

/** Known stores. A store that the maker preinstalled is recognised by its right to install silently. */
private val STORES = setOf("com.android.vending", "com.google.android.feedback", "org.fdroid.fdroid")

/** Reads installed apps and a few settings. It only reads, and asks for no permission by a dialog. */
class PhoneReader(private val context: Context) {
    private val packages: PackageManager = context.packageManager

    fun read(): Snapshot {
        val missing = mutableListOf<String>()
        fun <T> part(name: String, block: () -> T): T? = try {
            block()
        } catch (e: Exception) {
            missing += "$name: ${if (e is SecurityException) "Android denied access" else "failed with ${e.javaClass.simpleName}"}"
            null
        }

        val installed = part("installed apps") {
            // Below Android 11 every app may see this list. From there on it needs the declared permission.
            if (Build.VERSION.SDK_INT >= 30 && context.checkSelfPermission(Manifest.permission.QUERY_ALL_PACKAGES) != PackageManager.PERMISSION_GRANTED) {
                throw SecurityException()
            }
            packages.getInstalledPackages(PackageManager.GET_PERMISSIONS).filter { it.applicationInfo != null }
        }
        val holders = Power.entries.associateWith { power ->
            part("apps with special access (${power.text})") { holders(power) }.orEmpty()
        }
        val visible = part("home screen entries") { launchable() }
        val (system, own) = installed.orEmpty().partition { it.isSystem }
        val apps = installed?.let {
            own.filter { it.packageName != context.packageName }.mapNotNull { info ->
                // An app can be removed while the list is being read.
                try {
                    describe(info, visible, holders)
                } catch (_: PackageManager.NameNotFoundException) {
                    null
                }
            }
        }
        return Snapshot(
            apps, system.size,
            part("screen lock") { context.getSystemService(KeyguardManager::class.java).isDeviceSecure },
            part("USB debugging") { Settings.Global.getInt(context.contentResolver, Settings.Global.ADB_ENABLED, 0) == 1 },
            Build.VERSION.SECURITY_PATCH.takeIf { it.isNotBlank() },
            part("added certificates") { userCertificates() },
            missing,
            installerOf(context.packageName)?.let(::isStore) == true,
        )
    }

    private val PackageInfo.isSystem get() = applicationInfo!!.flags and ApplicationInfo.FLAG_SYSTEM != 0

    private fun describe(info: PackageInfo, visible: Set<String>?, holders: Map<Power, Set<String>>): InstalledApp {
        val id = info.packageName
        val signing = packages.getPackageInfo(id, PackageManager.GET_SIGNING_CERTIFICATES).signingInfo
        val now = signing?.apkContentsSigners.orEmpty().prints()
        val past = if (signing == null || signing.hasMultipleSigners()) emptySet() else signing.signingCertificateHistory.orEmpty().prints()
        val installer = installerOf(id)
        val granted = info.requestedPermissions.orEmpty().filterIndexed { i, _ ->
            info.requestedPermissionsFlags!![i] and PackageInfo.REQUESTED_PERMISSION_GRANTED != 0
        }.toSet()
        return InstalledApp(
            id, nameOf(info.applicationInfo!!), info.versionName.orEmpty().take(60),
            if (installer != null && isStore(installer)) Origin.STORE else Origin.OUTSIDE,
            installer?.let { runCatching { nameOf(packages.getApplicationInfo(it, 0)) }.getOrDefault(it) },
            // Unknown must not turn into an accusation.
            visible == null || id in visible,
            SENSITIVE.filterValues { group -> group.any(granted::contains) }.keys.toList(),
            holders.filterValues { id in it }.keys,
            now, now + past,
        )
    }

    /** Names come from the app itself, so they are shortened and stripped of control characters. */
    private fun nameOf(info: ApplicationInfo): String =
        info.loadLabel(packages).toString().filterNot { it.isISOControl() || it.category == CharCategory.FORMAT }.trim().take(80)
            .ifEmpty { info.packageName }

    private fun Array<out Signature>.prints() = map { sha256(it.toByteArray()).hex() }.toSet()

    /** Not knowing where an app came from must not hide the app itself. */
    private fun installerOf(id: String): String? = try {
        if (Build.VERSION.SDK_INT >= 30) packages.getInstallSourceInfo(id).installingPackageName
        else @Suppress("DEPRECATION") packages.getInstallerPackageName(id)
    } catch (_: PackageManager.NameNotFoundException) {
        null
    } catch (_: IllegalArgumentException) {
        null
    }

    private fun isStore(id: String): Boolean {
        if (id in STORES) return true
        // The screen for opening an APK file and the USB cable have the same right, but are no stores.
        if (id == "com.android.shell" || id.endsWith("packageinstaller")) return false
        return packages.checkPermission(Manifest.permission.INSTALL_PACKAGES, id) == PackageManager.PERMISSION_GRANTED
    }

    private fun launchable(): Set<String> =
        packages.queryIntentActivities(Intent(Intent.ACTION_MAIN).addCategory(Intent.CATEGORY_LAUNCHER), 0)
            .map { it.activityInfo.packageName }.toSet()

    private fun holders(power: Power): Set<String> = when (power) {
        Power.ACCESSIBILITY -> secure(Settings.Secure.ENABLED_ACCESSIBILITY_SERVICES).split(':').mapNotNull(::packageOf).toSet()
        Power.NOTIFICATIONS -> NotificationManagerCompat.getEnabledListenerPackages(context)
        Power.ADMIN -> context.getSystemService(DevicePolicyManager::class.java).activeAdmins.orEmpty().map { it.packageName }.toSet()
        Power.KEYBOARD -> setOfNotNull(packageOf(secure(Settings.Secure.DEFAULT_INPUT_METHOD)))
        Power.SMS_APP -> setOfNotNull(Telephony.Sms.getDefaultSmsPackage(context))
    }

    private fun secure(name: String) = Settings.Secure.getString(context.contentResolver, name).orEmpty()

    private fun packageOf(component: String) = ComponentName.unflattenFromString(component)?.packageName

    /** Certificates that somebody added. The ones that come with Android start with "system:". */
    private fun userCertificates(): List<UserCertificate> {
        val store = KeyStore.getInstance("AndroidCAStore").apply { load(null) }
        return store.aliases().toList().filter { it.startsWith("user:") }.mapNotNull { alias ->
            (store.getCertificate(alias) as? X509Certificate)?.let {
                UserCertificate(it.subjectX500Principal.name.take(200), sha256(it.encoded).hex())
            }
        }
    }
}
