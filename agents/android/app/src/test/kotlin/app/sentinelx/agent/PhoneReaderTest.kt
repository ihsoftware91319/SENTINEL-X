package app.sentinelx.agent

import android.Manifest
import android.app.Application
import android.content.ComponentName
import android.content.Intent
import android.content.IntentFilter
import android.content.pm.ApplicationInfo
import android.content.pm.PackageInfo
import android.content.pm.Signature
import android.content.pm.SigningInfo
import android.os.Build
import android.provider.Settings
import androidx.test.core.app.ApplicationProvider
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.Shadows.shadowOf
import org.robolectric.annotation.Config
import org.robolectric.shadow.api.Shadow

/** Puts an app on the simulated phone. */
fun install(
    context: Application, id: String, label: String, vararg granted: String, installer: String? = null, launcher: Boolean = true, system: Boolean = false,
) {
    val packages = shadowOf(context.packageManager)
    val signing = Shadow.newInstanceOf(SigningInfo::class.java)
    shadowOf(signing).setSignatures(arrayOf(Signature("abcd")))
    packages.installPackage(
        PackageInfo().apply {
            packageName = id
            versionName = "1.2"
            signingInfo = signing
            requestedPermissions = arrayOf(*granted, Manifest.permission.CAMERA)
            requestedPermissionsFlags = IntArray(granted.size + 1) { if (it < granted.size) PackageInfo.REQUESTED_PERMISSION_GRANTED else 0 }
            applicationInfo = ApplicationInfo().apply {
                packageName = id
                name = label
                nonLocalizedLabel = label
                flags = if (system) ApplicationInfo.FLAG_SYSTEM else 0
            }
        },
    )
    if (installer != null) {
        if (Build.VERSION.SDK_INT >= 30) packages.setInstallSourceInfo(id, installer, installer)
        else context.packageManager.setInstallerPackageName(id, installer)
    }
    if (launcher) {
        val start = ComponentName(id, "$id.Start")
        packages.addActivityIfNotPresent(start)
        packages.addIntentFilterForActivity(start, IntentFilter(Intent.ACTION_MAIN).apply { addCategory(Intent.CATEGORY_LAUNCHER) })
    }
}

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [28, 29, 34, 36])
class PhoneReaderTest {
    private val context = ApplicationProvider.getApplicationContext<Application>()
    private fun read() = PhoneReader(context).read()

    @Before
    fun allow() = shadowOf(context).grantPermissions(Manifest.permission.QUERY_ALL_PACKAGES)

    @Test
    fun aShortenedListIsNotTakenForTheWholeOne() {
        shadowOf(context).denyPermissions(Manifest.permission.QUERY_ALL_PACKAGES)
        val phone = read()
        // Before Android 11 the list is never shortened.
        assertEquals(Build.VERSION.SDK_INT < 30, phone.apps != null)
        assertEquals(Build.VERSION.SDK_INT >= 30, "installed apps: Android denied access" in phone.missing)
    }

    @Test
    fun readsWhatAnAppIsAndMayDo() {
        install(context, "com.android.vending", "Google Play Store", system = true)
        install(context, "com.example.maps", "Maps", Manifest.permission.ACCESS_FINE_LOCATION, installer = "com.android.vending")
        install(context, "com.example.torch", "Torch\u202e\n", Manifest.permission.READ_SMS, launcher = false)
        val phone = read()
        val apps = phone.apps!!.associateBy { it.id }
        assertEquals("not itself, and not what came with the phone", setOf("com.example.maps", "com.example.torch"), apps.keys)
        assertTrue(phone.systemApps >= 1)
        with(apps.getValue("com.example.maps")) {
            assertEquals(Origin.STORE, origin)
            assertEquals("Google Play Store", installer)
            assertEquals("only what was granted", listOf("location"), granted)
            assertTrue(visible)
        }
        with(apps.getValue("com.example.torch")) {
            assertEquals("Torch", name)
            assertEquals(Origin.OUTSIDE, origin)
            assertEquals(null, installer)
            assertFalse(visible)
            assertEquals(1, signers.size)
        }
    }

    @Test
    fun saysWhereThisAppCameFrom() {
        assertFalse(read().selfFromStore)
        install(context, context.packageName, "SENTINEL X", installer = "com.android.vending")
        shadowOf(context).grantPermissions(Manifest.permission.QUERY_ALL_PACKAGES)
        assertTrue(read().selfFromStore)
    }

    @Test
    fun findsSpecialAccess() {
        install(context, "com.example.a", "A")
        val secure = context.contentResolver
        Settings.Secure.putString(secure, Settings.Secure.ENABLED_ACCESSIBILITY_SERVICES, "com.other/.X:com.example.a/com.example.a.Service")
        Settings.Secure.putString(secure, "enabled_notification_listeners", "com.example.a/.Listener")
        Settings.Secure.putString(secure, Settings.Secure.DEFAULT_INPUT_METHOD, "com.example.a/.Keys")
        assertEquals(setOf(Power.ACCESSIBILITY, Power.NOTIFICATIONS, Power.KEYBOARD), read().apps!!.single().powers)
    }

    @Test
    fun saysWhatItCouldNotRead() {
        // Simulated Android has no certificate store, so this part fails here for real.
        val phone = read()
        if (phone.certificates == null) assertTrue(phone.missing.toString(), phone.missing.any { it.startsWith("added certificates") })
        assertEquals(false, phone.screenLock)
    }
}
