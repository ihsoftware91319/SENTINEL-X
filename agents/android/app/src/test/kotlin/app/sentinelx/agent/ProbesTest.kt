package app.sentinelx.agent

import android.app.Application
import android.app.KeyguardManager
import android.content.Context
import android.hardware.Sensor
import android.hardware.SensorManager
import androidx.test.core.app.ApplicationProvider
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.Shadows.shadowOf
import org.robolectric.annotation.Config
import org.robolectric.shadows.ShadowSensor

/** Runs against simulated Android 9, 10, 14 and 16. This proves the logic, not any real phone. */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [28, 29, 34, 36])
class ProbesTest {
    private val context = ApplicationProvider.getApplicationContext<Application>()
    private fun probe(key: String, storage: String? = null) = Probes(context, storage).detect().single { it.key == key }

    @Test
    fun everyProbeAnswersAndSerialises() {
        val all = Probes(context, null).detect()
        assertEquals(all.size, all.map { it.key }.toSet().size)
        all.forEach { assertTrue(it.detail.isNotBlank()); JSONObject(it.toJson().toString()) }
    }

    @Test
    fun missingSensorsNeedHardware() {
        assertEquals(Status.HARDWARE_REQUIRED, probe("sensors.motion").status)
    }

    @Test
    fun partialSensorsAreLimitedAndNamed() {
        shadowOf(context.getSystemService(Context.SENSOR_SERVICE) as SensorManager)
            .addSensor(ShadowSensor.newInstance(Sensor.TYPE_ACCELEROMETER))
        val motion = probe("sensors.motion")
        assertEquals(Status.LIMITED, motion.status)
        assertTrue(motion.detail.contains("gyroscope"))
    }

    @Test
    fun screenLockIsReportedBothWays() {
        val keyguard = shadowOf(context.getSystemService(KeyguardManager::class.java))
        keyguard.setIsDeviceSecure(false)
        assertFalse(probe("security.config").data.getBoolean("screen_lock"))
        keyguard.setIsDeviceSecure(true)
        assertTrue(probe("security.config").data.getBoolean("screen_lock"))
    }

    @Test
    fun softwareKeyIsNotCalledHardware() {
        assertEquals(Status.LIMITED, probe("identity.key", "android_software").status)
        assertEquals(Status.AVAILABLE, probe("identity.key", "android_tee").status)
        assertEquals(Status.NOT_TESTED, probe("identity.key").status)
    }

    @Test
    fun cpuIsNeverInvented() {
        assertTrue(Probes(context, null).reading().isNull("cpu_percent"))
    }

    @Test
    fun enrollmentSurvivesAndClears() {
        val state = LocalState(context)
        val e = Enrollment("https://a:1", "pin", "id", "Phone")
        state.enrollment = e
        state.revoked = true
        assertEquals(e, LocalState(context).enrollment)
        state.enrollment = null
        assertEquals(null, LocalState(context).enrollment)
        assertFalse(state.revoked)
    }
}
