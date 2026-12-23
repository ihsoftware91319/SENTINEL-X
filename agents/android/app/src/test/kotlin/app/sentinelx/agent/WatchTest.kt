package app.sentinelx.agent

import android.app.Application
import android.app.KeyguardManager
import android.app.NotificationManager
import android.content.Context
import android.content.Intent
import android.hardware.Sensor
import android.hardware.SensorManager
import android.os.Looper
import androidx.test.core.app.ApplicationProvider
import java.time.Duration
import java.util.concurrent.Executors
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.Robolectric
import org.robolectric.RobolectricTestRunner
import org.robolectric.Shadows.shadowOf
import org.robolectric.android.controller.ServiceController
import org.robolectric.annotation.Config
import org.robolectric.shadows.SensorEventBuilder
import org.robolectric.shadows.ShadowLooper
import org.robolectric.shadows.ShadowSensor

/** The service itself, on simulated Android with simulated sensors. */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [28, 29, 34, 36])
class WatchTest {
    private val app = ApplicationProvider.getApplicationContext<Application>()
    private val state = WatchState(app)
    private val keyguard = shadowOf(app.getSystemService(KeyguardManager::class.java))
    private val sensors = app.getSystemService(Context.SENSOR_SERVICE) as SensorManager
    private val accelerometer = ShadowSensor.newInstance(Sensor.TYPE_ACCELEROMETER)
    private var service: ServiceController<WatchService>? = null
    private val phase get() = WatchService.now.value.phase

    @Before
    fun phone() {
        shadowOf(sensors).addSensor(accelerometer)
        keyguard.setIsDeviceSecure(true)
        keyguard.setIsDeviceLocked(false)
    }

    @After
    fun end() {
        service?.destroy()
    }

    private fun settle(ms: Long = 0) {
        shadowOf(Looper.getMainLooper()).idle()
        // The clock is shared, so the service's own thread is moved along as well.
        ShadowLooper.getAllLoopers().filter { it.thread.name == "watch" && it.thread.isAlive }.forEach { shadowOf(it).idleFor(Duration.ofMillis(ms)) }
    }

    private fun start(action: String? = null) {
        service = Robolectric.buildService(WatchService::class.java, Intent().setAction(action)).create().startCommand(0, 1)
        settle()
    }

    private fun feel(seconds: Int, x: Float = 0f, z: Float = 9.81f) = repeat(seconds * 5) {
        shadowOf(sensors).sendSensorEventToListeners(
            SensorEventBuilder.newBuilder().setSensor(accelerometer).setValues(floatArrayOf(x, 0f, z)).build(),
        )
        settle(200)
    }

    private fun send(action: String) {
        app.sendBroadcast(Intent(action))
        settle()
    }

    @Test
    fun offMeansNothingRuns() {
        assertFalse(state.on)
        assertTrue(WatchService.ensure(app))
        assertNull(shadowOf(app).nextStartedService)
        val found = Probes(app, null).detect().associateBy { it.key }
        assertEquals(Status.PERMISSION_REQUIRED, found.getValue("presence.estimate").status)
        assertEquals(Status.PERMISSION_REQUIRED, found.getValue("theft.guard").status)
        assertEquals("nothing is estimated", 0, found.getValue("presence.estimate").data.length())
    }

    @Test
    fun guardsAlarmsRecordsAndEndsWithUnlocking() {
        WatchService.turnOn(app)
        start("guard")
        assertEquals(Phase.WAITING, phase)
        val shown = shadowOf(app.getSystemService(NotificationManager::class.java))
        assertNotNull("never in secret", shadowOf(service!!.get()).lastForegroundNotification)
        keyguard.setIsDeviceLocked(true)
        feel(13)
        assertEquals(Phase.GUARDING, phase)
        feel(14, x = 7f, z = 7f)
        assertEquals(Phase.ALARM, phase)
        assertEquals("Unlock this phone", shadowOf(shown.getNotification(2)).contentTitle)
        waitFor { events().any { it.rule == "theft.moved" } }
        val event = events().single { it.rule == "theft.moved" }
        assertEquals(Level.SUSPICIOUS.key, event.level)
        waitFor { background { History.of(app).toAlert() }.none { it.rule == "theft.moved" } }

        keyguard.setIsDeviceLocked(false)
        send(Intent.ACTION_USER_PRESENT)
        assertEquals(Phase.OFF, phase)
        assertNull(state.guard)
        assertEquals("unlocked", state.last!!.ended)
        assertEquals(1, state.last!!.alarms)
        assertEquals(Holder.LIKELY, estimate(state.signals, System.currentTimeMillis()).holder)
        val report = Probes(app, null).detect().single { it.key == "theft.guard" }
        assertEquals("unlocked", report.data.getJSONObject("last").getString("ended"))
    }

    @Test
    fun withoutAScreenLockItDoesNotGuard() {
        keyguard.setIsDeviceSecure(false)
        WatchService.turnOn(app)
        start("guard")
        assertEquals(Phase.OFF, phase)
        assertNull(state.guard)
    }

    @Test
    fun aKilledGuardComesBackAndSaysSo() {
        WatchService.turnOn(app)
        val now = System.currentTimeMillis()
        state.guard = GuardNow(now - 600_000, now + 1_000, 80, false, 0)
        start()
        assertEquals(Phase.WAITING, phase)
        assertNotNull(state.stopped)
        assertEquals(now - 600_000, state.guard!!.since)
        assertEquals(Status.LIMITED, Probes(app, null).detect().single { it.key == "theft.guard" }.status)
    }

    @Test
    fun aRestartEndsTheGuardAndIsRecorded() {
        WatchService.turnOn(app)
        state.guard = GuardNow(1_000, 2_000, 80, false, 0)
        start()
        assertEquals(Phase.OFF, phase)
        waitFor { events().any { it.rule == "theft.restarted" } }
        assertEquals("the phone was off or restarted", state.last!!.ended)
    }

    @Test
    fun noticesUnpluggingOnlyWhileLocked() {
        WatchService.turnOn(app)
        start()
        send(Intent.ACTION_POWER_DISCONNECTED)
        assertEquals(0L, state.signals.unpluggedAt)
        keyguard.setIsDeviceLocked(true)
        send(Intent.ACTION_POWER_DISCONNECTED)
        assertTrue(state.signals.unpluggedAt > 0)
    }

    @Test
    fun aSimChangeCountsTheSecondTime() {
        val full = Sim(listOf(true, false), "41006")
        val empty = Sim(listOf(false, false), null)
        assertNull("off", state.lookAtSim(empty, 0))
        state.on = true
        assertNull("the starting point", state.lookAtSim(full, 0))
        assertNull(state.lookAtSim(empty, 1_000))
        assertNull("it came back", state.lookAtSim(full, 2_000))
        assertNull(state.lookAtSim(empty, 100_000))
        assertEquals("A SIM card was taken out", state.lookAtSim(empty, 200_000)!!.title)
        assertNull("only once", state.lookAtSim(empty, 300_000))
        assertEquals(200_000L, state.signals.simChangedAt)
    }

    @Test
    fun turningOffForgetsWhatWasNoticed() {
        WatchService.turnOn(app)
        state.trusted = Trusted("00:11:22:33:44:55", "Watch")
        WatchService.turnOff(app)
        assertFalse(state.on)
        assertEquals(Signals(), state.signals)
        assertEquals("a choice, not an observation", "Watch", state.trusted!!.name)
    }

    @Test
    fun theSensorTestTellsSilentFromMissing() {
        assertEquals(mapOf("accelerometer" to 0), testSensors(app, 50))
        state.tested = 5L to mapOf("accelerometer" to 0)
        val motion = Probes(app, null).detect().single { it.key == "sensors.motion" }
        assertTrue(motion.detail, "No answer in the test from: accelerometer" in motion.detail)
    }

    /** The database refuses the main thread, where these tests run. */
    private fun <T> background(block: () -> T): T = Executors.newSingleThreadExecutor().run {
        try {
            submit(block).get()
        } finally {
            shutdown()
        }
    }

    private fun events() = background { History.of(app).events() }

    private fun waitFor(done: () -> Boolean) {
        val deadline = System.nanoTime() + 10_000_000_000
        while (!done()) {
            check(System.nanoTime() < deadline) { "did not happen" }
            Thread.sleep(20)
        }
    }
}
