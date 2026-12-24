package app.sentinelx.agent

import android.Manifest
import android.app.Activity
import android.app.KeyguardManager
import android.os.Build
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.selection.toggleable
import androidx.compose.material3.Button
import androidx.compose.material3.FilledTonalButton
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.clearAndSetSemantics
import androidx.compose.ui.unit.dp

@Composable
fun GuardTab(ui: UiState, model: MainViewModel) {
    val watch = ui.watch
    if (!watch.on) {
        Heading("Anti-theft is off")
        Soft("Turn it on, and this phone notices when it is unlocked, carried away after a long rest, unplugged, or gets another SIM card.")
        Soft("From that it estimates whether you have it, and you can guard it: an alarm sounds if somebody moves it.")
        Part {
            Text("What it never does")
            Soft("It does not record where you are, sound or pictures. It never locks or erases the phone. A notification shows as long as it is on.")
        }
        Missing(watch)
        Button({ model.watch(WatchService::turnOn) }) { Text("Turn on") }
        return
    }
    watch.estimate?.let { Holder(it) }
    if (!watch.live.running) {
        Text("Android stopped the watch, so signs may be missing. It starts again when you open this app.", color = MaterialTheme.colorScheme.tertiary)
    }
    GuardBox(watch, model)
    Nearby(watch, model)
    Part {
        Text("Alarm")
        Row(
            Modifier.fillMaxWidth().toggleable(watch.loud, role = Role.Switch) { on -> model.watch { WatchState(it).loud = on } },
            Arrangement.SpaceBetween, Alignment.CenterVertically,
        ) {
            Text("Loud sound")
            Switch(watch.loud, null)
        }
        Soft(if (watch.loud) "Full volume for two minutes, or until you unlock the phone." else "It only vibrates.")
        FilledTonalButton({ model.tryAlarm() }) { Text("Try it for 3 seconds") }
    }
    Missing(watch)
    TurnOff(model)
}

@Composable
private fun Holder(found: Estimate) {
    var details by remember { mutableStateOf(false) }
    Heading(found.holder.text)
    LinearProgressIndicator({ found.confidence / 100f }, Modifier.fillMaxWidth().clearAndSetSemantics {})
    Text("${found.confidence} of 100 that you have it")
    Soft("An estimate from the signs below, never proof. Anybody who knows your PIN counts as you.")
    TextButton({ details = !details }) { Text(if (details) "Hide the signs" else "Show the signs") }
    if (details) {
        Part { found.reasons.forEach { Soft("${if (it.points > 0) "+" else ""}${it.points}  ${it.text}") } }
        Soft("The points are fixed by this app and were not measured on real thefts.")
    }
}

@Composable
private fun GuardBox(watch: WatchView, model: MainViewModel) = Part {
    Text("Guard this phone", style = MaterialTheme.typography.titleMedium)
    when {
        !watch.accelerometer -> Soft("Not possible: this phone has no accelerometer.")
        !watch.lockSet -> Soft("Set a PIN, pattern or fingerprint in the phone's settings first. Only the screen lock can tell you from others.")
        watch.live.phase == Phase.OFF -> {
            Soft("For a table, a charger or a bag. If it is moved, you have 10 seconds to unlock it before the alarm. Unlocking always ends the guard.")
            Button({ model.watch(WatchService::guard) }) { Text("Start guarding") }
            Soft("It keeps the phone awake, so the battery drains faster. Afterwards you see here how much it used.")
        }
        else -> {
            Text("Now lock the phone and put it down. The guard starts after 10 seconds of lying still.", color = MaterialTheme.colorScheme.primary)
            FilledTonalButton({ model.watch(WatchService::cancel) }) { Text("Cancel") }
        }
    }
    watch.stopped?.let { (from, to) ->
        Text("Android stopped the guard from ${moment(from)} to ${moment(to)}. Turn battery saving off for this app, under Safety.", color = MaterialTheme.colorScheme.tertiary)
    }
    watch.last?.let { run ->
        val used = run.batteryFrom - run.batteryTo
        Soft(
            "Last time: ${span(run.to - run.from)}, until ${moment(run.to)}. " +
                (if (run.alarms == 0) "No alarm." else "Alarms: ${run.alarms}.") + " Ended because: ${run.ended}. " +
                // The number is honest only for a phone that was not charging.
                if (run.charged || run.batteryFrom < 0 || used < 0) "Battery use unknown, because it was charging." else "Battery used, with everything else on the phone: $used%.",
        )
    }
}

@Composable
private fun Nearby(watch: WatchView, model: MainViewModel) = Part {
    var choosing by remember { mutableStateOf(false) }
    val ask = rememberLauncherForActivityResult(ActivityResultContracts.RequestPermission()) { granted ->
        choosing = granted
        model.watch {}
    }
    val context = LocalContext.current
    Text("Your watch or headphones", style = MaterialTheme.typography.titleMedium)
    val trusted = watch.trusted
    Soft(
        if (trusted == null) "Choose a paired Bluetooth device that you carry. While it is connected, you are probably near."
        else "${trusted.name}: " + when (watch.nearby) {
            null -> "not known yet. It counts from the next time it connects."
            true -> "connected."
            false -> "disconnected."
        },
    )
    if (!choosing) {
        FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            FilledTonalButton({
                if (Build.VERSION.SDK_INT >= 31 && !mayUseBluetooth(context)) ask.launch(Manifest.permission.BLUETOOTH_CONNECT)
                else { model.watch {}; choosing = true }
            }) { Text(if (trusted == null) "Choose a device" else "Choose another") }
            if (trusted != null) TextButton({ model.choose(null) }) { Text("Remove") }
        }
        return@Part
    }
    if (watch.paired.isNullOrEmpty()) Soft("No paired device found. Turn Bluetooth on and pair it in the phone's settings. A watch that connects only through its own app may not appear.")
    watch.paired.orEmpty().forEach { device ->
        FilledTonalButton({ model.choose(device); choosing = false }, Modifier.fillMaxWidth()) { Text(device.name) }
    }
    TextButton({ choosing = false }) { Text("Close") }
}

@Composable
private fun Missing(watch: WatchView) {
    if (watch.accelerometer && watch.carryDetector) return
    Text(
        if (!watch.accelerometer) "This phone has no accelerometer, so it cannot be guarded."
        else "This phone has no detector for being carried while it sleeps. Movement is noticed only while you guard it.",
        color = MaterialTheme.colorScheme.tertiary,
    )
}

/** Turning it off needs the screen lock again, because the phone may be in other hands while it is open. */
@Composable
private fun TurnOff(model: MainViewModel) {
    val keyguard = LocalContext.current.getSystemService(KeyguardManager::class.java)
    val confirm = rememberLauncherForActivityResult(ActivityResultContracts.StartActivityForResult()) { answer ->
        if (answer.resultCode == Activity.RESULT_OK) model.watch(WatchService::turnOff)
    }
    FilledTonalButton({
        @Suppress("DEPRECATION") // Works on every version. The replacement needs another kind of screen.
        val question = keyguard.createConfirmDeviceCredentialIntent("Turn anti-theft off", "Confirm that it is you.")
        if (question == null) model.watch(WatchService::turnOff) else confirm.launch(question)
    }) { Text("Turn anti-theft off") }
}

@Composable
fun SensorTest(ui: UiState, model: MainViewModel) = Part {
    Text("Motion sensors", style = MaterialTheme.typography.titleMedium)
    val tested = ui.watch.tested
    if (tested == null) Soft("Android lists sensors, but only a test shows whether they answer. Move the phone while it runs.")
    else {
        Soft("Tested ${ago(tested.first)}:")
        MOTION.keys.forEach { name ->
            val count = tested.second[name]
            Text(
                "${name.replaceFirstChar(Char::uppercase)}: ${if (count == null) "not in this phone" else if (count == 0) "no answer" else "works"}",
                color = if (count == null || count == 0) MaterialTheme.colorScheme.tertiary else MaterialTheme.colorScheme.onSurface,
            )
        }
    }
    FilledTonalButton({ model.testSensors() }, enabled = !ui.testing) { Text(if (ui.testing) "Testing for 3 seconds…" else "Test the sensors") }
}
