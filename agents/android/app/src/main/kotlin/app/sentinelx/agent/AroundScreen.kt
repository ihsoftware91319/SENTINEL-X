package app.sentinelx.agent

import android.content.Context
import android.provider.Settings
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.material3.Button
import androidx.compose.material3.FilledTonalButton
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableLongStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.semantics.LiveRegionMode
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.liveRegion
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.unit.dp
import kotlinx.coroutines.delay

/** What the owner can do on this screen. */
class AroundActions(
    val scan: () -> Unit = {}, val answered: () -> Unit = {}, val own: (Boolean) -> Unit = {}, val search: (Thing) -> Unit = {},
    val stopSearch: () -> Unit = {},
)

private fun count(n: Int, one: String, many: String = "${one}s") = "$n ${if (n == 1) one else many}"

/** Under the picture. [open] is what the check of the phone itself found, which must not disappear behind the scan. */
@Composable
fun Around(view: AroundView, chosen: String?, open: Int, act: AroundActions, lookout: @Composable () -> Unit = {}, safety: () -> Unit) {
    view.search?.let { return SearchPart(it, act) }
    Headline(view)
    if (!view.senses.allowed) Permission(act)
    if (open > 0) {
        FilledTonalButton(safety, Modifier.fillMaxWidth()) { Text(if (open == 1) "On this phone: 1 thing to look at" else "On this phone: $open things to look at") }
    }
    if (!view.senses.allowed) return
    Blocked(view.senses)
    view.things.firstOrNull { it.id == chosen }?.let { Part { Row(it, true, act) } }
    CameraPart(view, act)
    lookout()
    val tags = view.things.filter { it.kind == Kind.TRACKER }.sortedByDescending { it.signal }
    if (tags.isNotEmpty()) Group(count(tags.size, "tracking tag"), "Tags like these are made to find keys and bags. One scan cannot tell whether a tag follows you. The lookout can.", tags, act)
    HomePart(view, act)
    val rest = view.things.filter { it.kind != Kind.CAMERA && it.kind != Kind.TRACKER }
    val gadgets = rest.filter { it.via == Via.BLUETOOTH }.sortedByDescending { it.signal }
    if (gadgets.isNotEmpty()) Group(
        count(gadgets.size, "Bluetooth device"), "Many hide their name and change their address, so one device can appear more than once.", gadgets, act,
    )
    val networks = rest.filter { it.via == Via.WIFI }.sortedWith(compareBy({ !it.own }, { -(it.signal ?: 0) }))
    if (networks.isNotEmpty()) Group(count(networks.size, "Wi-Fi network"), null, networks, act)
    view.notes.forEach { Text(it, color = MaterialTheme.colorScheme.tertiary) }
    if (!view.scanning) Button(act.scan) { Text("Scan again") }
    Part {
        Text("About this picture")
        Soft("The lighthouse is this phone. The nearer a light, the stronger its signal. The outer line is for devices on your Wi-Fi, which give no strength. The direction means nothing, because a phone cannot tell where a signal comes from. Drag to turn it.")
        Soft("The scan listens to what devices announce. It connects to nobody's camera or device, and does not read your position. The result stays on this phone and is forgotten when you close the app. Only the lookout notes something, if you turn it on.")
    }
}

@Composable
private fun Headline(view: AroundView) {
    val total = view.things.size
    Text(
        when {
            !view.senses.allowed -> "See what is around you"
            view.scanning -> if (total == 0) "Looking around…" else "Looking around… $total found"
            view.at == 0L -> "Not looked yet"
            total == 0 -> "Nothing was heard"
            else -> "$total ${if (total == 1) "signal" else "signals"} around you"
        },
        Modifier.semantics { heading(); liveRegion = LiveRegionMode.Polite }, style = MaterialTheme.typography.headlineLarge,
    )
    if (view.senses.allowed && view.scanning) {
        fun step(via: Via, name: String) = "$name ${if (via in view.done) "done" else "running"}"
        Soft(listOfNotNull(step(Via.WIFI, "Wi-Fi"), step(Via.BLUETOOTH, "Bluetooth"), if (view.net?.mine == true) step(Via.HOME, "your network") else null).joinToString(", ") + ".")
    }
}

@Composable
private fun Permission(act: AroundActions) {
    val context = LocalContext.current
    var refused by rememberSaveable { mutableStateOf(false) }
    val ask = rememberLauncherForActivityResult(ActivityResultContracts.RequestMultiplePermissions()) { answers ->
        refused = answers.values.any { !it }
        act.answered()
    }
    Text("Cameras, tracking tags, Bluetooth devices and Wi-Fi networks near you, each time you open the app.")
    Button({ ask.launch(Scanner.PERMISSIONS.toTypedArray()) }) { Text("Allow and look around") }
    Soft("Android asks for your precise location, because the names of nearby networks give a place away. SENTINEL X does not read or store your position.")
    if (refused) {
        Text("Without it, Android hides everything nearby from this app. If Android no longer asks, allow Location in the app's settings.", color = MaterialTheme.colorScheme.tertiary)
        FilledTonalButton({ context.openSettings(Settings.ACTION_APPLICATION_DETAILS_SETTINGS, context.packageName) }) { Text("Open app settings") }
    }
}

/** What is switched off, so that a short list is not mistaken for a quiet place. */
@Composable
private fun Blocked(senses: Senses) {
    val context: Context = LocalContext.current
    @Composable
    fun off(text: String, button: String, page: String) = Part {
        Text(text, color = MaterialTheme.colorScheme.tertiary)
        FilledTonalButton({ context.openSettings(page) }) { Text(button) }
    }
    if (!senses.location) off("Location is switched off, so Android hides nearby Wi-Fi and Bluetooth devices.", "Turn location on", Settings.ACTION_LOCATION_SOURCE_SETTINGS)
    if (!senses.wifi) off("Wi-Fi is off, so no networks were searched.", "Turn Wi-Fi on", Settings.ACTION_WIFI_SETTINGS)
    if (!senses.bluetooth) off("Bluetooth is off, so no Bluetooth devices or tags were searched.", "Turn Bluetooth on", Settings.ACTION_BLUETOOTH_SETTINGS)
}

@Composable
private fun CameraPart(view: AroundView, act: AroundActions) {
    val cameras = view.things.filter { it.kind == Kind.CAMERA }.sortedWith(compareBy({ !it.says }, { -(it.signal ?: 0) }))
    if (cameras.isEmpty() && (view.scanning || view.at == 0L)) return
    Part {
        Text(if (cameras.isEmpty()) "No camera gave itself away" else count(cameras.size, "possible camera"), Modifier.semantics { heading() }, style = MaterialTheme.typography.titleLarge)
        cameras.forEach { Row(it, false, act) }
        Soft((if (cameras.isEmpty()) "This never proves that there is none." else "There may be more.") + " A camera that records to a memory card, uses mobile data, is switched off or is on somebody else's Wi-Fi stays invisible. In a strange room, also look for small lenses in smoke detectors, clocks and chargers.")
    }
}

@Composable
private fun HomePart(view: AroundView, act: AroundActions) {
    val net = view.net ?: return
    if (!net.mine) return Part {
        Text("Is \"${net.name}\" your own Wi-Fi?", style = MaterialTheme.typography.titleMedium)
        Soft("Then SENTINEL X can ask every device on it who it is, and find cameras, TVs and open doors. Do not do this in a hotel, office or cafe without permission.")
        Button({ act.own(true) }, enabled = !view.scanning) { Text("Yes, it is mine") }
    }
    val devices = view.things.filter { it.via == Via.HOME && it.kind != Kind.CAMERA }.sortedWith(compareBy({ it.warning == null }, { !it.own }, { !it.named }, { it.name.lowercase() }))
    Part {
        Text(count(devices.size, "device") + " on your Wi-Fi", Modifier.semantics { heading() }, style = MaterialTheme.typography.titleLarge)
        if (Via.HOME !in view.done) Soft("Asking each address on ${net.name}…")
        Some(devices, act)
        TextButton({ act.own(false) }, enabled = !view.scanning) { Text("${net.name} is not mine") }
    }
}

@Composable
private fun Group(title: String, note: String?, things: List<Thing>, act: AroundActions) = Part {
    Text(title, Modifier.semantics { heading() }, style = MaterialTheme.typography.titleLarge)
    note?.let { Soft(it) }
    Some(things, act)
}

private const val FEW = 6

@Composable
private fun Some(things: List<Thing>, act: AroundActions) {
    var all by rememberSaveable { mutableStateOf(false) }
    (if (all) things else things.take(FEW)).forEach { Row(it, false, act) }
    if (things.size > FEW) TextButton({ all = !all }) { Text(if (all) "Show fewer" else "Show ${things.size - FEW} more") }
}

/** One device. Its reasons are a tap away, so that a guess can always be checked. */
@Composable
private fun Row(thing: Thing, opened: Boolean, act: AroundActions) {
    var shown by rememberSaveable(thing.id, opened) { mutableStateOf(opened) }
    val calm = MaterialTheme.colorScheme.onSurfaceVariant
    Column {
        Row(
            Modifier.fillMaxWidth().clickable(role = Role.Button) { shown = !shown }.padding(vertical = 8.dp),
            Arrangement.spacedBy(14.dp), Alignment.CenterVertically,
        ) {
            Glyph(thing, Modifier.size(44.dp))
            Column(Modifier.weight(1f)) {
                Text(thing.name, style = MaterialTheme.typography.titleMedium)
                val signal = thing.signal?.let(::strength)
                val lock = thing.why.firstOrNull { it == Lock.OPEN.text || it == Lock.WEAK.text }
                Text(
                    listOfNotNull(thing.label, if (thing.own && thing.via == Via.WIFI) "you are connected" else null, signal?.replaceFirstChar(Char::lowercase), lock?.lowercase()?.takeIf { thing.via == Via.WIFI }).joinToString(", "),
                    color = if (thing.kind == Kind.CAMERA || thing.warning != null) MaterialTheme.colorScheme.tertiary else calm, style = MaterialTheme.typography.bodySmall,
                )
            }
        }
        if (shown) Column(Modifier.padding(start = 58.dp, bottom = 8.dp), Arrangement.spacedBy(6.dp)) {
            if (thing.why.isEmpty()) Soft("It announced nothing about itself.")
            thing.why.forEach { Soft("$it.") }
            thing.signal?.let { Soft("Signal: $it dBm.") }
            thing.warning?.let { Text(it) }
            if (thing.findable) FlowRow { FilledTonalButton({ act.search(thing) }) { Text("Find it") } }
        }
    }
}

/** Hot and cold: the owner walks around and watches the signal. */
@Composable
private fun SearchPart(search: Search, act: AroundActions) {
    var now by remember { mutableLongStateOf(System.currentTimeMillis()) }
    LaunchedEffect(Unit) { while (true) { delay(1_000); now = System.currentTimeMillis() } }
    val signal = search.signal
    val lost = signal != null && now - search.heardAt > 8_000
    Text(
        when {
            signal == null -> "Listening for ${search.thing.name}…"
            lost -> "Signal lost"
            signal >= -50 -> "Very hot. Look right here"
            signal >= -62 -> "Hot. It is close by"
            signal >= -75 -> "Warm. You are getting there"
            else -> "Cold. Keep walking"
        },
        Modifier.semantics { heading(); liveRegion = LiveRegionMode.Polite }, style = MaterialTheme.typography.headlineLarge,
    )
    Closeness(signal.takeUnless { lost }, search.best)
    Soft("Walk slowly and turn around. The ring closes in as you come closer. The thin ring is the nearest you have been. Walls, bags and your own body weaken the signal, so this is only a guide.")
    HorizontalDivider()
    if (search.thing.kind == Kind.TRACKER) Soft("If you find a tag that is not yours, photograph it and tell somebody you trust. If you feel threatened, take it to the police before you switch it off.")
    Button(act.stopSearch) { Text("Stop searching") }
}
