package app.sentinelx.agent

import android.Manifest
import android.annotation.SuppressLint
import android.content.ActivityNotFoundException
import android.content.Context
import android.content.Intent
import android.net.Uri
import android.os.Build
import android.os.PowerManager
import android.provider.Settings
import android.text.format.DateUtils
import androidx.activity.compose.BackHandler
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.BoxWithConstraints
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ColumnScope
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.WindowInsets
import androidx.compose.foundation.layout.WindowInsetsSides
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.imePadding
import androidx.compose.foundation.layout.navigationBarsPadding
import androidx.compose.foundation.layout.only
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.safeDrawing
import androidx.compose.foundation.layout.statusBarsPadding
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.layout.windowInsetsPadding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.selection.selectable
import androidx.compose.foundation.selection.selectableGroup
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Button
import androidx.compose.material3.FilledTonalButton
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.drawBehind
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.graphicsLayer
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.semantics.LiveRegionMode
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.liveRegion
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.input.KeyboardCapitalization
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.compose.LifecycleEventEffect
import androidx.lifecycle.compose.LocalLifecycleOwner
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import androidx.lifecycle.repeatOnLifecycle
import androidx.lifecycle.viewmodel.compose.viewModel
import java.time.Instant
import java.time.ZoneId
import java.time.format.DateTimeFormatter
import java.time.format.FormatStyle
import kotlinx.coroutines.delay

/** Pages that belong to no landmark. */
enum class Page { DRILL, VAULT, NAMES }

@Composable
fun App(model: MainViewModel = viewModel(), around: AroundModel = viewModel(), vault: VaultModel = viewModel()) {
    val ui by model.ui.collectAsStateWithLifecycle()
    val near by around.view.collectAsStateWithLifecycle()
    var at by rememberSaveable { mutableStateOf(Stop.AROUND) }
    var chosen by rememberSaveable { mutableStateOf<String?>(null) }
    var page by rememberSaveable { mutableStateOf<Page?>(null) }
    val kept by vault.view.collectAsStateWithLifecycle()
    fun go(stop: Stop) { at = stop; page = null }
    val lifecycle = LocalLifecycleOwner.current.lifecycle
    LaunchedEffect(lifecycle) {
        lifecycle.repeatOnLifecycle(Lifecycle.State.RESUMED) {
            // Also when you come back from the settings, so that a repair is seen at once.
            model.check()
            around.opened()
            while (true) {
                delay(60_000)
                if (model.ui.value.run { enrollment != null && !revoked }) model.report(quiet = true)
            }
        }
    }
    val scroll = rememberScrollState()
    LaunchedEffect(at, page, near.search == null, kept.door, kept.code == null, kept.picture == null) { scroll.scrollTo(0) }
    // The search uses the radio at full power, so it does not outlive a look away.
    LifecycleEventEffect(Lifecycle.Event.ON_PAUSE) { around.stopSearch() }
    BackHandler(page != null || at != Stop.AROUND || near.search != null) { if (page == Page.VAULT && kept.picture != null) vault.closePicture() else if (page != null) page = null else if (at == Stop.AROUND) around.stopSearch() else at = Stop.AROUND }
    val open = ui.events.filter { it.open }
    val checked = ui.checked
    val shield = when {
        checked == null || ui.checkError != null -> null
        open.any { it.level == Level.SUSPICIOUS.key } -> Shield.BROKEN
        open.isNotEmpty() || checked.missing.isNotEmpty() || ui.events.any { it.stillTrue(checked) } -> Shield.CRACKED
        else -> Shield.WHOLE
    }
    val actions = remember { AroundActions(around::scan, around::opened, around::own, around::search, around::stopSearch) }
    val lookout = remember { LookoutActions({ model.watch(LookoutService::turnOn) }, { model.watch(LookoutService::turnOff) }, { model.watch(LookoutService::look) }) }
    val base = MaterialTheme.colorScheme.background
    Column(Modifier.fillMaxSize().imePadding()) {
        Box(Modifier.weight(1f)) {
            Column(Modifier.fillMaxSize().verticalScroll(scroll), horizontalAlignment = Alignment.CenterHorizontally) {
                if (page != null) Spacer(Modifier.statusBarsPadding().height(56.dp))
                else if (at != Stop.AROUND) Island(at, shield, open.size) { at = it }
                else if (near.search == null) Sea(near.things, near.scanning, chosen) { chosen = it.id }
                else Spacer(Modifier.statusBarsPadding().height(56.dp))
                Column(
                    Modifier.windowInsetsPadding(WindowInsets.safeDrawing.only(WindowInsetsSides.Horizontal)).widthIn(max = 560.dp).fillMaxWidth().padding(22.dp, 4.dp, 22.dp, 32.dp),
                    verticalArrangement = Arrangement.spacedBy(16.dp),
                ) {
                    if (page == Page.DRILL) DrillPage(ui.drill, model::drill, ::go) else if (page == Page.VAULT) VaultPage(kept, vault) else if (page == Page.NAMES) NamesPage() else when (at) {
                        Stop.AROUND -> Around(near, chosen, open.size, actions, { LookoutPart(ui.lookout, near.net, lookout, ui.events.filter { it.rule == "tag.follows" && !it.open }.mapNotNull(Event::tagAddress).toSet()) }) { at = Stop.SAFETY }
                        Stop.ISLAND -> Home(ui, model, open, kept, { page = it }) { at = it }
                        Stop.SAFETY -> Safety(ui, model, { page = Page.DRILL }) { tag -> at = Stop.AROUND; around.search(tag) }
                        Stop.GUARD -> GuardTab(ui, model)
                        Stop.APPS -> Apps(ui)
                        Stop.LAPTOP -> Laptop(ui, model)
                        Stop.PHONE -> Phone(ui, model)
                    }
                }
            }
            Text(
                "SENTINEL X",
                Modifier.graphicsLayer { translationY = -scroll.value.toFloat() }.statusBarsPadding().padding(22.dp, 12.dp),
                style = MaterialTheme.typography.titleSmall,
            )
            // Text fades out above the line at the bottom, and below the clock of the phone.
            Box(Modifier.align(Alignment.BottomCenter).fillMaxWidth().height(28.dp).background(Brush.verticalGradient(listOf(Color.Transparent, base))))
            Box(
                Modifier.graphicsLayer { alpha = (scroll.value / 400f).coerceAtMost(1f) }.fillMaxWidth()
                    .background(Brush.verticalGradient(0.6f to base, 1f to Color.Transparent)).statusBarsPadding().height(12.dp),
            )
        }
        Horizon(at, ::go)
    }
}

/** The line at the bottom, with one stop for each landmark. */
@Composable
private fun Horizon(at: Stop, go: (Stop) -> Unit) {
    val ink = MaterialTheme.colorScheme.onBackground
    val lamp = MaterialTheme.colorScheme.primary
    // With very large text the stops do not fit, and then the line scrolls.
    BoxWithConstraints(Modifier.fillMaxWidth().navigationBarsPadding().padding(6.dp, 2.dp, 6.dp, 6.dp)) {
        val least = maxWidth / Stop.entries.size
        Row(Modifier.horizontalScroll(rememberScrollState()).selectableGroup()) { Stop.entries.forEach { stop ->
            val here = stop == at
            Text(
                stop.label,
                Modifier.widthIn(min = least).selectable(here, role = Role.Tab) { go(stop) }.drawBehind {
                    val y = 7.dp.toPx()
                    drawLine(ink.copy(alpha = 0.45f), Offset(0f, y), Offset(size.width, y), 2.dp.toPx())
                    drawCircle(if (here) lamp else ink, (if (here) 7 else 3).dp.toPx(), Offset(size.width / 2, y))
                }.padding(top = 20.dp, bottom = 12.dp),
                style = MaterialTheme.typography.labelMedium, maxLines = 1, textAlign = TextAlign.Center, softWrap = false,
                color = if (here) ink else MaterialTheme.colorScheme.onSurfaceVariant,
            )
        } }
    }
}

// --- Island -------------------------------------------------------------------------------

@Composable
private fun Home(ui: UiState, model: MainViewModel, open: List<Event>, vault: VaultView, turnTo: (Page) -> Unit, go: (Stop) -> Unit) {
    val checked = ui.checked
    Text(status(ui, open), Modifier.semantics { heading() }, style = MaterialTheme.typography.headlineLarge)
    ui.checkError?.let { Text(it, color = MaterialTheme.colorScheme.error) }
    if (checked != null) Text("Last check ${ago(checked.at)}.${if (checked.missing.isEmpty()) "" else " ${checked.missing.size} not possible."}")
    Column {
        open.sortedBy { it.level != Level.SUSPICIOUS.key }.take(4).forEach {
            Line(it.title, if (it.level == Level.SUSPICIOUS.key) "Look at this first" else "Unusual", if (it.level == Level.SUSPICIOUS.key) MaterialTheme.colorScheme.error else MaterialTheme.colorScheme.tertiary) { go(Stop.SAFETY) }
        }
        if (open.size > 4) Line("${open.size - 4} more", null) { go(Stop.SAFETY) }
        val remaining = if (checked == null) 0 else ui.events.count { !it.open && it.stillTrue(checked) }
        if (remaining > 0) Line("$remaining reviewed, but still true", null) { go(Stop.SAFETY) }
        val watch = ui.watch
        Line(
            if (!watch.on) "The anti-theft guard is off" else watch.estimate?.holder?.text ?: "The anti-theft guard is on",
            if (watch.on && watch.estimate != null) "${watch.estimate.confidence} of 100, an estimate" else null,
        ) { go(Stop.GUARD) }
        Line("Attack drill", ui.drill.last?.let { "${it.summary.trimEnd('.')}, ${ago(it.at)}" } ?: "See what this phone would notice, and what not") { turnTo(Page.DRILL) }
        Line(
            "Secure Vault",
            when {
                vault.door == Door.NONE || vault.door == Door.UNKNOWN -> "Encrypted, for photos and documents that nobody else should see"
                vault.copiedAt == null -> "Locked. There is no copy of it yet"
                vault.changed -> "Locked. It has changed since the last copy"
                else -> "Locked"
            },
        ) { turnTo(Page.VAULT) }
        val names by NamesService.now.collectAsStateWithLifecycle()
        Line("What your apps talk to", if (names.running) "On. ${names.book.asked.values.distinctBy { it.name }.size} names in the last 3 days" else "Off. See and block the names that your apps look up") { turnTo(Page.NAMES) }
        ui.apps?.let { apps ->
            Line("${apps.size} ${if (apps.size == 1) "app" else "apps"} added by you", "${apps.count { it.origin == Origin.OUTSIDE }} not from a known store") { go(Stop.APPS) }
        }
        val last = ui.lastReport
        Line(
            if (ui.enrollment == null) "No laptop is connected" else if (ui.revoked) "The laptop revoked this phone" else "Laptop: ${ui.enrollment.name}",
            when {
                ui.enrollment == null -> "Optional. The phone checks itself without it."
                ui.revoked || last == null -> null
                last.error != null -> "Not reached ${ago(last.at)}"
                else -> "Last report ${ago(last.at)}"
            },
        ) { go(Stop.LAPTOP) }
    }
    Button({ model.check() }, enabled = !ui.checking) { Text(if (ui.checking) "Checking…" else "Check now") }
    if (!ui.alertsAllowed) AllowAlerts(model)
}

/** One fact that leads to its landmark. */
@Composable
private fun Line(title: String, detail: String?, tone: Color = MaterialTheme.colorScheme.onSurfaceVariant, go: () -> Unit) {
    HorizontalDivider()
    Column(Modifier.fillMaxWidth().clickable(role = Role.Button, onClick = go).padding(vertical = 12.dp)) {
        Text(title, style = MaterialTheme.typography.titleMedium)
        detail?.let { Text(it, color = tone, style = MaterialTheme.typography.bodySmall) }
    }
}

/** The result in a few words. Reviewing a finding does not make it go away, so the words must not sound as if it did. */
private fun status(ui: UiState, open: List<Event>) = when {
    ui.checked == null -> if (ui.checking) "Checking this phone…" else "Not checked yet"
    open.size == 1 -> "1 thing to look at"
    open.isNotEmpty() -> "${open.size} things to look at"
    ui.events.any { it.stillTrue(ui.checked) } -> "Nothing new"
    else -> "Nothing found"
}

@Composable
internal fun Heading(text: String) =
    Text(text, Modifier.semantics { heading() }, style = MaterialTheme.typography.titleLarge)

@Composable
internal fun Soft(text: String) =
    Text(text, color = MaterialTheme.colorScheme.onSurfaceVariant, style = MaterialTheme.typography.bodyMedium)

@Composable
internal fun Part(content: @Composable ColumnScope.() -> Unit) = Column {
    HorizontalDivider()
    Column(Modifier.fillMaxWidth().padding(top = 16.dp), verticalArrangement = Arrangement.spacedBy(8.dp), content = content)
}

internal fun ago(at: Long): String =
    if (System.currentTimeMillis() - at < DateUtils.MINUTE_IN_MILLIS) "just now" else DateUtils.getRelativeTimeSpanString(at).toString()

internal fun moment(at: Long): String =
    DateTimeFormatter.ofLocalizedDateTime(FormatStyle.MEDIUM, FormatStyle.SHORT).format(Instant.ofEpochMilli(at).atZone(ZoneId.systemDefault()))

/** Opens a settings page, or the main settings on phones whose maker left that page out. */
internal fun Context.openSettings(action: String, app: String? = null) {
    try {
        startActivity(Intent(action, app?.let { Uri.fromParts("package", it, null) }))
    } catch (_: ActivityNotFoundException) {
        startActivity(Intent(Settings.ACTION_SETTINGS))
    }
}

// --- Safety -------------------------------------------------------------------------------

@Composable
private fun Safety(ui: UiState, model: MainViewModel, drill: () -> Unit, find: (Thing) -> Unit) {
    val open = ui.events.filter { it.open }.sortedBy { it.level != Level.SUSPICIOUS.key }
    val quiet = ui.events.filterNot { it.open }
    val checked = ui.checked
    val remaining = quiet.filter { it.stillTrue(checked) }
    Heading(status(ui, open))
    ui.checkError?.let { Text(it, color = MaterialTheme.colorScheme.error) }
    if (remaining.isNotEmpty()) {
        Text("Reviewed, but still true: ${remaining.joinToString("; ") { it.title }}.", color = MaterialTheme.colorScheme.tertiary)
    }
    if (checked != null) {
        Soft("Last check ${ago(checked.at)}. Looked at: ${checked.read.joinToString()}.")
        checked.missing.forEach { Text("Not checked, $it", color = MaterialTheme.colorScheme.tertiary) }
        checked.gap?.let { (from, to) ->
            Text(
                "No check ran from ${moment(from)} to ${moment(to)}. The phone was off, or its battery saving stopped the app.",
                color = MaterialTheme.colorScheme.tertiary,
            )
        }
    }
    FilledTonalButton({ model.check() }, enabled = !ui.checking) { Text(if (ui.checking) "Checking…" else "Check now") }
    if (!ui.alertsAllowed) AllowAlerts(model)
    Part {
        Text("Would this phone notice an attack?", style = MaterialTheme.typography.titleMedium)
        Soft(ui.drill.last?.let { "Last drill ${ago(it.at)}: ${it.summary}" } ?: "A drill imitates attacks without doing any harm, and shows what is noticed and what is missed.")
        FilledTonalButton(drill) { Text("Attack drill") }
    }
    open.forEach { Finding(it, checked, model, find) }
    BackgroundNote()
    Soft("These are fixed rules about where apps came from and what they may do. They do not look inside apps, so keep Google Play Protect on.")
    if (quiet.isNotEmpty()) {
        var shown by rememberSaveable { mutableStateOf(false) }
        TextButton({ shown = !shown }) { Text(if (shown) "Hide what you reviewed" else "Show what you reviewed (${quiet.size})") }
        if (shown) quiet.forEach { Finding(it, checked, model, find) }
    }
}

private fun Event.tagAddress() = factList().firstOrNull { it.first == TAG_ADDRESS }?.second

/** The latest check found it again. What happens only once is over, so it does not count. */
private fun Event.stillTrue(checked: CheckInfo?) = checked != null && lastAt >= checked.at && rule !in Rules.ONCE

@Composable
private fun AllowAlerts(model: MainViewModel) {
    val context = LocalContext.current
    val ask = rememberLauncherForActivityResult(ActivityResultContracts.RequestPermission()) { granted ->
        // Android stops asking after two refusals. Then only the settings page helps.
        if (!granted) context.startActivity(Intent(Settings.ACTION_APP_NOTIFICATION_SETTINGS).putExtra(Settings.EXTRA_APP_PACKAGE, context.packageName))
        model.check()
    }
    Part {
        Text("Notifications are off, so you would not hear about a finding.")
        Button(
            {
                if (Build.VERSION.SDK_INT >= 33) ask.launch(Manifest.permission.POST_NOTIFICATIONS)
                else context.startActivity(Intent(Settings.ACTION_APP_NOTIFICATION_SETTINGS).putExtra(Settings.EXTRA_APP_PACKAGE, context.packageName))
            },
        ) { Text("Allow notifications") }
    }
}

@Composable
private fun BackgroundNote() {
    val context = LocalContext.current
    val free = context.getSystemService(PowerManager::class.java).isIgnoringBatteryOptimizations(context.packageName)
    Part {
        Text("Checks run about every 15 minutes, also without internet and with this app closed.")
        if (free) Soft("Battery saving is off for this app.")
        else {
            Soft("Battery saving may delay or stop them. To prevent that, choose All apps in the next screen, then SENTINEL X, then Don't optimise.")
            FilledTonalButton({ context.openSettings(Settings.ACTION_IGNORE_BATTERY_OPTIMIZATION_SETTINGS) }) { Text("Battery settings") }
        }
    }
}

@Composable
private fun Finding(e: Event, checked: CheckInfo?, model: MainViewModel, find: (Thing) -> Unit) {
    val context = LocalContext.current
    var details by rememberSaveable(e.id) { mutableStateOf(false) }
    val suspicious = e.level == Level.SUSPICIOUS.key
    Part {
        Text(
            // A missing screen lock is a weakness, not a suspect.
            if (!suspicious) "Unusual" else if (e.app == null) "Important" else "Suspicious", style = MaterialTheme.typography.labelLarge,
            color = if (suspicious) MaterialTheme.colorScheme.error else MaterialTheme.colorScheme.tertiary,
        )
        Text(e.title, style = MaterialTheme.typography.titleMedium)
        if (checked != null && e.rule !in Rules.ONCE && !e.stillTrue(checked)) {
            Text("The latest check did not find this any more.", color = MaterialTheme.colorScheme.secondary)
        }
        Soft(e.reason)
        Text("What to do: ${e.action}")
        if (details) {
            e.factList().forEach { (label, value) -> Soft("$label: $value") }
            Soft("First seen: ${moment(e.firstAt)}")
            Soft("Last seen: ${moment(e.lastAt)}")
            Soft(if (e.inferred) "This is a conclusion from what Android reports." else "Android reports this directly.")
        }
        FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            when {
                e.rule.startsWith("theft.") || e.rule == "wifi.new_device" -> {}
                e.rule.startsWith("wifi.") -> Button({ context.openSettings(Settings.ACTION_WIFI_SETTINGS) }) { Text("Open Wi-Fi settings") }
                e.rule == "tag.follows" -> e.tagAddress()?.let { address ->
                    val name = e.factList().firstOrNull { it.first == "Tag" }?.second ?: "the tag"
                    Button({ find(Thing("bt:$address", Via.BLUETOOTH, Kind.TRACKER, name, true)) }) { Text("Find it") }
                }
                e.app != null -> Button({ context.openSettings(Settings.ACTION_APPLICATION_DETAILS_SETTINGS, e.app) }) { Text("Open app settings") }
                e.rule == "phone.usb_debugging" -> Button({ context.openSettings(Settings.ACTION_APPLICATION_DEVELOPMENT_SETTINGS) }) { Text("Open settings") }
                e.rule == "phone.old_patch" -> Button({ context.openSettings(Settings.ACTION_DEVICE_INFO_SETTINGS) }) { Text("Open settings") }
                else -> Button({ context.openSettings(Settings.ACTION_SECURITY_SETTINGS) }) { Text("Open settings") }
            }
            if (e.open) FilledTonalButton({ model.mark(e, true) }) { Text("I know this") }
            else if (e.known) FilledTonalButton({ model.mark(e, false) }) { Text("Tell me again") }
            TextButton({ details = !details }) { Text(if (details) "Less" else "Evidence") }
        }
        if (!e.open) Soft(if (e.known) "You said that you know this." else "You reviewed this in the dashboard.")
    }
}

// --- Apps ---------------------------------------------------------------------------------

@Composable
private fun Apps(ui: UiState) {
    val context = LocalContext.current
    Heading("Apps you added")
    val apps = ui.apps
    if (apps == null) {
        Soft(if (ui.checking) "Reading the list…" else "The list could not be read.")
        return
    }
    val outside = apps.count { it.origin == Origin.OUTSIDE }
    Soft("${apps.size} ${if (apps.size == 1) "app" else "apps"}, $outside not from a known store. ${ui.systemApps} more came with the phone and are not judged. This list stays on the phone.")
    Soft(
        "SENTINEL X does not judge or count itself. " +
            if (ui.fromStore) "It came from a known store." else "It did not come from a known store either: you installed it from a file or over USB.",
    )
    apps.sortedWith(compareBy({ it.origin != Origin.OUTSIDE }, { -it.powers.size }, { -it.granted.size }, { it.name.lowercase() })).forEach { app ->
        Part {
            Text(app.name, style = MaterialTheme.typography.titleMedium)
            Text(
                if (app.origin == Origin.STORE) "From ${app.installer}" else "Not from a known store${app.installer?.let { ", installed by $it" }.orEmpty()}",
                color = if (app.origin == Origin.STORE) MaterialTheme.colorScheme.onSurfaceVariant else MaterialTheme.colorScheme.tertiary,
            )
            if (app.powers.isNotEmpty()) Text("Special access: ${app.powers.joinToString { it.text }}")
            Soft(if (app.granted.isEmpty()) "May use none of the sensitive data this app looks for." else "May use: ${app.granted.joinToString()}")
            if (!app.visible) Soft("It has no icon on the home screen.")
            FilledTonalButton({ context.openSettings(Settings.ACTION_APPLICATION_DETAILS_SETTINGS, app.id) }) { Text("App settings") }
        }
    }
}

// --- Laptop -------------------------------------------------------------------------------

@Composable
private fun Laptop(ui: UiState, model: MainViewModel) {
    val enrollment = ui.enrollment
    val candidate = ui.candidate
    when {
        enrollment != null -> Enrolled(ui, enrollment, model)
        candidate != null -> Confirm(ui, candidate, model)
        else -> Connect(ui, model)
    }
    ui.error?.let {
        Text(it, Modifier.semantics { liveRegion = LiveRegionMode.Polite }, color = MaterialTheme.colorScheme.error)
    }
}

@Composable
private fun AddressField(value: String, change: (String) -> Unit) = OutlinedTextField(
    value, change, Modifier.fillMaxWidth(), label = { Text("Address") }, singleLine = true,
    keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Uri, autoCorrectEnabled = false),
)

@Composable
private fun Connect(ui: UiState, model: MainViewModel) {
    var address by rememberSaveable { mutableStateOf("") }
    Heading("Connect to your laptop")
    Soft("This is optional. The phone checks itself without it. Connected, its findings also show in the dashboard.")
    Soft("SENTINEL X must run on the laptop, and both must be on the same Wi-Fi. Its dashboard shows the address under Enroll a device. It looks like 192.168.1.10:8766.")
    AddressField(address) { address = it }
    Button({ model.connect(address) }, enabled = !ui.busy && address.isNotBlank()) {
        Text(if (ui.busy) "Connecting…" else "Connect")
    }
}

@Composable
private fun Confirm(ui: UiState, candidate: Candidate, model: MainViewModel) {
    var code by rememberSaveable { mutableStateOf("") }
    Heading("Is this your laptop?")
    Soft("In the dashboard, choose Enroll a device. The fingerprint there must match this one exactly.")
    Text(candidate.fingerprint.chunked(4).joinToString(" "), fontFamily = FontFamily.Monospace)
    Soft("If it matches, enter the enrollment code shown beside it. If it does not, something else is answering at this address.")
    OutlinedTextField(
        code, { code = it }, Modifier.fillMaxWidth(), label = { Text("Enrollment code") }, singleLine = true,
        keyboardOptions = KeyboardOptions(capitalization = KeyboardCapitalization.Characters, autoCorrectEnabled = false),
    )
    Button({ model.enroll(candidate, code) }, enabled = !ui.busy && code.isNotBlank()) {
        Text(if (ui.busy) "Enrolling…" else "It matches, enroll")
    }
    TextButton({ model.reject() }, enabled = !ui.busy) { Text("It does not match") }
}

@Composable
private fun Enrolled(ui: UiState, enrollment: Enrollment, model: MainViewModel) {
    Heading(if (ui.revoked) "This phone was revoked" else "Connected to your laptop")
    Text("${enrollment.name}\n${enrollment.server}")
    val last = ui.lastReport
    Soft(
        when {
            ui.revoked -> "Reporting has stopped. The phone keeps checking itself. Forget the laptop to enroll again."
            last == null -> "No report sent yet."
            last.error != null -> "The laptop could not be reached ${ago(last.at)}. That is normal away from home or while it is off."
            else -> "Last report ${ago(last.at)}."
        },
    )
    if (!ui.revoked) {
        if (ui.waiting > 0) Soft("${ui.waiting} ${if (ui.waiting == 1) "finding waits" else "findings wait"} here and will be sent once.")
        Button({ model.report() }, enabled = !ui.busy) { Text(if (ui.busy) "Reporting…" else "Report now") }
        if (last?.error != null) {
            Soft("If the laptop has a new address, the app finds it by itself on the Wi-Fi where it was last reached. On another Wi-Fi of yours, search here. Each device on it is asked once whether it is your laptop.")
            TextButton({ model.find() }, enabled = !ui.busy) { Text(if (ui.busy) "Searching…" else "Search this Wi-Fi for the laptop") }
        }
        var moving by rememberSaveable { mutableStateOf(false) }
        var address by rememberSaveable { mutableStateOf("") }
        if (!moving) TextButton({ moving = true }) { Text("Enter a new address") }
        else {
            Soft("The dashboard shows the address under Settings. The app accepts only the same laptop.")
            AddressField(address) { address = it }
            Button({ moving = false; model.move(address) }, enabled = !ui.busy && address.isNotBlank()) { Text("Use this address") }
        }
    }
    HorizontalDivider()
    var confirming by rememberSaveable { mutableStateOf(false) }
    if (!confirming) {
        FilledTonalButton({ confirming = true }, enabled = !ui.busy) { Text("Forget the laptop") }
    } else {
        Text("This deletes the phone's key. Its own history stays. Revoke the phone in the dashboard as well.")
        FilledTonalButton({ confirming = false; model.forget() }, enabled = !ui.busy) { Text("Delete key and forget") }
        TextButton({ confirming = false }) { Text("Keep it") }
    }
}

// --- Phone --------------------------------------------------------------------------------

@Composable
private fun Phone(ui: UiState, model: MainViewModel) {
    Heading("What this phone supports")
    LockPart()
    SensorTest(ui, model)
    ui.capabilities.forEach { c ->
        Column {
            Text("${NAMES[c.key] ?: c.key}: ${LABELS.getValue(c.status)}")
            Soft(c.detail)
        }
    }
}

private val LABELS = mapOf(
    Status.AVAILABLE to "Available", Status.LIMITED to "Limited", Status.UNAVAILABLE to "Unavailable",
    Status.PERMISSION_REQUIRED to "Needs permission", Status.HARDWARE_REQUIRED to "Needs hardware",
    Status.OS_RESTRICTED to "Blocked by Android", Status.FUTURE_COMPATIBLE to "Future device",
    Status.NOT_TESTED to "Not tested",
)

private val NAMES = mapOf(
    "system.info" to "System information", "security.config" to "Security settings", "identity.key" to "Device key protection",
    "biometric.prompt" to "Biometrics", "sensors.motion" to "Motion sensors", "sensors.registry" to "Sensor list",
    "presence.estimate" to "Owner presence", "theft.guard" to "Anti-theft guard",
    "around.lookout" to "Lookout", "agent.drill" to "Attack drill", "bluetooth.companion" to "Bluetooth", "location.gps" to "GPS", "telephony.sim" to "SIM", "notifications.post" to "Notifications",
    "guard.local" to "Checks on this phone", "apps.inventory" to "Installed apps", "net.vpn" to "Connection monitoring",
    "net.usage" to "Traffic counters", "power.battery" to "Battery",
)
