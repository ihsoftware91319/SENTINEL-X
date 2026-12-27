package app.sentinelx.agent

import androidx.compose.foundation.Canvas
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.size
import androidx.compose.material3.Button
import androidx.compose.material3.FilledTonalButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.geometry.CornerRadius
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.PathEffect
import androidx.compose.ui.graphics.drawscope.DrawScope
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.semantics.clearAndSetSemantics
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.unit.dp
import kotlin.math.PI
import kotlin.math.cos
import kotlin.math.sin

class LookoutActions(val on: () -> Unit = {}, val off: () -> Unit = {}, val look: () -> Unit = {})

/** The part of Around that goes on when the app is closed. [known] has the tags that the owner said they know. */
@Composable
fun LookoutPart(view: LookoutView, net: HomeNet?, act: LookoutActions, known: Set<String> = emptySet()) = Part {
    if (!view.on) {
        Text("Keep a lookout when the app is closed", Modifier.semantics { heading() }, style = MaterialTheme.typography.titleLarge)
        Text("It warns you when a new device joins your Wi-Fi, when a tracking tag moves with you, and when you join a risky Wi-Fi.")
        Button(act.on) { Text("Turn the lookout on") }
        Soft("It looks about every 10 minutes and when you join a Wi-Fi. A notification shows as long as it is on. What it notes stays on this phone, and only a warning goes to your laptop. It never notes your position.")
        return@Part
    }
    val memory = view.memory
    val late = view.last?.let { System.currentTimeMillis() - it.at > LookoutService.LATE_MS } == true
    Text(if (view.live.looking) "The lookout is looking…" else "The lookout is on", Modifier.semantics { heading() }, style = MaterialTheme.typography.titleLarge)
    val lamp = MaterialTheme.colorScheme.primary
    val calm = MaterialTheme.colorScheme.secondary
    val alarm = MaterialTheme.colorScheme.error
    val faint = MaterialTheme.colorScheme.onSurfaceVariant.copy(alpha = 0.5f)

    // Who is on the own Wi-Fi.
    val now = System.currentTimeMillis()
    val home = net?.takeIf { it.mine }?.let { memory.home(it.name) } ?: memory.homes.maxByOrNull { h -> h.devices.maxOfOrNull { it.lastAt } ?: 0 }
    val fresh = home?.devices.orEmpty().filter { it.firstAt >= home!!.learnedAt && now - it.firstAt < 2 * Memory.DAY_MS }
    Watched(
        when {
            home == null -> "Your Wi-Fi is not known yet"
            home.devices.size == 1 -> "1 device known on ${home.name}"
            else -> "${home.devices.size} devices known on ${home.name}"
        },
        when {
            home == null -> if (net == null) "Join it once, and say here that it is yours." else "Say below whether \"${net.name}\" is yours."
            now < home.learnedAt -> "Learning who belongs there until ${moment(home.learnedAt)}. After that it warns you."
            fresh.isEmpty() -> "Nobody new in the last two days."
            else -> "New in the last two days: ${fresh.size}."
        },
        if (fresh.isEmpty()) MaterialTheme.colorScheme.onSurfaceVariant else MaterialTheme.colorScheme.tertiary,
    ) { members(home?.devices?.size ?: 0, fresh.size, calm, lamp, faint) }
    if (home != null) Members(home)

    // Tags that come along.
    val trails = memory.trails.filter { now - it.lastAt < Memory.DAY_MS && it.address !in known }
    val nearest = trails.maxByOrNull { it.spots.size }
    val places = nearest?.spots?.size ?: 0
    Watched(
        if (nearest?.follows == true) "${nearest.name} seems to move with you" else "No tag seems to move with you",
        when {
            nearest == null -> "No unknown tag away from its owner was heard today."
            nearest.follows -> "Near you in $places different places. See Safety."
            else -> "${trails.size} heard today, at most in $places of the ${Memory.PLACES} different places that it takes for a warning."
        },
        if (nearest?.follows == true) alarm else MaterialTheme.colorScheme.onSurfaceVariant,
    ) { places(places, if (nearest?.follows == true) alarm else lamp, faint) }

    // The Wi-Fi that the phone is on.
    val joined = memory.joined
    val risky = joined != null && (joined.lock == Lock.OPEN || joined.lock == Lock.WEAK)
    Watched(
        joined?.let { "You are on ${it.name}" } ?: "Not on a Wi-Fi", joined?.let { "${it.lock.text}." } ?: "It looks as soon as you join one.",
        if (risky) MaterialTheme.colorScheme.tertiary else MaterialTheme.colorScheme.onSurfaceVariant,
    ) { padlock(joined != null && !risky, if (joined == null) faint else if (risky) lamp else calm) }

    view.last?.let { last ->
        Soft("Last look ${ago(last.at)}.")
        if (late) Text("It should look every 10 minutes, but Android holds it back. Turn battery saving off for this app, under Safety.", color = MaterialTheme.colorScheme.tertiary)
        last.missing.forEach { Text(it, color = MaterialTheme.colorScheme.tertiary) }
    }
    FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
        FilledTonalButton(act.look, enabled = !view.live.looking) { Text("Look now") }
        OwnerOnly("Turn the lookout off", act.off)
    }
}

@Composable
private fun Members(home: HomeBook) {
    var shown by rememberSaveable { mutableStateOf(false) }
    TextButton({ shown = !shown }) { Text(if (shown) "Hide the devices" else "Show who they are") }
    if (!shown) return
    home.devices.sortedByDescending { it.firstAt }.forEach { device ->
        Column {
            Text(if (device.mac in home.doors.values) "Your router" else device.name.ifEmpty { "Gives no name" }, style = MaterialTheme.typography.titleMedium)
            Soft(listOfNotNull(device.kind.text.takeIf { device.kind != Kind.OTHER }, device.ip, device.mac).joinToString(", "))
            Soft("First seen ${moment(device.firstAt)}, last seen ${ago(device.lastAt)}.")
        }
    }
    Soft("Your router lists the same hardware addresses, and can usually block one.")
}

@Composable
private fun Watched(title: String, detail: String, tone: Color, picture: DrawScope.() -> Unit) = Row(Modifier.fillMaxWidth(), Arrangement.spacedBy(16.dp), Alignment.CenterVertically) {
    // Decoration, because the words beside it say the same.
    Canvas(Modifier.size(64.dp).clearAndSetSemantics {}) { picture() }
    Column(Modifier.weight(1f)) {
        Text(title, style = MaterialTheme.typography.titleMedium)
        Text(detail, color = tone, style = MaterialTheme.typography.bodyMedium)
    }
}

/** The router in the middle and a light for each device around it, new ones brighter and farther out. */
private fun DrawScope.members(count: Int, fresh: Int, calm: Color, lamp: Color, faint: Color) {
    val r = size.minDimension / 2
    drawCircle(faint, r * 0.68f, style = Stroke(1.dp.toPx()))
    drawCircle(if (count == 0) faint else calm, r * 0.17f)
    val shown = count.coerceAtMost(24)
    repeat(shown) { i ->
        val new = i < fresh
        val turn = 2 * PI.toFloat() * i / shown - PI.toFloat() / 2
        drawCircle(if (new) lamp else calm, if (new) r * 0.13f else r * 0.08f, center + Offset(cos(turn), sin(turn)) * (r * if (new) 0.86f else 0.68f))
    }
}

/** A path through three places. Filled ones are where the same tag was near. */
private fun DrawScope.places(count: Int, tone: Color, faint: Color) {
    val at = listOf(Offset(0.16f, 0.78f), Offset(0.46f, 0.36f), Offset(0.84f, 0.6f)).map { Offset(it.x * size.width, it.y * size.height) }
    val r = size.minDimension * 0.12f
    at.zipWithNext().forEachIndexed { i, (a, b) ->
        val step = (b - a) / (b - a).getDistance() * r
        drawLine(if (i + 1 < count) tone else faint, a + step, b - step, 2.dp.toPx(), pathEffect = if (i + 1 < count) null else PathEffect.dashPathEffect(floatArrayOf(4.dp.toPx(), 4.dp.toPx())))
    }
    at.forEachIndexed { i, spot ->
        drawCircle(if (i < count) tone else Color.Transparent, r, spot)
        drawCircle(if (i < count) tone else faint, r, spot, style = Stroke(2.dp.toPx()))
    }
}

private fun DrawScope.padlock(closed: Boolean, tone: Color) {
    val s = size.minDimension
    val line = Stroke(s * 0.07f)
    drawRoundRect(tone, Offset(s * 0.24f, s * 0.46f), Size(s * 0.52f, s * 0.38f), CornerRadius(s * 0.08f))
    val left = if (closed) 0.34f else 0.56f
    drawArc(tone, 180f, 180f, false, Offset(s * left, s * 0.16f), Size(s * 0.32f, s * 0.36f), style = line)
    drawLine(tone, Offset(s * left, s * 0.34f), Offset(s * left, s * 0.47f), line.width)
    if (closed) drawLine(tone, Offset(s * 0.66f, s * 0.34f), Offset(s * 0.66f, s * 0.47f), line.width)
}
