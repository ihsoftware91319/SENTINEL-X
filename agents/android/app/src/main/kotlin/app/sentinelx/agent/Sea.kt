package app.sentinelx.agent

import androidx.compose.animation.core.Animatable
import androidx.compose.animation.core.LinearEasing
import androidx.compose.animation.core.RepeatMode
import androidx.compose.animation.core.animateFloat
import androidx.compose.animation.core.infiniteRepeatable
import androidx.compose.animation.core.rememberInfiniteTransition
import androidx.compose.animation.core.tween
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.gestures.detectHorizontalDragGestures
import androidx.compose.foundation.gestures.detectTapGestures
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.material3.MaterialTheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableFloatStateOf
import androidx.compose.runtime.mutableStateMapOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.rememberUpdatedState
import androidx.compose.ui.Modifier
import androidx.compose.ui.geometry.CornerRadius
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Rect
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.BlendMode
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.Path
import androidx.compose.ui.graphics.drawscope.DrawScope
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.input.pointer.pointerInput
import androidx.compose.ui.platform.LocalWindowInfo
import androidx.compose.ui.semantics.clearAndSetSemantics
import androidx.compose.ui.text.TextLayoutResult
import androidx.compose.ui.text.drawText
import androidx.compose.ui.text.rememberTextMeasurer
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.min
import kotlin.math.PI
import kotlin.math.cos
import kotlin.math.hypot
import kotlin.math.sin
import kotlinx.coroutines.launch

/** The lamp of each kind on the water. The colour repeats what the list says in words. */
fun Thing.lamp() = when {
    kind == Kind.CAMERA -> Color(0xFFFF6A4D)
    kind == Kind.TRACKER -> Color(0xFFFFC978)
    via == Via.HOME -> Color(0xFF5FD8CB)
    via == Via.BLUETOOTH -> Color(0xFFFFF3E2)
    else -> Color(0xFFB59BE0)
}

/** Where things stand on the water, both from -1 to 1. Pure, so that the picture can be tested. */
internal object Waters {
    /** Always the same direction for the same device. It means nothing, because a phone cannot tell where a signal comes from. */
    fun bearing(thing: Thing) = Math.floorMod(thing.id.hashCode() * 0x9E3779B1.toInt(), 3600) / 10f
    fun reach(thing: Thing) = thing.signal?.let { 0.24f + 0.62f * distance(it) } ?: 1f

    fun spot(thing: Thing, turn: Float): Offset {
        val a = (bearing(thing) + turn) * PI.toFloat() / 180
        return Offset(cos(a) * reach(thing), sin(a) * reach(thing))
    }
}

private const val TILT = 0.44f

/** Where the light points while nothing is searched. */
private const val REST = -60f

/** The surroundings as the sea around a lighthouse, which is this phone. Everything on it is also in the list below, which is the one for screen readers. */
@Composable
fun Sea(things: List<Thing>, scanning: Boolean, chosen: String?, choose: (Thing) -> Unit) {
    val turn = remember { Animatable(0f) }
    val scope = rememberCoroutineScope()
    val shown by rememberUpdatedState(things)
    val rise = remember { mutableStateMapOf<String, Animatable<Float, *>>() }
    things.forEach { thing ->
        LaunchedEffect(thing.id) { rise.getOrPut(thing.id) { Animatable(0f) }.animateTo(1f, tween(700)) }
    }
    val writer = rememberTextMeasurer(64)
    val style = MaterialTheme.typography.labelMedium
    val base = MaterialTheme.colorScheme.background
    // The lamp turns only while the phone is really looking.
    val beam = if (scanning) rememberInfiniteTransition(label = "lamp").animateFloat(REST, REST + 360, infiniteRepeatable(tween(3_600, easing = LinearEasing), RepeatMode.Restart), label = "beam")
    else remember { mutableFloatStateOf(REST) }
    val height = min(LocalWindowInfo.current.containerDpSize.height * 0.56f, LocalWindowInfo.current.containerDpSize.width * 1.08f)

    Canvas(
        Modifier.fillMaxWidth().height(height).clearAndSetSemantics {}
            .pointerInput(Unit) {
                detectHorizontalDragGestures { change, by ->
                    change.consume()
                    scope.launch { turn.snapTo(turn.value - by / density * 0.4f) }
                }
            }
            .pointerInput(Unit) {
                detectTapGestures { at ->
                    val size = Size(size.width.toFloat(), size.height.toFloat())
                    shown.minByOrNull { (size.place(Waters.spot(it, turn.value)) - at).getDistance() }
                        ?.takeIf { (size.place(Waters.spot(it, turn.value)) - at).getDistance() < 30.dp.toPx() }?.let(choose)
                }
            },
    ) {
        water(base)
        beam(beam.value)
        // Those behind the lighthouse first, so that the nearer ones cover them.
        val placed = things.map { it to size.place(Waters.spot(it, turn.value)) }.sortedBy { it.second.y }
        val foot = size.place(Offset.Zero)
        val (behind, front) = placed.partition { it.second.y < foot.y }
        behind.forEach { (thing, at) -> buoy(thing, at, rise[thing.id]?.value ?: 0f, thing.id == chosen) }
        lighthouse(foot, scanning)
        front.forEach { (thing, at) -> buoy(thing, at, rise[thing.id]?.value ?: 0f, thing.id == chosen) }

        // Names for what matters most, as long as they do not cover each other.
        val taken = mutableListOf(Rect(foot.x - 16.dp.toPx(), foot.y - 92.dp.toPx(), foot.x + 16.dp.toPx(), foot.y + 6.dp.toPx()))
        placed.filter { it.first.named || it.first.kind == Kind.CAMERA || it.first.id == chosen }
            .sortedBy { (thing, _) -> if (thing.id == chosen) 0 else if (thing.kind == Kind.CAMERA) 1 else if (thing.kind == Kind.TRACKER) 2 else if (thing.via == Via.HOME) 3 else 4 - (thing.signal ?: 0) }
            .take(14).forEach { (thing, at) ->
                val text = writer.measure(if (thing.name.length > 18) thing.name.take(17) + "…" else thing.name, style, maxLines = 1)
                sign(text, at, thing, thing.id == chosen, taken, base)
            }
        // The picture ends in the colour of the page.
        drawRect(Brush.verticalGradient(0.88f to Color.Transparent, 1f to base))
    }
}

private fun Size.place(spot: Offset): Offset {
    val wide = width * 0.44f
    // What is farther away is smaller, a little.
    val near = 1 + spot.y * 0.12f
    return Offset(width / 2 + spot.x * wide * near, height * 0.62f + spot.y * wide * TILT * 1.55f * near)
}

private fun DrawScope.water(base: Color) {
    val line = size.height * 0.25f
    drawRect(Brush.verticalGradient(listOf(Color(0xFFE9764F), Color(0xFFFFA05C), Color(0xFFFFC27A)), 0f, line), size = Size(size.width, line))
    drawCircle(Brush.radialGradient(listOf(Color(0x99FFE7B0), Color.Transparent), Offset(size.width * 0.76f, line), size.width * 0.34f), size.width * 0.34f, Offset(size.width * 0.76f, line))
    // Half of the sun, going down.
    drawArc(Color(0xFFFFE6B0), 180f, 180f, true, Offset(size.width * 0.76f - 24.dp.toPx(), line - 24.dp.toPx()), Size(48.dp.toPx(), 48.dp.toPx()))
    drawRect(Brush.verticalGradient(listOf(Color(0xFF9C5648), Color(0xFF4A3A44), Color(0xFF0E4351), base), line, size.height), Offset(0f, line), Size(size.width, size.height - line))
    // The sun on the water, broken into lines.
    repeat(9) { i ->
        val y = line + (i * i * 1.5f + 3 * i + 3).dp.toPx()
        val half = size.width * (0.13f - i * 0.009f)
        drawLine(Color(0xFFFFCF8A).copy(alpha = 0.42f - i * 0.04f), Offset(size.width * 0.76f - half, y), Offset(size.width * 0.76f + half * 0.8f, y), 1.6.dp.toPx())
    }
    // Rings of equal strength. The outer one is for the devices on the own network, which tell no strength.
    listOf(0.24f, 0.45f, 0.65f, 0.86f, 1f).forEachIndexed { i, r ->
        val path = Path()
        for (step in 0..72) {
            val a = step * 5 * PI.toFloat() / 180
            val p = size.place(Offset(cos(a) * r, sin(a) * r))
            if (step == 0) path.moveTo(p.x, p.y) else path.lineTo(p.x, p.y)
        }
        drawPath(path, Color(0xFF9FE9E0).copy(alpha = if (i == 4) 0.5f else 0.2f), style = Stroke((if (i == 4) 1.8f else 1.1f).dp.toPx()))
    }
}

/** The light that sweeps over the water: a wedge that fades behind its front edge. */
private fun DrawScope.beam(at: Float) {
    val foot = size.place(Offset.Zero)
    repeat(12) { i ->
        val from = (at - i * 4) * PI.toFloat() / 180
        val to = (at - (i + 1) * 4) * PI.toFloat() / 180
        val path = Path().apply {
            moveTo(foot.x, foot.y)
            listOf(from, to).map { size.place(Offset(cos(it), sin(it))) }.forEach { lineTo(it.x, it.y) }
            close()
        }
        drawPath(path, Color(0xFFFFDFA0).copy(alpha = 0.36f * (1 - i / 12f)), blendMode = BlendMode.Plus)
    }
}

private fun DrawScope.lighthouse(foot: Offset, lit: Boolean) {
    val u = 1.dp.toPx()
    fun part(color: Color, bottom: Float, low: Float, top: Float, high: Float) = drawPath(
        Path().apply {
            moveTo(foot.x - low * u, foot.y - bottom * u)
            lineTo(foot.x + low * u, foot.y - bottom * u)
            lineTo(foot.x + high * u, foot.y - top * u)
            lineTo(foot.x - high * u, foot.y - top * u)
            close()
        },
        color,
    )
    drawOval(Color(0xFF8E3F32), Offset(foot.x - 25 * u, foot.y - 5 * u), Size(50 * u, 20 * u))
    drawOval(Color(0xFFE9BE86), Offset(foot.x - 23 * u, foot.y - 8 * u), Size(46 * u, 18 * u))
    part(Color(0xFFEFE2C8), 0f, 11f, 52f, 7f)
    part(Color(0xFFC8553D), 12f, 10.1f, 24f, 9.2f)
    part(Color(0xFFC8553D), 36f, 8.3f, 47f, 7.4f)
    // The side away from the sun.
    drawPath(
        Path().apply { moveTo(foot.x - 11 * u, foot.y); lineTo(foot.x - 3 * u, foot.y); lineTo(foot.x - 2 * u, foot.y - 52 * u); lineTo(foot.x - 7 * u, foot.y - 52 * u); close() },
        Color(0x33062F3C),
    )
    part(Color(0xFF14525F), 52f, 10f, 55f, 10f)
    val lamp = Offset(foot.x, foot.y - 61 * u)
    val shine = if (lit) 34 * u else 20 * u
    drawCircle(Brush.radialGradient(listOf(Color(0xCCFFE2A0), Color.Transparent), lamp, shine), shine, lamp, blendMode = BlendMode.Plus)
    part(Color(0xFFFFF0C4), 55f, 5.5f, 67f, 5.5f)
    part(Color(0xFF14525F), 67f, 8.5f, 77f, 0.5f)
}

private fun DrawScope.buoy(thing: Thing, at: Offset, grown: Float, chosen: Boolean) {
    if (grown == 0f) return
    val u = 1.dp.toPx()
    val color = thing.lamp()
    val big = if (thing.kind == Kind.CAMERA || thing.kind == Kind.TRACKER) 1.45f else if (thing.named) 1f else 0.66f
    val top = Offset(at.x, at.y - 12 * u * big * grown)
    if (chosen || thing.kind == Kind.CAMERA) drawOval(color.copy(alpha = 0.8f), Offset(at.x - 15 * u, at.y - 6.5f * u), Size(30 * u, 13 * u), style = Stroke(1.8f * u))
    // Its light on the water.
    drawOval(color.copy(alpha = 0.22f * grown), Offset(at.x - 11 * u * big, at.y - 4 * u * big), Size(22 * u * big, 9 * u * big))
    drawLine(color.copy(alpha = 0.75f * grown), at, top, 2.4f * u * big)
    drawCircle(color.copy(alpha = 0.2f * grown), 9 * u * big, top)
    drawCircle(color.copy(alpha = 0.35f * grown), 6 * u * big, top)
    drawCircle(color.copy(alpha = grown), 3.6f * u * big, top)
}

private fun DrawScope.sign(text: TextLayoutResult, at: Offset, thing: Thing, chosen: Boolean, taken: MutableList<Rect>, base: Color) {
    val u = 1.dp.toPx()
    val wide = text.size.width + 16 * u
    val tall = text.size.height + 4 * u
    val x = (at.x - wide / 2).coerceIn(4 * u, maxOf(4 * u, size.width - wide - 4 * u))
    val spots = listOf(at.y - 24 * u - tall, at.y + 9 * u).map { Rect(Offset(x, it), Size(wide, tall)) }
    val box = spots.firstOrNull { spot -> spot.top > 40 * u && spot.bottom < size.height && taken.none { it.overlaps(spot) } } ?: if (chosen) spots.first() else return
    taken += box
    val loud = thing.kind == Kind.CAMERA || chosen
    drawRoundRect(if (loud) thing.lamp() else base.copy(alpha = 0.72f), box.topLeft, box.size, CornerRadius(tall / 2))
    drawText(text, if (loud) Color(0xFF062F3C) else Color(0xFFFFF3E2), Offset(box.left + 8 * u, box.top + 2 * u))
}

/** A small drawing of the kind, for the list. It is decoration, because the word stands beside it. */
@Composable
fun Glyph(thing: Thing, modifier: Modifier = Modifier) = Canvas(modifier.clearAndSetSemantics {}) {
    val color = thing.lamp()
    val s = size.minDimension
    val line = Stroke(s * 0.06f)
    drawCircle(color.copy(alpha = 0.16f), s / 2)
    fun box(x: Float, y: Float, w: Float, h: Float, round: Float = 0.05f, fill: Boolean = false) =
        if (fill) drawRoundRect(color, Offset(s * x, s * y), Size(s * w, s * h), CornerRadius(s * round)) else drawRoundRect(color, Offset(s * x, s * y), Size(s * w, s * h), CornerRadius(s * round), line)
    fun arc(r: Float, y: Float) = drawArc(color, 225f, 90f, false, Offset(s * (0.5f - r), s * (y - r)), Size(s * r * 2, s * r * 2), style = line)
    when (thing.kind) {
        Kind.CAMERA -> { box(0.24f, 0.33f, 0.52f, 0.34f, 0.08f); drawCircle(color, s * 0.1f, Offset(s / 2, s / 2), style = line) }
        Kind.TRACKER -> { drawCircle(color, s * 0.22f, style = line); drawCircle(color, s * 0.07f) }
        Kind.NETWORK -> { arc(0.38f, 0.68f); arc(0.22f, 0.68f); drawCircle(color, s * 0.05f, Offset(s / 2, s * 0.66f)) }
        Kind.ROUTER -> { box(0.25f, 0.52f, 0.5f, 0.18f); box(0.33f, 0.26f, 0.05f, 0.26f, fill = true); box(0.62f, 0.26f, 0.05f, 0.26f, fill = true) }
        Kind.COMPUTER -> { box(0.3f, 0.32f, 0.4f, 0.27f, 0.03f); box(0.22f, 0.66f, 0.56f, 0.05f, 0.02f, true) }
        Kind.PHONE -> { box(0.36f, 0.25f, 0.28f, 0.5f); box(0.46f, 0.66f, 0.08f, 0.03f, 0.01f, true) }
        Kind.SCREEN -> { box(0.23f, 0.29f, 0.54f, 0.34f, 0.03f); box(0.38f, 0.7f, 0.24f, 0.05f, 0.02f, true) }
        Kind.SOUND -> { box(0.34f, 0.24f, 0.32f, 0.52f); drawCircle(color, s * 0.09f, Offset(s / 2, s * 0.58f), style = line); drawCircle(color, s * 0.04f, Offset(s / 2, s * 0.37f)) }
        Kind.WEARABLE -> { drawCircle(color, s * 0.17f, style = line); box(0.42f, 0.2f, 0.16f, 0.11f, 0.02f, true); box(0.42f, 0.69f, 0.16f, 0.11f, 0.02f, true) }
        Kind.PRINTER -> { box(0.24f, 0.42f, 0.52f, 0.22f, 0.03f); box(0.34f, 0.27f, 0.32f, 0.15f, 0.01f); box(0.36f, 0.6f, 0.28f, 0.15f, 0.01f, true) }
        Kind.OTHER -> { drawCircle(color, s * 0.1f); arc(0.26f, 0.5f) }
    }
}

/** How near the tag is, by its signal: the ring closes in on the middle. */
@Composable
fun Closeness(signal: Int?, best: Int?) {
    val near = 1 - distance(signal ?: -98)
    val shown = remember { Animatable(0f) }
    LaunchedEffect(near) { shown.animateTo(near, tween(400)) }
    val lamp = MaterialTheme.colorScheme.primary
    val faint = MaterialTheme.colorScheme.outlineVariant
    Canvas(Modifier.fillMaxWidth().height(230.dp).clearAndSetSemantics {}) {
        val most = hypot(size.height, 0f) * 0.46f
        listOf(1f, 0.75f, 0.5f, 0.25f).forEach { drawCircle(faint, most * it, style = Stroke(1.5.dp.toPx())) }
        best?.let { drawCircle(lamp.copy(alpha = 0.6f), most * distance(it).coerceAtLeast(0.08f), style = Stroke(1.5.dp.toPx())) }
        val r = most * (1 - shown.value).coerceAtLeast(0.08f)
        drawCircle(lamp.copy(alpha = 0.12f + 0.4f * shown.value), r)
        drawCircle(lamp, r, style = Stroke(4.dp.toPx()))
        drawCircle(lamp, 6.dp.toPx())
    }
}
