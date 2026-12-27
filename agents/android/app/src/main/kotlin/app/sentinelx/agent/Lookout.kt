package app.sentinelx.agent

import android.content.Context
import java.security.SecureRandom
import org.json.JSONArray
import org.json.JSONObject

/*
 * What the lookout remembers and concludes. It works with the app closed, so unlike the look around it has to write a little down:
 * who belongs to the owner's own Wi-Fi, which tags were near in which places, and no position. A place is only a set of
 * scrambled Wi-Fi transmitters, which says "here again" or "somewhere else" and nothing more.
 */

/** Somebody on the own Wi-Fi. The hardware address tells devices apart, because the router gives the other address to anyone. */
data class Neighbour(val ip: String, val mac: String)

private val NEIGHBOUR = Regex("""^(\d+(?:\.\d+){3}) .*\blladdr ([0-9a-f]{2}(?::[0-9a-f]{2}){5})\b(.*)$""")

/** Reads the answer of Android's own "ip neigh". Addresses where nobody answered are listed there too, without a hardware address. */
fun neighbourTable(text: String): List<Neighbour> = text.lineSequence().mapNotNull { NEIGHBOUR.find(it.trim().lowercase()) }
    .filterNot { "failed" in it.groupValues[3] || "incomplete" in it.groupValues[3] }.map { Neighbour(it.groupValues[1], it.groupValues[2]) }
    // The lowest bit of the first number marks groups, not devices.
    .filter { it.mac.take(2).toInt(16) and 1 == 0 && it.mac != "00:00:00:00:00:00" }.toList()

/** Phones and new computers make up an address for each Wi-Fi, and mark it as made up. */
fun madeUp(mac: String) = mac.take(2).toInt(16) and 2 != 0

data class Known(val mac: String, val ip: String, val name: String, val kind: Kind, val firstAt: Long, val lastAt: Long)

/** One Wi-Fi of the owner. [doors] has the router's hardware address as seen through each transmitter. */
data class HomeBook(val name: String, val since: Long, val doors: Map<String, String>, val devices: List<Known>) {
    val learnedAt get() = since + Memory.LEARN_MS
}

/** A place, as the transmitters heard there. [at] is when it was first visited, and serves as its name. */
data class Spot(val at: Long, val marks: Set<String>)

/** One tag and the places where it was near. */
data class Trail(val address: String, val name: String, val firstAt: Long, val lastAt: Long, val spots: Set<Long>) {
    val follows get() = spots.size >= Memory.PLACES && lastAt - firstAt >= Memory.WITH_YOU_MS
}

data class Joined(val name: String, val lock: Lock)

data class Memory(
    val homes: List<HomeBook> = emptyList(), val spots: List<Spot> = emptyList(), val trails: List<Trail> = emptyList(),
    /** Scrambled names of networks that had a password when this phone was on them. */
    val secured: Set<String> = emptySet(),
    val joined: Joined? = null,
    /** Where the last look was, and when and where tags were last listened for. */
    val here: Long? = null, val listenedAt: Long = 0, val listenedIn: Long? = null,
    /** Mixed into everything that is scrambled, so that nobody can look the results up in a list. */
    val salt: String = ByteArray(16).also(SecureRandom()::nextBytes).hex(),
) {
    private fun scramble(text: String) = sha256("$salt $text".toByteArray()).hex().take(12)

    fun home(name: String) = homes.firstOrNull { it.name == name }

    /** Another transmitter of a Wi-Fi that the owner called theirs: the same name, and the same router behind it. */
    fun sameHome(name: String, router: String) = home(name)?.doors?.containsValue(router) == true

    // --- Who is on the own Wi-Fi

    fun strangers(home: String, all: List<Neighbour>) = all.distinctBy { it.mac }.filter { n -> home(home)?.devices.orEmpty().none { it.mac == n.mac } }

    /**
     * Everyone who is there now. During the first day the phone only learns, since at first everybody is new. [described] has what
     * the new ones say about themselves, by their address.
     */
    fun met(home: String, door: String, router: Neighbour, all: List<Neighbour>, described: Map<String, Thing>, at: Long): Pair<Memory, List<Finding>> {
        val before = home(home) ?: HomeBook(home, at, emptyMap(), emptyList())
        val fresh = strangers(home, all)
        val known = before.devices.filter { at - it.lastAt < FORGET_MS }.map { d -> all.firstOrNull { it.mac == d.mac }?.let { d.copy(ip = it.ip, lastAt = at) } ?: d }
        val added = fresh.map { n -> described[n.ip].let { Known(n.mac, n.ip, it?.takeIf(Thing::named)?.name ?: "", it?.kind ?: Kind.OTHER, at, at) } }
        val findings = buildList {
            val old = before.doors[door]
            if (old != null && old != router.mac) add(routerChanged(home, old, router))
            if (at >= before.learnedAt) added.filter { it.mac != router.mac }.forEach { add(newDevice(home, it, described[it.ip])) }
        }
        val book = before.copy(doors = before.doors + (door to router.mac), devices = (known + added).sortedByDescending { it.lastAt }.take(MOST_DEVICES))
        return copy(homes = homes.filter { it.name != home } + book) to findings
    }

    fun forget(home: String) = copy(homes = homes.filter { it.name != home })

    // --- Where the phone is, and what comes along

    /**
     * Two places are different when their transmitters have almost nothing in common. A Wi-Fi reaches farther than a tag, so one that
     * lies still cannot be heard in three places that are all different from each other.
     */
    fun arrive(transmitters: Collection<String>, at: Long): Memory {
        val marks = transmitters.map(::scramble).toSet()
        val recent = spots.filter { at - it.at < DAY_MS }
        if (marks.size < FEWEST_MARKS) return copy(spots = recent, here = null)
        fun shared(spot: Spot) = spot.marks.count { it in marks }.toFloat() / minOf(spot.marks.size, marks.size)
        val same = recent.maxByOrNull(::shared)?.takeIf { shared(it) >= SAME_PLACE }
        val spot = same ?: Spot(at, marks)
        return copy(spots = (recent - spot + spot).takeLast(MOST_SPOTS), here = spot.at)
    }

    /** At one place once an hour is enough, which spares the battery at home and at night. */
    fun shouldListen(at: Long) = here != null && (here != listenedIn || at - listenedAt !in 0 until LISTEN_AGAIN_MS)

    /** Tags that are away from their owner keep their address for a day. A tag beside its owner changes it every 15 minutes, and drops out. */
    fun heard(tags: List<Thing>, at: Long): Pair<Memory, List<Finding>> {
        val spot = here ?: return this to emptyList()
        val near = tags.filter { it.kind == Kind.TRACKER && it.warning != null }.associateBy { it.id.removePrefix("bt:") }
        val old = trails.filter { at - it.lastAt < DAY_MS }.associateBy { it.address }
        val now = near.map { (address, tag) ->
            old[address]?.let { it.copy(lastAt = at, spots = it.spots + spot) } ?: Trail(address, tag.name, at, at, setOf(spot))
        }
        val all = (old.values.filter { it.address !in near } + now).sortedBy { it.lastAt }.takeLast(MOST_TRAILS)
        return copy(trails = all, listenedAt = at, listenedIn = spot) to now.filter { it.follows }.map { follows(it, near.getValue(it.address)) }
    }

    // --- The Wi-Fi that the phone joined

    fun joins(name: String, lock: Lock, twin: Boolean): Pair<Memory, List<Finding>> {
        val id = scramble("name $name")
        val remembered = copy(joined = Joined(name, lock), secured = if (lock == Lock.GOOD) (secured - id + id).toList().takeLast(200).toSet() else secured)
        val finding = when (lock) {
            // Said when the phone joined it. Staying there is nothing new, but a second network with the same name is.
            joined?.takeIf { it.name == name }?.lock.takeUnless { twin } -> null
            Lock.OPEN -> if (twin || id in secured) imitated(name, twin) else open(name)
            Lock.WEAK -> weak(name)
            else -> null
        }
        return remembered to listOfNotNull(finding)
    }

    fun toJson(): JSONObject = JSONObject().put("salt", salt).put("secured", JSONArray(secured.toList())).put("listenedAt", listenedAt).put("listenedIn", listenedIn).put("here", here)
        .put("joined", joined?.let { JSONObject().put("name", it.name).put("lock", it.lock.name) })
        .put("spots", JSONArray(spots.map { JSONObject().put("at", it.at).put("marks", JSONArray(it.marks.toList())) }))
        .put("trails", JSONArray(trails.map { JSONObject().put("address", it.address).put("name", it.name).put("from", it.firstAt).put("to", it.lastAt).put("spots", JSONArray(it.spots.toList())) }))
        .put(
            "homes",
            JSONArray(
                homes.map { h ->
                    JSONObject().put("name", h.name).put("since", h.since).put("doors", JSONObject(h.doors)).put(
                        "devices",
                        JSONArray(h.devices.map { JSONObject().put("mac", it.mac).put("ip", it.ip).put("name", it.name).put("kind", it.kind.name).put("from", it.firstAt).put("to", it.lastAt) }),
                    )
                },
            ),
        )

    companion object {
        const val DAY_MS = 86_400_000L
        const val LEARN_MS = DAY_MS
        private const val FORGET_MS = 180 * DAY_MS
        const val PLACES = 3
        const val WITH_YOU_MS = 30 * 60_000L
        private const val LISTEN_AGAIN_MS = 55 * 60_000L
        private const val FEWEST_MARKS = 3
        private const val SAME_PLACE = 0.2f
        private const val MOST_DEVICES = 300
        private const val MOST_SPOTS = 60
        private const val MOST_TRAILS = 100

        private fun <T> JSONArray.all(read: JSONArray.(Int) -> T) = List(length()) { read(it) }

        fun of(json: JSONObject) = Memory(
            json.getJSONArray("homes").all { i ->
                getJSONObject(i).run {
                    HomeBook(
                        getString("name"), getLong("since"), getJSONObject("doors").let { d -> d.keys().asSequence().associateWith(d::getString) },
                        getJSONArray("devices").all { d -> getJSONObject(d).run { Known(getString("mac"), getString("ip"), getString("name"), Kind.valueOf(getString("kind")), getLong("from"), getLong("to")) } },
                    )
                }
            },
            json.getJSONArray("spots").all { i -> getJSONObject(i).run { Spot(getLong("at"), getJSONArray("marks").all { m -> getString(m) }.toSet()) } },
            json.getJSONArray("trails").all { i -> getJSONObject(i).run { Trail(getString("address"), getString("name"), getLong("from"), getLong("to"), getJSONArray("spots").all { s -> getLong(s) }.toSet()) } },
            json.getJSONArray("secured").all { i -> getString(i) }.toSet(),
            json.optJSONObject("joined")?.run { Joined(getString("name"), Lock.valueOf(getString("lock"))) },
            if (json.has("here")) json.getLong("here") else null, json.getLong("listenedAt"),
            if (json.has("listenedIn")) json.getLong("listenedIn") else null, json.getString("salt"),
        )
    }
}

// --- What it says ------------------------------------------------------------------------------

private fun newDevice(home: String, device: Known, thing: Thing?) = Finding(
    "wifi.new_device", Level.UNUSUAL, false, "New on your Wi-Fi: ${device.name.ifEmpty { "a device that gives no name" }}",
    "This phone has not met it on \"$home\" before. It can be a visitor, or something new of yours. " +
        (if (madeUp(device.mac)) "Its hardware address is made up, as phones do. A phone you know can look new after it forgot this Wi-Fi. " else "") +
        "With a Wi-Fi repeater, a known device can look new as well.",
    "Ask at home whose it is. If nobody knows it, change the Wi-Fi password in your router. Everybody then has to enter the new one.",
    listOfNotNull(
        "Wi-Fi" to home, "Kind" to (thing?.label ?: "It told nothing about itself"), "Address" to device.ip, "Hardware address" to device.mac,
        thing?.why?.filterNot { it.startsWith("Address ") }?.ifEmpty { null }?.let { "It answered" to it.joinToString("; ") },
        thing?.warning?.let { "Also" to it },
    ),
    listOf(home, device.mac),
)

private fun routerChanged(home: String, old: String, router: Neighbour) = Finding(
    "wifi.router_changed", Level.SUSPICIOUS, true, "Another device answers as the router of \"$home\"",
    "The transmitter is the one you know, but the router's hardware address changed. A device on your Wi-Fi that wants to read along looks like this. So does a new router behind the same transmitter.",
    "If you did not change your router, use mobile data for anything important, restart the router, and see whether this comes back.",
    listOf("Wi-Fi" to home, "Router's address" to router.ip, "Hardware address before" to old, "Hardware address now" to router.mac), listOf(home, old, router.mac),
)

/** The screen reads it back, to search for the tag. */
const val TAG_ADDRESS = "Bluetooth address"

private fun follows(trail: Trail, tag: Thing): Finding {
    val minutes = (trail.lastAt - trail.firstAt) / 60_000
    return Finding(
        "tag.follows", Level.SUSPICIOUS, true, "A tracking tag seems to move with you: ${trail.name}",
        "It was near this phone in ${trail.spots.size} different places within ${if (minutes < 120) "$minutes minutes" else "${minutes / 60} hours"}. " +
            "It can belong to somebody who travels with you, or to something you borrowed. It can also be hidden on you to follow you.",
        "Choose Find it and search your bag, clothes and car. If it is not yours and you feel threatened, photograph it and go to the police before you switch it off.",
        listOf("Tag" to trail.name, TAG_ADDRESS to trail.address, "Different places" to trail.spots.size.toString(), "How it was recognised" to tag.why.firstOrNull().orEmpty()),
        listOf(trail.address),
    )
}

private fun open(name: String) = Finding(
    "wifi.open", Level.UNUSUAL, false, "You joined a Wi-Fi without a password: $name",
    "Anyone nearby can listen in on it, or offer a Wi-Fi with the same name. Most apps and websites encrypt what they send, but others still see which ones you use.",
    "For banking and other important things, use mobile data here. If this Wi-Fi is yours, set a password with WPA2 or WPA3 in the router.",
    listOf("Wi-Fi" to name, "Protection" to Lock.OPEN.text), listOf(name),
)

private fun weak(name: String) = Finding(
    "wifi.weak", Level.UNUSUAL, false, "You joined a Wi-Fi with outdated protection: $name",
    "Its protection, WEP or the first WPA, can be broken by somebody nearby, who can then read along.",
    "If it is yours, switch the router to WPA2 or WPA3. Otherwise use mobile data for anything important.",
    listOf("Wi-Fi" to name, "Protection" to Lock.WEAK.text), listOf(name),
)

private fun imitated(name: String, twin: Boolean) = Finding(
    "wifi.imitation", Level.SUSPICIOUS, true, "This Wi-Fi may be a copy: $name",
    "You are on a network called \"$name\" without a password, " +
        (if (twin) "while another one with the same name has a password." else "although it had a password when you used it before.") +
        " An attacker can set up an open copy, so that phones join it and pass their traffic through it. A changed router setting looks the same.",
    "Turn Wi-Fi off now, and forget this network in the Wi-Fi settings unless you know why it is open.",
    listOf("Wi-Fi" to name, "Protection" to Lock.OPEN.text), listOf(name),
)

// --- Keeping it --------------------------------------------------------------------------------

/** How the last look went. [missing] says what could not be watched, because silence must not look like safety. */
data class LookInfo(val at: Long, val missing: List<String>)

class LookoutState(context: Context) {
    private val prefs = context.getSharedPreferences("lookout", Context.MODE_PRIVATE)

    /** Off until the owner turns it on. */
    var on: Boolean
        get() = prefs.getBoolean("on", false)
        set(value) = prefs.edit().putBoolean("on", value).apply()

    val memory: Memory get() = prefs.getString("memory", null)?.let { Memory.of(JSONObject(it)) } ?: Memory()

    /** The screen and the background work can both change it. */
    fun change(block: (Memory) -> Pair<Memory, List<Finding>>): List<Finding> = synchronized(LOCK) {
        val (after, findings) = block(memory)
        prefs.edit().putString("memory", after.toJson().toString()).apply()
        findings
    }

    fun forget(home: String) { change { it.forget(home) to emptyList() } }

    var last: LookInfo?
        get() = prefs.getString("last", null)?.let(::JSONObject)?.run { LookInfo(getLong("at"), getJSONArray("missing").let { m -> List(m.length()) { m.getString(it) } }) }
        set(value) = prefs.edit().putString("last", value?.let { JSONObject().put("at", it.at).put("missing", JSONArray(it.missing)).toString() }).apply()

    /** Turning it off also deletes what it noted. */
    fun clear() = synchronized(LOCK) { prefs.edit().clear().apply() }

    private companion object {
        val LOCK = Any()
    }
}
