package app.sentinelx.agent

import java.util.UUID

/**
 * What the surroundings scan understands. Everything here is worked out from what devices announce by themselves, and names
 * come from strangers: a camera can call itself a lamp. So each result keeps its reasons, and only a device's own claim is stated as one.
 */
enum class Kind(val text: String) {
    CAMERA("Camera"), TRACKER("Tracking tag"), NETWORK("Wi-Fi network"), ROUTER("Router"), COMPUTER("Computer"), PHONE("Phone or tablet"),
    SCREEN("TV or streaming device"), SOUND("Speaker or headphones"), WEARABLE("Watch or wearable"), PRINTER("Printer"), OTHER("Device"),
}

enum class Via { HOME, BLUETOOTH, WIFI }

data class Thing(
    val id: String,
    val via: Via,
    val kind: Kind,
    val name: String,
    /** False when the name is only our description, because the device gave none. */
    val named: Boolean,
    /** Strength in dBm. Devices on the home network give none. */
    val signal: Int? = null,
    val why: List<String> = emptyList(),
    /** True when the device itself says what it is, false when we conclude it. */
    val says: Boolean = false,
    val warning: String? = null,
    /** This phone's own network, its router or its owner's laptop. */
    val own: Boolean = false,
) {
    /** Only what could be hidden near the owner can be searched for by its signal, not any passer-by's phone. */
    val findable get() = via == Via.BLUETOOTH && (kind == Kind.TRACKER || kind == Kind.CAMERA)
    val label get() = when {
        kind == Kind.CAMERA && !says -> "Possible camera"
        kind == Kind.TRACKER && !says -> "Possible tracking tag"
        else -> kind.text
    }
}

/** Names from the air can hold anything, such as line breaks or characters that turn the text around. */
fun clean(raw: String?): String? = raw.orEmpty().replace(Regex("\\s+"), " ").filterNot { it.isISOControl() || Character.getType(it) == Character.FORMAT.toInt() || it == '\uFFFD' }
    .trim().take(48).ifEmpty { null }

fun strength(dbm: Int) = when {
    dbm >= -55 -> "Very strong signal"
    dbm >= -67 -> "Strong signal"
    dbm >= -80 -> "Medium signal"
    else -> "Weak signal"
}

/** 0 for a device touching the phone, 1 for one that is barely heard. */
fun distance(dbm: Int) = ((-dbm - 38) / 60f).coerceIn(0f, 1f)

// --- Cameras ---------------------------------------------------------------------------------

/** Makers known mainly for cameras, by the first half of the radio's address. From the public IEEE list. Only a part of them. */
private val CAMERA_MAKERS = mapOf(
    "Hikvision" to "08a189 1012fb 1868cb 240f9b 2428fd 24b105 2857be 2ca59c 40acbf 4419b6 4447cc 44a642 4cbd8f 4cf5dc 54c415 5803fb 5850ed 64db8b 686dbc 849a40 8ce748 94e1ac 988b0a 98df82 a41437 acb92f accb51 b4a382 bc9b5e bcad28 bcbac2 c0517e c056e3 c42f90 d4e853 ecc89c f84dfc",
    "Dahua" to "08eded 14a78b 24526a 38af29 3ce36b 3cef8c 4c11bf 5cf51a 6c1c71 74c929 8ce9b4 9002a9 9c1463 a0bd1d b44c3b bc325f c0395a e0508b e4246c f4b1c2 fc5f49 fcb69d",
    "EZVIZ" to "588fcf 64f2fb 78a6a0 ec97e0",
    "Uniview" to "48ea63 6cf17e",
    "Axis" to "00408c accc8e b8a44f",
    "Reolink" to "ec71db",
    "Arlo" to "a41162 fc9c98",
    "Amcrest" to "9c8ecd",
    "Wyze" to "2caa8e 7c78b2 d03f27",
    "GoPro" to "044169 2474f7 d43260 d4d919 d89685 f4dd9e",
    "Ring" to "343ea4 54e019 9c7613",
    "Vivotek" to "0002d1",
    "Mobotix" to "0003c5",
    "GeoVision" to "0013e2",
    "Lorex" to "001f54",
    "Swann" to "bc51fe",
    "Tiandy" to "3cda6d",
    "Jovision" to "ac9572 e06290",
    "Verkada" to "e0a700",
    "Xiaoyi" to "5870c6",
    "Hanwha" to "e43022",
    "Blink" to "74ab93",
).flatMap { (maker, codes) -> codes.split(" ").map { it to maker } }.toMap()

fun cameraMaker(bssid: String?) = bssid?.replace(":", "")?.lowercase()?.take(6)?.let(CAMERA_MAKERS::get)

/** Names that cameras give their own Wi-Fi or Bluetooth while they are set up. Whole words only, so that "Camille" is not a camera. */
private val CAMERA_NAMES = Regex(
    "(?i)(^|[^a-z])(ip ?-?cam(era)?|cam(era)?s?|webcam|dash ?cam|cctv|nvr|dvr|ipc|hikvision|dahua|ezviz|reolink|imou|v380|icsee|xmeye|" +
        "wyzecam|foscam|amcrest|gopro|insta360|doorbell|babycam|baby monitor)([^a-z]|$)|^MV\\d{6,}$",
)

fun cameraName(name: String?) = name?.let { CAMERA_NAMES.containsMatchIn(it) } == true

// --- Wi-Fi networks --------------------------------------------------------------------------

data class Beacon(val ssid: String?, val bssid: String, val security: String, val signal: Int, val mhz: Int)

enum class Lock(val text: String) { OPEN("No password"), WEAK("Outdated protection"), PRIVATE("Encrypted, no password needed"), GOOD("Password protected") }

fun lock(security: String): Lock = when {
    "WEP" in security -> Lock.WEAK
    listOf("WPA2", "WPA3", "RSN", "SAE", "EAP_SUITE_B").any { it in security } -> Lock.GOOD
    "WPA" in security -> Lock.WEAK
    "OWE_TRANSITION" in security -> Lock.OPEN
    "OWE" in security -> Lock.PRIVATE
    else -> Lock.OPEN
}

private fun band(mhz: Int) = if (mhz < 3000) "2.4 GHz" else if (mhz < 5925) "5 GHz" else "6 GHz"

/** One entry for each name and protection, because a house often has several transmitters with the same name. */
fun networks(beacons: List<Beacon>, connected: String?): List<Thing> {
    val locks = beacons.filter { clean(it.ssid) != null }.groupBy({ clean(it.ssid) }, { lock(it.security) })
    return beacons.groupBy { clean(it.ssid)?.let { name -> name to lock(it.security) } ?: it.bssid }.map { (_, same) ->
        val best = same.maxBy { it.signal }
        val name = clean(best.ssid)
        val lock = lock(best.security)
        val maker = same.firstNotNullOfOrNull { cameraMaker(it.bssid) }
        val camera = cameraName(name) || maker != null
        val twin = name != null && lock == Lock.OPEN && locks[name].orEmpty().any { it == Lock.GOOD || it == Lock.WEAK }
        Thing(
            "wifi:${best.bssid}", Via.WIFI, if (camera) Kind.CAMERA else Kind.NETWORK, name ?: "Hidden network", name != null, best.signal,
            listOfNotNull(
                maker?.let { "The transmitter was made by $it, a maker of cameras" },
                if (cameraName(name)) "Its Wi-Fi name looks like one that cameras use" else null,
                lock.text, same.map { band(it.mhz) }.distinct().sorted().joinToString(" and "),
                if (same.size > 1) "${same.size} transmitters with this name" else null,
            ),
            warning = when {
                twin -> "Another network has the same name and a password. An open copy can be a trap, so do not join this one unless you know it."
                lock == Lock.OPEN && !camera -> "Anyone nearby can join and may read traffic that is not encrypted."
                lock == Lock.WEAK -> "This protection can be broken. If it is yours, switch the router to WPA2 or WPA3."
                else -> null
            },
            own = same.any { it.bssid == connected },
        )
    }
}

// --- Bluetooth -------------------------------------------------------------------------------

/** What one Bluetooth device announced. [major] is the class that it gives itself in ordinary, not low energy, Bluetooth. */
data class Advert(
    val address: String, val signal: Int, val name: String? = null, val makers: Map<Int, ByteArray> = emptyMap(),
    val services: Set<Int> = emptySet(), val data: Map<Int, ByteArray> = emptyMap(), val major: Int? = null, val type: Int? = null,
) {
    /** The newest signal, and everything heard so far, because a device spreads its facts over several messages. */
    fun after(old: Advert?) = if (old == null) this else copy(
        signal = (old.signal * 2 + signal) / 3, name = name ?: old.name, makers = old.makers + makers, services = old.services + services,
        data = old.data + data, major = major ?: old.major, type = type ?: old.type,
    )
}

private const val APPLE = 0x004C

/** The short number of a standard service, or null for one that a maker made up. */
fun short(uuid: UUID): Int? =
    if (uuid.leastSignificantBits == -0x7fffff7fa064cb05L && uuid.mostSignificantBits and 0xffffffffL == 0x1000L) (uuid.mostSignificantBits ushr 32).toInt() else null

private class Tag(val name: String, val why: String, val says: Boolean, val away: Boolean?)

private fun tag(a: Advert): Tag? {
    // The common format of Apple and Google for tags: network, then a bit that says whether the owner is near.
    a.data[0xFCB2]?.takeIf { it.size >= 2 }?.let { return Tag("Tracking tag", "It announces itself in the common format for tracking tags", true, it[1].toInt() and 1 == 0) }
    // Apple's own format. Only a device that is away from its owner sends the long form. Two bits say what kind it is.
    a.makers[APPLE]?.takeIf { it.size >= 3 && it[0].toInt() == 0x12 && it[1].toInt() == 0x19 }?.let {
        val kind = it[2].toInt() shr 4 and 3
        if (kind == 1) return Tag("AirTag", "It sends Apple's signal of an AirTag away from its owner", false, true)
        if (kind == 2) return Tag("Find My tag", "It sends Apple's signal of a tag away from its owner", false, true)
    }
    val known = a.services + a.data.keys
    if (0xFD5A in known) return Tag("Samsung SmartTag", "It uses the Bluetooth service of Samsung's SmartTag", false, null)
    if (0xFEED in known || 0xFEEC in known) return Tag("Tile tag", "It uses the Bluetooth service of Tile", false, null)
    a.data[0xFEAA]?.firstOrNull()?.toInt()?.let { if (it == 0x40 || it == 0x41) return Tag("Google Find Hub tag", "It sends the signal of Google's Find Hub network", false, null) }
    return null
}

private val MAKERS = mapOf(
    APPLE to "Apple", 0x0006 to "Microsoft", 0x0075 to "Samsung", 0x00E0 to "Google", 0x038F to "Xiaomi", 0x027D to "Huawei",
    0x0087 to "Garmin", 0x009E to "Bose", 0x012D to "Sony", 0x0157 to "Zepp (Amazfit)",
)

fun bluetooth(a: Advert, paired: Boolean = false): Thing {
    val tag = tag(a)
    val name = clean(a.name)
    val maker = a.makers.keys.firstNotNullOfOrNull(MAKERS::get)
    // From Bluetooth's list of device classes: 0x0430 and 0x0434 are video cameras, the 0x20 of an imaging device means that it can take pictures.
    val camera = a.type == 0x0430 || a.type == 0x0434 || a.major == 0x0600 && (a.type ?: 0) and 0x20 != 0
    val apple = a.makers[APPLE]?.firstOrNull()?.toInt()
    val kind = when {
        tag != null -> Kind.TRACKER
        camera || cameraName(name) -> Kind.CAMERA
        a.major == 0x0100 -> Kind.COMPUTER
        a.major == 0x0200 -> Kind.PHONE
        a.type == 0x043C || a.type == 0x0438 -> Kind.SCREEN
        a.major == 0x0400 || apple == 0x07 || 0x110B in a.services || 0x184E in a.services -> Kind.SOUND
        a.major == 0x0700 || 0x180D in a.services -> Kind.WEARABLE
        a.major == 0x0600 && (a.type ?: 0) and 0x80 != 0 -> Kind.PRINTER
        else -> Kind.OTHER
    }
    return Thing(
        "bt:${a.address}", Via.BLUETOOTH, kind, tag?.name ?: name ?: maker?.let { "$it device" } ?: "Unnamed device", tag != null || name != null, a.signal,
        listOfNotNull(
            tag?.why,
            if (tag?.away == true) "It says that its owner is not near" else if (tag?.away == false) "It says that its owner is near" else null,
            if (kind == Kind.CAMERA) if (camera) "It describes itself as a camera" else "Its Bluetooth name looks like one that cameras use" else null,
            maker?.let { "Its signal carries the maker number of $it" },
            if (paired) "Paired with this phone" else null,
        ),
        says = tag?.says ?: if (kind == Kind.CAMERA) camera else a.major != null,
        warning = when {
            tag == null || paired -> null
            tag.away == false -> null
            else -> "It may simply belong to somebody near you. If it is still there after you have moved to another place, look for it in your bag, clothes or car."
        },
        own = paired,
    )
}

// --- Devices on the home network ---------------------------------------------------------------

/** What one device on the owner's own network answered. */
data class Host(
    val ip: String, val open: Set<Int> = emptySet(), val names: Set<String> = emptySet(), val services: Set<String> = emptySet(),
    val model: String? = null, val streams: Boolean = false, val onvif: Boolean = false, val gateway: Boolean = false, val laptop: Boolean = false,
) {
    operator fun plus(o: Host) = Host(
        ip, open + o.open, names + o.names, services + o.services, model ?: o.model, streams || o.streams, onvif || o.onvif, gateway || o.gateway, laptop || o.laptop,
    )
}

/** The doors that are tried. Each one tells what kind of device it is, or that it is open to attack. */
val PORTS = linkedMapOf(
    554 to "camera video (RTSP)", 8554 to "camera video (RTSP)", 37777 to "Dahua recorders and cameras", 34567 to "XMEye recorders and cameras",
    80 to "a web page", 443 to "a web page", 9100 to "printing", 8009 to "Google Cast", 445 to "Windows file sharing", 62078 to "iPhone or iPad sync",
    23 to "Telnet", 5555 to "Android debugging",
)

fun home(h: Host): Thing {
    fun has(vararg types: String) = types.any { it in h.services }
    val text = (h.names + listOfNotNull(h.model)).mapNotNull(::clean)
    val video = h.streams || has("_rtsp", "_axis-video")
    val recorder = 37777 in h.open || 34567 in h.open
    val kind = when {
        h.gateway -> Kind.ROUTER
        h.laptop -> Kind.COMPUTER
        h.onvif || video || recorder || text.any(::cameraName) -> Kind.CAMERA
        has("_ipp", "_printer", "_pdl-datastream") || 9100 in h.open -> Kind.PRINTER
        has("_googlecast", "_androidtvremote2", "_amzn-wplay", "_airplay") || 8009 in h.open || text.any { Regex("(?i)\\btv\\b").containsMatchIn(it) } -> Kind.SCREEN
        has("_raop", "_spotify-connect", "_sonos") -> Kind.SOUND
        62078 in h.open -> Kind.PHONE
        445 in h.open || has("_smb", "_workstation") -> Kind.COMPUTER
        else -> Kind.OTHER
    }
    val name = text.firstOrNull()
    return Thing(
        "home:${h.ip}", Via.HOME, kind, if (h.laptop) "Your laptop" else name ?: if (h.gateway) "Your router" else "Device ${h.ip.substringAfterLast('.')}", h.laptop || h.gateway || name != null, null,
        listOfNotNull(
            "Address ${h.ip}",
            if (h.onvif) "It answered the search for network cameras (ONVIF)" else null,
            if (h.streams) "It answered as a server for live video (RTSP). This phone did not open the video" else null,
            clean(h.model)?.takeIf { it != name }?.let { "It calls itself $it" },
            h.open.filterNot { h.streams && it in RTSP }.sorted().mapNotNull(PORTS::get).distinct().ifEmpty { null }?.let { "Open for: ${it.joinToString()}" },
        ),
        says = h.onvif || kind != Kind.CAMERA,
        warning = when {
            23 in h.open -> "Telnet is open. It has no encryption, and attack programs look for it. Turn it off in the device's settings, or update or replace the device."
            5555 in h.open -> "Android debugging seems open to the network. Anyone on your Wi-Fi could control the device. Turn off USB or wireless debugging on it."
            else -> null
        },
        own = h.gateway || h.laptop,
    )
}

val RTSP = setOf(554, 8554)
