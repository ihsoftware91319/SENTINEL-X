package app.sentinelx.agent

import java.io.ByteArrayOutputStream
import java.io.IOException
import java.net.ConnectException
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.NetworkInterface
import java.net.Socket
import java.net.SocketTimeoutException
import java.net.URI
import java.util.UUID
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.launch

/**
 * Asks the devices of one network who they are. It runs only on a network that the owner confirmed as theirs.
 * It asks the questions that phones and TVs ask all the time, and looks which of a few doors are open. It never signs in, guesses a
 * password or opens a video.
 */
class Lan(
    private val tieTcp: (Socket) -> Unit = {}, private val tieUdp: (DatagramSocket) -> Unit = {}, private val card: NetworkInterface? = null,
    private val names: InetSocketAddress = group("224.0.0.251", 5353), private val upnp: InetSocketAddress = group("239.255.255.250", 1900),
    private val cameras: InetSocketAddress = group("239.255.255.250", 3702),
) {
    /** Reports the same address several times, each time with something new. */
    suspend fun look(addresses: List<String>, found: (Host) -> Unit) = coroutineScope {
        val inside = addresses.toSet()
        // Answers from outside the network are not about the owner's devices.
        fun heard(host: Host) { if (host.ip in inside) found(host) }
        launch(Dispatchers.IO) { ask(names, dnsQuestion(), 2) { packet, ip -> dnsAnswer(packet)?.let { heard(Host(ip, names = it.first, services = it.second)) } } }
        launch(Dispatchers.IO) { ask(cameras, onvifQuestion().toByteArray(), 2) { packet, ip -> onvifAnswer(String(packet))?.let { heard(it.copy(ip = ip)) } } }
        launch(Dispatchers.IO) {
            val described = mutableSetOf<String>()
            ask(upnp, UPNP.toByteArray(), 2) { packet, ip ->
                val where = upnpAnswer(String(packet), ip) ?: return@ask
                if (ip in inside && described.size < 200 && described.add(where.toString())) launch(Dispatchers.IO) { describe(where)?.let { heard(it.copy(ip = ip)) } }
            }
        }
        val few = Dispatchers.IO.limitedParallelism(48)
        addresses.forEach { ip -> launch(few) { knock(ip)?.let { open -> found(Host(ip, open)); visit(ip, open, found) } } }
    }

    /** The first open doors, an empty set for a device that is there but closed, or null for nobody. */
    private fun knock(ip: String): Set<Int>? {
        val there = try {
            InetAddress.getByName(ip).isReachable(card, 0, 700)
        } catch (_: IOException) {
            false
        }
        // Many cameras ignore the usual "are you there", so their video doors are tried as well.
        val tried = RTSP.associateWith { door(ip, it, 500) }
        return if (there || tried.values.any { it != null }) tried.filterValues { it == true }.keys else null
    }

    private fun CoroutineScope.visit(ip: String, first: Set<Int>, found: (Host) -> Unit) {
        val open = first + (PORTS.keys - RTSP).filter { ensureActive(); door(ip, it, 500) == true }
        found(Host(ip, open, streams = first.any { speaksVideo(ip, it) }))
    }

    /** True for open, false for refused, null for silence. */
    private fun door(ip: String, port: Int, ms: Int): Boolean? = try {
        Socket().use { tieTcp(it); it.connect(InetSocketAddress(ip, port), ms); true }
    } catch (e: ConnectException) {
        if ("refused" in e.message.orEmpty().lowercase()) false else null
    } catch (_: IOException) {
        null
    }

    /** Asks which commands it knows. That is the greeting of the protocol, needs no password and shows no picture. */
    private fun speaksVideo(ip: String, port: Int): Boolean = try {
        exchange(ip, port, "OPTIONS rtsp://$ip:$port/ RTSP/1.0\r\nCSeq: 1\r\n\r\n", 16).startsWith("RTSP/")
    } catch (_: IOException) {
        false
    }

    private fun describe(where: URI): Host? = try {
        val path = where.rawPath.orEmpty().ifEmpty { "/" } + where.rawQuery?.let { "?$it" }.orEmpty()
        upnpDescription(exchange(where.host, if (where.port > 0) where.port else 80, "GET $path HTTP/1.0\r\nHost: ${where.host}\r\n\r\n", 65_536))
    } catch (_: IOException) {
        null
    }

    private fun exchange(ip: String, port: Int, question: String, most: Int): String = Socket().use { socket ->
        tieTcp(socket)
        socket.connect(InetSocketAddress(ip, port), 800)
        socket.soTimeout = 1_200
        socket.getOutputStream().write(question.toByteArray())
        val answer = ByteArrayOutputStream()
        val end = System.nanoTime() + 3_000_000_000
        val buffer = ByteArray(4096)
        try {
            while (answer.size() < most && System.nanoTime() < end) {
                val count = socket.getInputStream().read(buffer)
                if (count < 0) break
                answer.write(buffer, 0, count)
            }
        } catch (_: SocketTimeoutException) {
            // What arrived until now is enough.
        }
        answer.toString()
    }

    /** Sends one question to everybody who listens for it and collects the answers for a while. */
    private fun CoroutineScope.ask(to: InetSocketAddress, question: ByteArray, times: Int, answer: CoroutineScope.(ByteArray, String) -> Unit) = try {
        DatagramSocket().use { socket ->
            tieUdp(socket)
            socket.soTimeout = 250
            val buffer = ByteArray(9000)
            var left = 3_000
            repeat(times) {
                socket.send(DatagramPacket(question, question.size, to))
                val end = System.nanoTime() + 1_600_000_000
                while (System.nanoTime() < end && left > 0) {
                    ensureActive()
                    val packet = DatagramPacket(buffer, buffer.size)
                    try {
                        socket.receive(packet)
                    } catch (_: SocketTimeoutException) {
                        continue
                    }
                    left--
                    packet.address.hostAddress?.let { answer(buffer.copyOf(packet.length), it) }
                }
            }
        }
    } catch (_: IOException) {
        // This way of asking is blocked here. The others still run.
    }

    companion object {
        private fun group(ip: String, port: Int) = InetSocketAddress(InetAddress.getByName(ip), port)
    }
}

/** The neighbours of an address. A large network is cut to the 254 nearest, and the second value says so. */
fun neighbours(own: String, prefix: Int): Pair<List<String>, Boolean> {
    val bytes = InetAddress.getByName(own).address
    if (bytes.size != 4 || !InetAddress.getByAddress(bytes).isSiteLocalAddress || prefix !in 8..30) return emptyList<String>() to false
    val number = bytes.fold(0L) { sum, b -> sum shl 8 or (b.toLong() and 0xff) }
    val used = maxOf(prefix, 24)
    val size = 1L shl (32 - used)
    val start = number / size * size
    return (start + 1..start + size - 2).filter { it != number }.map { n -> listOf(24, 16, 8, 0).joinToString(".") { (n shr it and 0xff).toString() } } to (prefix < 24)
}

// --- Names (mDNS) ------------------------------------------------------------------------------

private val SERVICES = listOf(
    "_googlecast._tcp", "_airplay._tcp", "_raop._tcp", "_ipp._tcp", "_printer._tcp", "_pdl-datastream._tcp", "_spotify-connect._tcp", "_smb._tcp",
    "_workstation._tcp", "_rtsp._tcp", "_axis-video._tcp", "_androidtvremote2._tcp", "_amzn-wplay._tcp", "_sonos._tcp", "_hap._tcp",
)

/** Asks for each service. Sent from an ordinary port, so the answers come straight back to this phone. */
fun dnsQuestion(): ByteArray = ByteArrayOutputStream().apply {
    write(byteArrayOf(0, 1, 0, 0, 0, SERVICES.size.toByte(), 0, 0, 0, 0, 0, 0))
    SERVICES.forEach { service ->
        "$service.local".split(".").forEach { write(it.length); write(it.toByteArray()) }
        write(byteArrayOf(0, 0, 12, 0, 1))
    }
}.toByteArray()

/** The names and services in an answer, or null if it is not one. The packet comes from a stranger, so every step is checked. */
fun dnsAnswer(p: ByteArray): Pair<Set<String>, Set<String>>? = try {
    fun u8(i: Int) = p[i].toInt() and 0xff
    fun u16(i: Int) = u8(i) shl 8 or u8(i + 1)
    /** The labels of a name, and where the text goes on after it. */
    fun name(from: Int): Pair<List<String>, Int> {
        val labels = mutableListOf<String>()
        var at = from
        var after = -1
        var jumps = 0
        while (true) {
            val length = u8(at)
            if (length == 0) return labels to if (after < 0) at + 1 else after
            if (length >= 0xc0) {
                if (after < 0) after = at + 2
                // Two names that point at each other would never end.
                if (++jumps > 20) throw IllegalArgumentException()
                at = u16(at) and 0x3fff
            } else {
                labels += String(p, at + 1, length)
                at += length + 1
            }
        }
    }
    require(u8(2) and 0x80 != 0)
    var at = 12
    repeat(u16(4)) { at = name(at).second + 4 }
    val names = linkedSetOf<String>()
    val services = linkedSetOf<String>()
    repeat(minOf(u16(6) + u16(8) + u16(10), 200)) {
        val (owner, next) = name(at)
        val length = u16(next + 8)
        val service = owner.firstOrNull()?.takeIf { owner.getOrNull(1) == "_tcp" && "$it._tcp" in SERVICES }
        if (u16(next) == 12 && service != null) {
            services += service
            // AirPlay speakers put their address before the name: "A1B2C3@Kitchen".
            clean(name(next + 10).first.firstOrNull()?.substringAfter('@'))?.let(names::add)
        }
        // Google Cast devices have a number as their name, and the real one as "fn=" in the details.
        if (u16(next) == 16) {
            var i = next + 10
            while (i < next + 10 + length) {
                String(p, i + 1, u8(i)).takeIf { it.startsWith("fn=") }?.let { clean(it.drop(3))?.let { real -> names.clear(); names += real } }
                i += u8(i) + 1
            }
        }
        at = next + 10 + length
    }
    if (services.isEmpty()) null else names to services
} catch (_: IndexOutOfBoundsException) {
    null
} catch (_: IllegalArgumentException) {
    null
}

// --- TVs, routers and speakers (UPnP) ------------------------------------------------------------

private const val UPNP = "M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: \"ssdp:discover\"\r\nMX: 1\r\nST: upnp:rootdevice\r\n\r\n"

/** Where the device describes itself. Only on the device that answered, or a stranger could send this phone anywhere. */
fun upnpAnswer(text: String, from: String): URI? = try {
    text.lineSequence().firstOrNull { it.startsWith("location:", ignoreCase = true) }?.substringAfter(':')?.trim()?.let(URI::create)
        ?.takeIf { it.scheme.equals("http", ignoreCase = true) && it.host == from }
} catch (_: IllegalArgumentException) {
    null
}

fun upnpDescription(text: String): Host? {
    fun field(name: String) = clean(Regex("<$name>([^<]{1,200})</$name>").find(text)?.groupValues?.get(1)?.replace("&amp;", "&")?.replace("&apos;", "'")?.replace("&quot;", "\""))
    val model = listOfNotNull(field("manufacturer"), field("modelName")).distinct().joinToString(" ")
    val name = field("friendlyName")
    return if (name == null && model.isEmpty()) null else Host("", names = setOfNotNull(name), model = model.ifEmpty { null })
}

// --- Network cameras (ONVIF) ---------------------------------------------------------------------

/** The standard search for network cameras. */
fun onvifQuestion(): String =
    """<?xml version="1.0" encoding="UTF-8"?><e:Envelope xmlns:e="http://www.w3.org/2003/05/soap-envelope" xmlns:w="http://schemas.xmlsoap.org/ws/2004/08/addressing" """ +
        """xmlns:d="http://schemas.xmlsoap.org/ws/2005/04/discovery" xmlns:dn="http://www.onvif.org/ver10/network/wsdl"><e:Header><w:MessageID>uuid:${UUID.randomUUID()}</w:MessageID>""" +
        """<w:To>urn:schemas-xmlsoap-org:ws:2005:04:discovery</w:To><w:Action>http://schemas.xmlsoap.org/ws/2005/04/discovery/Probe</w:Action></e:Header>""" +
        """<e:Body><d:Probe><d:Types>dn:NetworkVideoTransmitter</d:Types></d:Probe></e:Body></e:Envelope>"""

/** Printers and Windows computers answer the same kind of search, so only an answer that names a camera counts. */
fun onvifAnswer(text: String): Host? {
    if ("NetworkVideoTransmitter" !in text || "ProbeMatch" !in text) return null
    fun scope(name: String) = Regex("onvif://www\\.onvif\\.org/$name/([^\\s<]{1,100})").find(text)?.groupValues?.get(1)?.let {
        try {
            clean(java.net.URLDecoder.decode(it, "UTF-8"))
        } catch (_: IllegalArgumentException) {
            clean(it)
        }
    }
    return Host("", names = setOfNotNull(scope("name")), model = scope("hardware"), onvif = true)
}
