package app.sentinelx.agent

import java.io.ByteArrayOutputStream
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.ServerSocket
import java.util.concurrent.ConcurrentHashMap
import kotlin.concurrent.thread
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/** The questions to a network, with stand-ins for its devices on addresses of this computer. */
class LanTest {
    private fun ByteArrayOutputStream.name(vararg labels: String) = apply { labels.forEach { write(it.length); write(it.toByteArray()) }; write(0) }
    private fun ByteArrayOutputStream.short(n: Int) = apply { write(n shr 8); write(n and 255) }

    private fun packet(vararg records: Triple<List<String>, Int, ByteArray>) = ByteArrayOutputStream().apply {
        short(0); short(0x8400); short(0); short(records.size); short(0); short(0)
        records.forEach { (owner, type, data) -> name(*owner.toTypedArray()); short(type); short(1); short(0); short(60); short(data.size); write(data) }
    }.toByteArray()

    private val cast = listOf("_googlecast", "_tcp", "local")

    @Test
    fun readsNamesFromAnswers() {
        val pointer = Triple(cast, 12, ByteArrayOutputStream().name("Chromecast-1234", "_googlecast", "_tcp", "local").toByteArray())
        assertEquals(setOf("Chromecast-1234") to setOf("_googlecast"), dnsAnswer(packet(pointer)))
        val details = "id=1234".let { byteArrayOf(it.length.toByte()) + it.toByteArray() } + "fn=Living room TV".let { byteArrayOf(it.length.toByte()) + it.toByteArray() }
        assertEquals(setOf("Living room TV"), dnsAnswer(packet(pointer, Triple(listOf("Chromecast-1234") + cast, 16, details)))!!.first)
        assertNull("a question", dnsAnswer(dnsQuestion()))
        assertNull("something else", dnsAnswer(packet(Triple(listOf("x", "local"), 1, byteArrayOf(1, 2, 3, 4)))))
    }

    @Test
    fun survivesHostilePackets() {
        val loop = byteArrayOf(0, 0, 0x84.toByte(), 0, 0, 1, 0, 1, 0, 0, 0, 0, 0xc0.toByte(), 12, 0, 12, 0, 1)
        assertNull(dnsAnswer(loop))
        val good = packet(Triple(cast, 12, ByteArrayOutputStream().name("A", "local").toByteArray()))
        good.indices.forEach { dnsAnswer(good.copyOf(it)) }
        val random = java.util.Random(7)
        repeat(20_000) { dnsAnswer(ByteArray(random.nextInt(120)).also { bytes -> random.nextBytes(bytes); if (bytes.size > 2) bytes[2] = 0x84.toByte() }) }
    }

    @Test
    fun acceptsADescriptionOnlyFromTheDeviceItself() {
        assertEquals("/d.xml", upnpAnswer("HTTP/1.1 200 OK\r\nLOCATION: http://192.168.1.9:8080/d.xml\r\n\r\n", "192.168.1.9")!!.path)
        listOf("http://192.168.1.10/d.xml", "http://example.com/", "file:///etc/hosts", "https://192.168.1.9/", "nonsense %%%").forEach { assertNull(it, upnpAnswer("Location: $it\r\n", "192.168.1.9")) }
        val tv = upnpDescription("<device><friendlyName>Den &amp; bar</friendlyName><manufacturer>Acme</manufacturer><modelName>X1</modelName></device>")!!
        assertEquals(setOf("Den & bar"), tv.names)
        assertEquals("Acme X1", tv.model)
        assertNull(upnpDescription("<html></html>"))
    }

    private val match = "<ProbeMatches><ProbeMatch><Types>dn:NetworkVideoTransmitter</Types><Scopes>onvif://www.onvif.org/name/Front%20door onvif://www.onvif.org/hardware/C200</Scopes></ProbeMatch></ProbeMatches>"

    @Test
    fun onlyCamerasCountAsCameras() {
        assertEquals(Host("", names = setOf("Front door"), model = "C200", onvif = true), onvifAnswer(match))
        assertNull(onvifAnswer(match.replace("NetworkVideoTransmitter", "PrintDeviceType")))
        assertNull(onvifAnswer(onvifQuestion()))
    }

    @Test
    fun knowsItsNeighbours() {
        val (home, cut) = neighbours("192.168.10.7", 24)
        assertEquals(253, home.size)
        assertFalse(cut || "192.168.10.7" in home)
        assertEquals("192.168.10.1" to "192.168.10.254", home.first() to home.last())
        val (large, smaller) = neighbours("10.1.2.3", 8)
        assertTrue(smaller && large.size == 253 && large.first() == "10.1.2.1")
        assertEquals(listOf("192.168.1.1"), neighbours("192.168.1.2", 30).first)
        listOf("8.8.8.8" to 24, "192.168.1.1" to 32, "fe80::1" to 64).forEach { (ip, prefix) -> assertTrue(neighbours(ip, prefix).first.isEmpty()) }
    }

    /** Answers one kind of question from an address of its own, as a device would. */
    private fun device(ip: String, answer: (String) -> ByteArray?) = DatagramSocket(0, InetAddress.getByName(ip)).also { socket ->
        thread(isDaemon = true) {
            val packet = DatagramPacket(ByteArray(2000), 2000)
            while (runCatching { socket.receive(packet) }.isSuccess) answer(String(packet.data, 0, packet.length))?.let { socket.send(DatagramPacket(it, it.size, packet.socketAddress)) }
        }
    }

    private fun server(ip: String, port: Int, asked: MutableList<String>, answer: String) = ServerSocket(port, 5, InetAddress.getByName(ip)).also { server ->
        thread(isDaemon = true) {
            while (true) {
                val socket = runCatching { server.accept() }.getOrNull() ?: break
                thread(isDaemon = true) {
                    runCatching {
                        socket.use {
                            val buffer = ByteArray(2000)
                            val count = it.getInputStream().read(buffer)
                            if (count > 0) { asked += String(buffer, 0, count); it.getOutputStream().write(answer.toByteArray()) }
                        }
                    }
                }
            }
        }
    }

    @Test
    fun findsACameraAndATv() {
        val asked = java.util.Collections.synchronizedList(mutableListOf<String>())
        val camera = server("127.0.0.2", 8554, asked, "RTSP/1.0 200 OK\r\nCSeq: 1\r\nPublic: DESCRIBE\r\n\r\n")
        val web = server("127.0.0.3", 0, mutableListOf(), "HTTP/1.0 200 OK\r\n\r\n<friendlyName>Den TV</friendlyName><modelName>X1</modelName>")
        val onvif = device("127.0.0.2") { if ("Probe" in it) match.toByteArray() else null }
        val tv = device("127.0.0.3") { if ("M-SEARCH" in it) "HTTP/1.1 200 OK\r\nLOCATION: http://127.0.0.3:${web.localPort}/d.xml\r\n\r\n".toByteArray() else null }
        val speaker = device("127.0.0.9") { packet(Triple(cast, 12, ByteArrayOutputStream().name("Outside", "local").toByteArray())) }
        try {
            val hosts = ConcurrentHashMap<String, Host>()
            val lan = Lan(names = speaker.localSocketAddress as InetSocketAddress, upnp = tv.localSocketAddress as InetSocketAddress, cameras = onvif.localSocketAddress as InetSocketAddress)
            runBlocking(Dispatchers.IO) { lan.look(listOf("127.0.0.2", "127.0.0.3")) { new -> hosts.merge(new.ip, new) { a, b -> a + b } } }
            val found = home(hosts.getValue("127.0.0.2"))
            assertEquals("Front door", found.name)
            assertEquals("Camera", found.label)
            assertTrue(hosts.getValue("127.0.0.2").streams)
            assertEquals("Den TV", home(hosts.getValue("127.0.0.3")).name)
            assertFalse("not on the network that was asked for", hosts.containsKey("127.0.0.9"))
            // It greeted the camera and asked for nothing else: no picture, no password.
            assertTrue(asked.isNotEmpty() && asked.all { it.startsWith("OPTIONS ") && "Authorization" !in it })
        } finally {
            listOf(camera, web).forEach { it.close() }
            listOf(onvif, tv, speaker).forEach { it.close() }
        }
    }
}
