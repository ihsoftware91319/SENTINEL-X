package app.sentinelx.agent

import java.io.IOException
import java.net.Inet4Address
import java.net.InetSocketAddress
import java.net.NetworkInterface
import java.net.Socket
import java.util.concurrent.Callable
import java.util.concurrent.ExecutorCompletionService
import java.util.concurrent.Executors

/*
 * The laptop gets its address from the router, which can give it another one at any time. The phone then looks for it: it tries one
 * door of each address on the Wi-Fi, and accepts only the certificate that the owner confirmed when enrolling.
 */

private const val SEARCH_AGAIN_MS = 3_600_000L
private val WIFI = Regex("(wlan|swlan|ap|softap|wifi)[0-9_]*")

/** The addresses near this phone on its Wi-Fi, also on one that it opens itself as a hotspot. Mobile data is left out. */
fun wifiNeighbours(): List<String> = try {
    NetworkInterface.getNetworkInterfaces()?.toList().orEmpty().filter { it.isUp && WIFI.matches(it.name) }.flatMap { it.interfaceAddresses }
        .filter { it.address is Inet4Address }.flatMap { neighbours(it.address.hostAddress.orEmpty(), it.networkPrefixLength.toInt()).first }.distinct()
} catch (_: IOException) {
    emptyList()
}

/**
 * Whether to search without being asked. Only where the laptop was last reached, judged by its old address, because elsewhere the
 * devices are other people's. In the background at most once an hour, since the laptop may simply be off.
 */
fun maySearch(lastHost: String?, near: List<String>, eager: Boolean, searchedAt: Long, now: Long): Boolean =
    lastHost in near && (eager || now - searchedAt !in 0 until SEARCH_AGAIN_MS)

/** The address where the laptop answers now, or null. Everyone else sees a connection that closes without a word from the owner's data. */
fun findComputer(addresses: List<String>, port: Int, pin: String): String? {
    if (addresses.isEmpty()) return null
    val pool = Executors.newFixedThreadPool(64)
    try {
        val answers = ExecutorCompletionService<String?>(pool)
        addresses.forEach { ip -> answers.submit(Callable { "https://$ip:$port".takeIf { opens(ip, port) && isComputer(it, pin) } }) }
        repeat(addresses.size) { answers.take().get()?.let { return it } }
        return null
    } finally {
        pool.shutdownNow()
    }
}

private fun opens(ip: String, port: Int): Boolean = try {
    Socket().use { it.connect(InetSocketAddress(ip, port), 1_200); true }
} catch (_: IOException) {
    false
}
