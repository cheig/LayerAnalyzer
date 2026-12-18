package com.example.layanalyzer.capture.tls

import com.example.layanalyzer.model.TlsConnectionEvent
import com.example.layanalyzer.model.TunFlowOwner
import java.net.InetAddress
import java.net.InetSocketAddress
import java.util.concurrent.ArrayBlockingQueue
import java.util.concurrent.ThreadPoolExecutor
import java.util.concurrent.TimeUnit

/** Local v2 metadata side channel. Never use a loopback SOCKS address as the TUN source. */
internal class TunFlowRegistry(private val lookup: (InetSocketAddress, InetSocketAddress) -> Pair<Int, String?>?) : AutoCloseable {
    private data class Tuple(val local: InetSocketAddress, val remote: InetSocketAddress)
    private class Flow(val id: Long, val seq: Int) { @Volatile var owner: TunFlowOwner? = null }
    private var next = 0L
    private val active = LinkedHashMap<Tuple, Flow>()
    private val hellos = LinkedHashMap<String, Flow?>()
    private val executor = ThreadPoolExecutor(1, 1, 5, TimeUnit.SECONDS, ArrayBlockingQueue(128),
        ThreadPoolExecutor.DiscardPolicy())

    @Synchronized
    fun observe(packet: ByteArray, size: Int) {
        if (size < 40 || size > packet.size) return
        fun u(i: Int) = packet[i].toInt() and 255
        fun word(i: Int) = u(i) * 256 + u(i + 1)
        val v6 = u(0) shr 4 == 6
        if (if (v6) u(6) != 6 else u(0) shr 4 != 4 || u(9) != 6 || word(6) and 0x3fff != 0) return
        val tcp = if (v6) 40 else (u(0) and 15) * 4
        if (tcp < 20 || tcp + 20 > size) return
        val flags = u(tcp + 13)
        val data = tcp + (u(tcp + 12) shr 4) * 4
        val hello = data >= tcp + 20 && data + 43 <= size && u(data) == 22 && u(data + 5) == 1
        if (!hello && flags and 7 == 0) return
        fun endpoint(offset: Int, port: Int) = InetSocketAddress(InetAddress.getByAddress(
            packet.copyOfRange(offset, offset + if (v6) 16 else 4)), port)
        val tuple = Tuple(endpoint(if (v6) 8 else 12, word(tcp)), endpoint(if (v6) 24 else 16, word(tcp + 2)))
        if (flags and 5 != 0) { active.remove(tuple); return }
        if (flags and 18 == 2) {
            val seq = (word(tcp + 4) shl 16) or word(tcp + 6)
            if (active[tuple]?.seq != seq) {
                val flow = Flow(++next, seq)
                active[tuple] = flow
                if (active.size > 2048) active.remove(active.keys.first())
                executor.execute {
                    val result = runCatching { lookup(tuple.local, tuple.remote) }.getOrNull() ?: return@execute
                    synchronized(this) {
                        if (active[tuple] === flow && result.first >= 0) flow.owner = TunFlowOwner(flow.id,
                            tuple.local.address.hostAddress.orEmpty(), tuple.local.port, result.first, result.second)
                    }
                }
            }
        }
        if (hello) {
            val random = java.math.BigInteger(1, packet.copyOfRange(data + 11, data + 43)).toString(16).padStart(64, '0')
            val key = "$random/" + tuple.remote.address.hostAddress + "/" + tuple.remote.port
            val flow = active[tuple]
            hellos[key] = if (key in hellos && hellos[key] !== flow) null else flow
            if (hellos.size > 2048) hellos.remove(hellos.keys.first())
        }
    }

    @Synchronized
    fun owner(event: TlsConnectionEvent): TunFlowOwner? {
        val random = event.downstreamClientRandom?.lowercase() ?: return null
        return hellos["$random/" + event.destinationIp + "/" + event.destinationPort]?.owner
    }

    override fun close() { executor.shutdownNow() }
}
