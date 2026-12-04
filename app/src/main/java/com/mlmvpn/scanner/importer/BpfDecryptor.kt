package com.mlmvpn.scanner.importer

import org.json.JSONObject
import java.io.ByteArrayInputStream
import java.io.IOException
import java.util.zip.GZIPInputStream

// Port of Pantegnos bpf.go (AGPL-3.0). See NOTICE-Pantegnos.md.
//
// .bpf is the binary profile export the sing-box clients (SFA/SFI/SFM) write.
// It is NOT encrypted — it is a gzip-compressed binary container with uvarint
// length prefixes. Container layout:
//   byte 0      message type, always 0x03 (profile content)
//   byte 1      container version, 0 or 1
//   byte 2..    gzip stream of:
//                 uvarint  name length, then the UTF-8 name
//                 int32BE  profile type: 0 local, 1 iCloud, 2 remote
//                 uvarint  config length, then the sing-box JSON
//                 remote only: uvarint source length, then the subscription URL
//                 remote only: byte    auto-update flag
//                 remote only, v1+:    int32BE auto-update interval in minutes
//                 remote only: int64BE last-updated timestamp
object BpfDecryptor : ConfigDecryptor {
    override val name = "sing-box profile export (.bpf)"
    override val extension = ".bpf"
    override val schemes = listOf("bpf")

    private const val MSG_PROFILE_CONTENT = 0x03
    private const val VERSION_CURRENT = 1
    private const val TYPE_LOCAL = 0
    private const val TYPE_ICLOUD = 1
    private const val TYPE_REMOTE = 2
    private const val MAX_INFLATED = 4194304        // 4 MiB cap on decompressed size (4 << 20)
    private const val MAX_FIELD_LEN: Long = 1048576L // 1 MiB cap on any single length prefix (1 << 20)
    private const val MAX_UVARINT_BYTES = 10

    private data class BpfProfile(
        val version: Int,
        val name: String,
        val type: Int,
        val config: String,
        var remotePath: String = "",
        var autoUpdate: Boolean = false,
        var autoUpdateMinutes: Int = 0,
        var lastUpdated: Long = 0L,
    )

    // Walks the inflated container with bounds checks. Port of Go's bpfReader.
    private class BpfReader(private val b: ByteArray) {
        private var off = 0

        fun take(n: Int): ByteArray {
            if (n < 0 || n > b.size - off)
                throw DecryptException("truncated at offset $off: need $n more bytes, have ${b.size - off}")
            val out = b.copyOfRange(off, off + n)
            off += n
            return out
        }

        fun readByte(): Int {
            val chunk = take(1)
            return chunk[0].toInt() and 0xff
        }

        fun readUvarint(): Long {
            var value = 0L
            for (i in 0 until MAX_UVARINT_BYTES) {
                val b = readByte()
                if (i == MAX_UVARINT_BYTES - 1 && b > 1)
                    throw DecryptException("uvarint overflows 64 bits")
                value = value or ((b and 0x7f).toLong() shl (7 * i))
                if (b and 0x80 == 0) return value
            }
            throw DecryptException("uvarint longer than $MAX_UVARINT_BYTES bytes")
        }

        fun readString(what: String): String {
            val n = try {
                readUvarint()
            } catch (e: DecryptException) {
                throw DecryptException("$what length: ${e.message}", e)
            }
            if (n < 0 || n > MAX_FIELD_LEN)
                throw DecryptException("$what length $n exceeds the $MAX_FIELD_LEN byte limit")
            val bytes = try {
                take(n.toInt())
            } catch (e: DecryptException) {
                throw DecryptException("$what: ${e.message}", e)
            }
            return String(bytes, Charsets.UTF_8)
        }

        fun readInt32BE(): Int {
            val b = take(4)
            return ((b[0].toInt() and 0xff) shl 24) or
                   ((b[1].toInt() and 0xff) shl 16) or
                   ((b[2].toInt() and 0xff) shl 8) or
                   (b[3].toInt() and 0xff)
        }

        fun readInt64BE(): Long {
            val b = take(8)
            var v = 0L
            for (i in 0 until 8) v = v or ((b[i].toInt() and 0xff).toLong() shl (8 * (7 - i)))
            return v
        }
    }

    override fun decrypt(req: ImportRequest): ImportResult {
        val profile = parse(req.data)
        val name = profile.name.ifEmpty { req.fileName.substringBeforeLast('.') }
        val sb = StringBuilder()
        sb.append("// ---- sing-box profile ----\n")
        sb.append("// name: ").append(name).append('\n')
        sb.append("// type: ").append(profileTypeName(profile.type))
          .append(" (container version ").append(profile.version).append(")\n")
        if (profile.type == TYPE_REMOTE) {
            sb.append("// source: ").append(profile.remotePath).append('\n')
            when {
                !profile.autoUpdate -> sb.append("// auto-update: off\n")
                profile.autoUpdateMinutes > 0 -> sb.append("// auto-update: every ")
                    .append(profile.autoUpdateMinutes).append(" min\n")
                else -> sb.append("// auto-update: on\n")
            }
            if (profile.lastUpdated > 0)
                sb.append("// last updated: ").append(formatRfc3339Utc(profile.lastUpdated)).append('\n')
        }
        sb.append('\n')
        sb.append(renderConfig(profile.config))
        sb.append('\n')
        val outName = req.fileName.substringBeforeLast('.') + "_bpf.txt"
        // Links come from the raw config string, not the pretty-printed copy:
        // org.json escapes "/" as "\/", which would break vmess:// / vless:// detection.
        return ImportResult(
            text = sb.toString(),
            fileName = outName,
            links = LinkExtractor.fromText(profile.config),
        )
    }

    private fun parse(raw: ByteArray): BpfProfile {
        val (version, body) = envelope(raw)
        val r = BpfReader(body)
        val name = r.readString("profile name")
        val kind = wrap("profile type") { r.readInt32BE() }
        when (kind) {
            TYPE_LOCAL, TYPE_REMOTE -> { /* ok */ }
            TYPE_ICLOUD -> throw DecryptException("\"$name\" is an iCloud profile: recover from iCloud")
            else -> throw DecryptException("unknown profile type $kind")
        }
        val config = r.readString("config")
        val p = BpfProfile(version = version, name = name, type = kind, config = config)
        if (kind == TYPE_REMOTE) {
            p.remotePath = r.readString("remote source")
            val flag = wrap("auto-update flag") { r.readByte() }
            p.autoUpdate = flag != 0
            if (version >= 1)
                p.autoUpdateMinutes = wrap("auto-update interval") { r.readInt32BE() }
            p.lastUpdated = wrap("last-updated") { r.readInt64BE() }
        }
        return p
    }

    private fun envelope(raw: ByteArray): Pair<Int, ByteArray> {
        if (raw.size < 2)
            throw DecryptException("file is ${raw.size} bytes, too small")
        if ((raw[0].toInt() and 0xff) != MSG_PROFILE_CONTENT)
            throw DecryptException(
                "message type 0x${hex2(raw[0].toInt() and 0xff)}, expected 0x${hex2(MSG_PROFILE_CONTENT)}")
        val version = raw[1].toInt() and 0xff
        if (version > VERSION_CURRENT)
            throw DecryptException("container version $version newer than supported $VERSION_CURRENT")
        // Slice bytes 2..end without copying.
        val body = gunzip(ByteArrayInputStream(raw, 2, raw.size - 2))
        return version to body
    }

    private fun gunzip(input: ByteArrayInputStream): ByteArray {
        val cap = MAX_INFLATED + 1
        val buf = ByteArray(cap)
        val stream = try {
            GZIPInputStream(input)
        } catch (e: IOException) {
            throw DecryptException("payload is not a gzip stream: ${e.message}", e)
        }
        var total = 0
        try {
            while (total < cap) {
                val n = try {
                    stream.read(buf, total, cap - total)
                } catch (e: IOException) {
                    throw DecryptException("inflate failed: ${e.message}", e)
                }
                if (n <= 0) break
                total += n
            }
        } finally {
            try { stream.close() } catch (_: IOException) { /* best-effort; trailer not validated */ }
        }
        if (total > MAX_INFLATED)
            throw DecryptException("inflated payload exceeds the $MAX_INFLATED byte limit")
        return buf.copyOf(total)
    }

    private fun renderConfig(config: String): String {
        val trimmed = config.trim()
        if (trimmed.isEmpty()) return "// (the profile carries no config of its own)"
        return try { JSONObject(trimmed).toString(2) } catch (_: Throwable) { config }
    }

    private fun profileTypeName(type: Int): String = when (type) {
        TYPE_LOCAL -> "local"
        TYPE_ICLOUD -> "iCloud"
        TYPE_REMOTE -> "remote"
        else -> "unknown"
    }

    private fun <T> wrap(what: String, block: () -> T): T =
        try { block() } catch (e: DecryptException) { throw DecryptException("$what: ${e.message}", e) }

    private fun hex2(n: Int): String {
        val s = (n and 0xff).toString(16)
        return if (s.length < 2) "0$s" else s
    }

    // RFC3339 UTC, e.g. 2024-05-01T13:45:30Z. Pure arithmetic so we don't pull in
    // java.time (minSdk 24) or java.text.SimpleDateFormat (locale-sensitive).
    private fun formatRfc3339Utc(millis: Long): String {
        val totalSec = millis / 1000
        val sec = (totalSec % 60).toInt()
        val min = ((totalSec / 60) % 60).toInt()
        val hr = ((totalSec / 3600) % 24).toInt()
        val days = (totalSec / 86400).toInt()
        // civil_from_days (Howard Hinnant) — days since 1970-01-01 -> Y/M/D.
        val z = days + 719468
        val era = z / 146097
        val doe = z - era * 146097
        val yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365
        var y = yoe + era * 400
        val doy = doe - (365 * yoe + yoe / 4 - yoe / 100)
        val mp = (5 * doy + 2) / 153
        val d = doy - (153 * mp + 2) / 5 + 1
        val mon = if (mp < 10) mp + 3 else mp - 9
        if (mon <= 2) y += 1
        return "${pad4(y)}-${pad2(mon)}-${pad2(d)}T${pad2(hr)}:${pad2(min)}:${pad2(sec)}Z"
    }

    private fun pad2(n: Int): String = if (n < 10) "0$n" else n.toString()
    private fun pad4(n: Int): String = n.toString().padStart(4, '0')
}
