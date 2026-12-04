package com.mlmvpn.scanner.engines.zapret

/**
 * One DPI-evasion strategy, in the shape of zapret2's `--split-*`, `--hostspell`,
 * `--mss`, `--oob`, `--fake` flags, but applied at the user-space TCP layer
 * (we own the outgoing socket, so we can write in any chunk pattern we like).
 *
 * What is intentionally absent compared to upstream zapret2:
 *
 *  - `fakePacket` -- needs `CAP_NET_RAW` for raw IP packets with short TTL.
 *    `VpnService` does not grant `CAP_NET_RAW`, so any "fake packet" code in
 *    user space would be a no-op pretending to be a feature. Not modelled here.
 *
 *  - `disorder` (true out-of-order TCP segments) -- needs raw sockets for
 *    IP-level sequence manipulation. There is a user-space approximation
 *    (write the second chunk first into a back-buffer) but it depends on
 *    kernel Nagle behaviour and is unreliable, so it is opt-in and
 *    documented as best-effort only.
 *
 * What is ported faithfully:
 *
 *  - `--split-http-request`, `--split-pos`, `--split-any-protocol` --
 *    modelled as [splitPositions] (byte offsets into the first request to
 *    break into separate `write()` calls).
 *
 *  - `--hostspell` (`Host` -> `host` / `HoSt` / `hOsT`) -- modelled as
 *    [hostspell].
 *
 *  - `--hostlist` / `--iplist` gating -- modelled by reference: a strategy
 *    names a [hostlistKey], the matcher in [HostlistMatcher] decides
 *    per-destination whether the strategy applies.
 *
 *  - `--mss` (MSS clamping) -- modelled as [mssClamp]; applied via
 *    `Socket.setOption(TCP_MAXSEG, …)` on the outgoing socket.
 *
 *  - TLS ClientHello splitting at the SNI marker -- modelled as
 *    [splitClientHelloAtSni]. The interceptor reads the ClientHello,
 *    parses the SNI extension offset, and writes the record in two chunks.
 *
 *  - `--oob` (one out-of-band TCP byte) -- modelled as [oobByte]; applied
 *    via `Socket.sendUrgentData()`. Many middleboxes strip OOB, so this is
 *    best-effort.
 */
data class ZapretStrategy(

    /** Stable id, e.g. "youtube-split-2". */
    val id: String,

    /** Human-readable name shown in the preset list. */
    val label: String,

    /**
     * Byte offsets into the first application-data bytes we send, at which
     * to break the write into a new `write()` call. Sorted ascending.
     *
     * Example: `[3, 80]` with the HTTP request `GET / HTTP/1.1\r\nHost: …`
     * yields segments `GET` / ` / HTTP/1.1\r\nHost: example.com` / rest.
     *
     * zapret2's `--split-pos=N` corresponds to a single entry here.
     */
    val splitPositions: List<Int> = emptyList(),

    /**
     * If non-null, rewrite the `Host:` header's spelling to this exact
     * token (preserving the value). zapret2 calls this `--hostspell`.
     * Default zapret value is `"host"`. `null` = leave as-is.
     */
    val hostspell: String? = null,

    /**
     * If non-null, rewrite the HTTP request method token's case too
     * (e.g. `GET` -> `get`). zapret2 calls this `--methodcase`. Most DPI
     * is case-insensitive on the method, so this is rarely useful.
     */
    val methodCase: String? = null,

    /**
     * If `> 0`, set `TCP_MAXSEG` to this value on the outgoing socket
     * before the first write. Forces small TCP segments, which limits
     * how much of the request lands in the first segment seen by DPI.
     */
    val mssClamp: Int = 0,

    /**
     * If true, split the TLS ClientHello at the SNI extension's server
     * name field. The interceptor reads the ClientHello from the client,
     * locates the SNI extension, and writes the record to the server in
     * two chunks: `[record header + extensions up to SNI name]` then
     * `[SNI name + rest of ClientHello]`.
     *
     * This is the user-space equivalent of zapret2's
     * `--split-tls=sni` and is the trick that beats DPI which keys on
     * the SNI plaintext.
     */
    val splitClientHelloAtSni: Boolean = false,

    /**
     * If non-null, send this single byte as TCP urgent data immediately
     * after the first write. zapret2's `--oob`. Best-effort: many
     * middleboxes and most servers strip OOB.
     */
    val oobByte: Int? = null,

    /**
     * If true, attempt a user-space approximation of zapret2's
     * `--disorder`: write the second split chunk before the first by
     * buffering it, then flushing. Best-effort and unreliable.
     */
    val disorder: Boolean = false,

    /**
     * Apply only to these protocols. Empty = any. Values: `"http"`,
     * `"https"`, `"tls"`. The interceptor sniffs the first byte to
     * decide (`0x16` = TLS, `G`/`P`/`D`/`H`/`C`/`O` = HTTP method).
     */
    val protocols: List<String> = emptyList(),

    /** Key into [HostlistMatcher]. `null` = apply to every destination. */
    val hostlistKey: String? = null,

    /**
     * Whether this strategy should be tried in the auto preset's first
     * attempt. zapret2's `blockcheck` iterates strategies from low to
     * high invasiveness; this flag picks the first wave.
     */
    val autoFirstWave: Boolean = false,
) {

    /** Whether the strategy is a no-op (so the interceptor can skip the work). */
    val isNoOp: Boolean
        get() = splitPositions.isEmpty() &&
            hostspell == null &&
            methodCase == null &&
            mssClamp == 0 &&
            !splitClientHelloAtSni &&
            oobByte == null &&
            !disorder

    companion object {

        /**
         * A strategy that does nothing -- the passthrough baseline. The
         * interceptor applies it when the hostlist does not match any
         * active strategy, so the connection still goes out direct.
         */
        val PASSTHROUGH: ZapretStrategy = ZapretStrategy(
            id = "passthrough",
            label = "Passthrough (no tricks)",
        )
    }
}
