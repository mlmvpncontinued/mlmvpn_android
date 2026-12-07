package com.mlmvpn.scanner.engines.mami

import java.math.BigInteger
import java.security.MessageDigest

/**
 * Ed25519 signature verification, pure java.math.BigInteger, no dependencies.
 *
 * Why hand-rolled: the Mami catalog's trustedSigningKeys are Ed25519 SPKI keys, Android's
 * java.security "Ed25519" Signature only exists from API 33+, and this app's minSdk is 24
 * (no Bouncy Castle on the classpath, and adding one is against the project's no-new-deps
 * rule). Affine formulas with one modPow per square root and one modInverse per point add:
 * a verification runs three scalar multiplications, well under a second, and it runs once
 * per catalog refresh -- not per packet.
 *
 * Math cross-checked against the `cryptography` library on 20 random keypairs (valid
 * signatures accepted, bit-flipped signatures rejected) before porting; the formulas here
 * are the same ones that passed.
 */
object Ed25519 {

    private val P = BigInteger.valueOf(2).pow(255).subtract(BigInteger.valueOf(19))
    private val L = BigInteger.valueOf(2).pow(252)
        .add(BigInteger("27742317777372353535851937790883648493"))
    private val D = BigInteger.valueOf(-121665)
        .multiply(BigInteger.valueOf(121666).modPow(P.subtract(BigInteger.valueOf(2)), P))
        .mod(P)

    /** The standard base point (x even). */
    private val B: Point = Point(
        BigInteger("15112221349535400772501151409588531511454012693041857206046113283949847762202"),
        BigInteger("46316835694926478169428394003475163141307993866256225615783033603165251855960"),
    )

    class Point internal constructor(val x: BigInteger, val y: BigInteger)

    private fun add(p: Point, q: Point): Point {
        // twisted Edwards, a = -1: -x^2 + y^2 = 1 + d x^2 y^2
        //   x3 = (x1 y2 + x2 y1) / (1 + d x1 x2 y1 y2)
        //   y3 = (y1 y2 + x1 x2) / (1 - d x1 x2 y1 y2)
        val dx = D.multiply(p.x).multiply(q.x).multiply(p.y).multiply(q.y).mod(P)
        val x3 = p.x.multiply(q.y).add(q.x.multiply(p.y))
            .multiply(BigInteger.ONE.add(dx).modInverse(P)).mod(P)
        val y3 = p.y.multiply(q.y).add(p.x.multiply(q.x))
            .multiply(BigInteger.ONE.subtract(dx).modInverse(P)).mod(P)
        return Point(x3, y3)
    }

    private fun mul(p: Point, k: BigInteger): Point {
        var r: Point? = null
        var q = p
        var e = k
        while (e.signum() > 0) {
            if (e.testBit(0)) r = if (r == null) q else add(r, q)
            q = add(q, q)
            e = e.shiftRight(1)
        }
        return r ?: Point(BigInteger.ZERO, BigInteger.ONE) // identity
    }

    private fun le(bytes: ByteArray): BigInteger {
        var v = BigInteger.ZERO
        for (i in bytes.indices.reversed()) v = v.shiftLeft(8).add(BigInteger.valueOf(bytes[i].toLong() and 0xff))
        return v
    }

    private fun le32(n: BigInteger): ByteArray {
        val out = ByteArray(32)
        var v = n
        for (i in 0 until 32) {
            out[i] = (v.and(BigInteger.valueOf(0xff))).toInt().toByte()
            v = v.shiftRight(8)
        }
        return out
    }

    private fun compress(p: Point): ByteArray {
        val y = p.y.and(BigInteger.valueOf(2).pow(255).subtract(BigInteger.ONE))
        return le32(y.or(p.x.and(BigInteger.ONE).shiftLeft(255)))
    }

    private fun decompress(bytes: ByteArray): Point? {
        val s = le(bytes)
        val sign = s.shiftRight(255).and(BigInteger.ONE).toInt()
        val y = s.mod(BigInteger.valueOf(2).pow(255))
        val u = y.multiply(y).subtract(BigInteger.ONE).mod(P)
        val v = D.multiply(y).multiply(y).add(BigInteger.ONE).mod(P)
        // x = u v^3 (u v^7)^((p-5)/8), then fix up with sqrt(-1) if it squared to -u
        var x = u.multiply(v.modPow(BigInteger.valueOf(3), P))
            .multiply(u.multiply(v.modPow(BigInteger.valueOf(7), P)).modPow(P.subtract(BigInteger.valueOf(5)).shiftRight(3), P))
            .mod(P)
        var ok = v.multiply(x).multiply(x).mod(P) == u
        if (!ok) {
            x = x.multiply(BigInteger.valueOf(2).modPow(P.subtract(BigInteger.ONE).shiftRight(2), P)).mod(P)
            ok = v.multiply(x).multiply(x).mod(P) == u
        }
        if (!ok) return null
        if (x.and(BigInteger.ONE).toInt() != sign) x = P.subtract(x)
        return Point(x, y)
    }

    /**
     * RFC 8032 (cofactorless form): [S]B == R + [h]A, with h = SHA-512(R || A || M) mod L.
     * Returns false for malformed points, S >= L, or a bad signature -- never throws.
     */
    fun verify(publicKey32: ByteArray, message: ByteArray, signature64: ByteArray): Boolean {
        if (publicKey32.size != 32 || signature64.size != 64) return false
        val a = decompress(publicKey32) ?: return false
        val r = decompress(signature64.copyOfRange(0, 32)) ?: return false
        val s = le(signature64.copyOfRange(32, 64))
        if (s >= L || s.signum() < 0) return false
        val h = le(
            MessageDigest.getInstance("SHA-512")
                .apply { update(signature64, 0, 32); update(publicKey32, 0, 32); update(message) }
                .digest()
        ).mod(L)
        val lhs = mul(B, s)
        val rhs = add(r, mul(a, h))
        return compress(lhs).contentEquals(compress(rhs))
    }

    /** b64url (no padding) -> bytes, lenient about padding. */
    fun b64UrlDecode(s: String): ByteArray? = runCatching {
        val cleaned = s.trim().trimEnd('=')
        val pad = when (cleaned.length % 4) { 2 -> "=="; 3 -> "="; else -> "" }
        java.util.Base64.getUrlDecoder().decode(cleaned + pad)
    }.getOrNull()

    /** A full SPKI Ed25519 key (302a300506032b6570032100 + 32 raw bytes) -> the raw 32 bytes. */
    fun rawFromSpki(spki: ByteArray): ByteArray? {
        val prefix = byteArrayOf(
            0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b.toByte(), 0x65, 0x70, 0x03, 0x21, 0x00
        )
        if (spki.size != prefix.size + 32) return null
        for (i in prefix.indices) if (spki[i] != prefix[i]) return null
        return spki.copyOfRange(prefix.size, spki.size)
    }
}
