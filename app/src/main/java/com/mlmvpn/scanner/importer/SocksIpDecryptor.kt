package com.mlmvpn.scanner.importer

// Port of Pantegnos socksip.go (AGPL-3.0). See NOTICE-Pantegnos.md.
//
// DEFERRED PORT — the algorithm uses CAST5 (a Blowfish variant), the Salsa20
// stream cipher, and Argon2 key derivation. None of these are offered by
// javax.crypto on Android (minSdk 24): CAST5 and Salsa20 are not registered
// providers, and Argon2 lives only in golang.org/x/crypto/argon2. A faithful
// port would require adding Bouncy Castle (org.bouncycastle:bcprov-jdk18on)
// as a Gradle dependency, which the project has so far avoided. See
// Pantegnos internal/modules/impl/socksip.go for the reference implementation;
// the algorithm summary is in the KDoc below.

/**
 * SocksIP / SocksTunnel `.sip` config decryptor — DEFERRED.
 *
 * Pantegnos `socksip.go` decrypts `.sip` exports with a layered scheme:
 *  - **key derivation**: Argon2id (golang.org/x/crypto/argon2) over the import
 *    password + a file salt — no Argon2 provider exists in `javax.crypto` on
 *    Android (any API level, including minSdk 24);
 *  - **stream layer**: Salsa20 (golang.org/x/crypto/salsa20) over the body —
 *    `Cipher.getInstance("Salsa20")` throws `NoSuchAlgorithmException` on stock
 *    Android;
 *  - **block layer**: CAST5-CBC (a.k.a. CAST-128 / a Blowfish-cousin) for the
 *    header/key blob — also not a registered JCE provider on Android.
 *
 * A faithful Kotlin port therefore needs Bouncy Castle
 * (`org.bouncycastle:bcprov-jdk18on`) — which supplies CAST5, Salsa20, and
 * Argon2 — or hand-rolled implementations of all three. The project has so far
 * avoided that dependency to keep the APK lean and dependency-free.
 *
 * Until then, `decrypt(...)` throws so callers surface a clear, actionable
 * error instead of silently producing corrupt plaintext.
 *
 * No URI scheme is used — files are matched purely by the `.sip` extension.
 */
object SocksIpDecryptor : ConfigDecryptor {
    override val name = "SocksIP / SocksTunnel (.sip)"
    override val extension = ".sip"

    override fun decrypt(req: ImportRequest): ImportResult {
        throw DecryptException(
            "SocksIP / SocksTunnel (.sip) is not yet supported. " +
                "The Pantegnos reference (internal/modules/impl/socksip.go) uses CAST5-CBC " +
                "(a Blowfish variant), the Salsa20 stream cipher, and Argon2id key derivation " +
                "(golang.org/x/crypto/argon2) — none of which are in javax.crypto on Android " +
                "(minSdk 24). " +
                "Add Bouncy Castle (org.bouncycastle:bcprov-jdk18on) as a Gradle dependency " +
                "to enable this format, or contribute a pure-Kotlin port of CAST5 + Salsa20 + Argon2. " +
                "Reference: internal/modules/impl/socksip.go in FrontierTM/Pantegnos."
        )
    }
}
