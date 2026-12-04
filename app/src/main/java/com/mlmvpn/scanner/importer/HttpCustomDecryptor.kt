package com.mlmvpn.scanner.importer

// Port of Pantegnos httpcustom.go (AGPL-3.0). See NOTICE-Pantegnos.md.
//
// DEFERRED PORT — the algorithm uses ChaCha20 *without* Poly1305 (javax.crypto
// on Android offers only ChaCha20-Poly1305, and only from API 28+), HKDF key
// derivation (golang.org/x/crypto/hkdf — absent from javax.crypto on all API
// levels), and three distinct binary layouts (legacy, HCX1, HCCFG) with schema
// 2/5/7 schedule variants. A faithful port needs Bouncy Castle
// (org.bouncycastle:bcprov-jdk18on) or hand-rolled ChaCha20 + HKDF. See
// Pantegnos internal/modules/impl/httpcustom.go for the reference implementation;
// the algorithm summary is in the KDoc below.

/**
 * HTTP Custom `.hc` config decryptor — DEFERRED.
 *
 * Pantegnos `httpcustom.go` parses `.hc` exports across three binary layouts:
 *  - **legacy** — the original HTTP Custom blob;
 *  - **HCX1** — the newer `.hcx` / `.hc` container;
 *  - **HCCFG** — the config-bundle layout.
 *
 * Each layout selects one of several "schema" schedules (2, 5, 7, …) that
 * dictate how the key stream is seeded. The crypto primitives involved are:
 *  - **ChaCha20** as a bare stream cipher (no Poly1305 MAC). Android's
 *    `javax.crypto` only registers `ChaCha20-Poly1305` and only from API 28+;
 *    there is no `"ChaCha20"` (no-AEAD) provider, and we target **minSdk 24**;
 *  - **HKDF** (golang.org/x/crypto/hkdf) for key expansion — no HKDF provider
 *    exists in `javax.crypto` on any Android API level;
 *  - layout-dependent IV/nonce derivation that does not match any standard JCE
 *    `AlgorithmParameterSpec`.
 *
 * A faithful Kotlin port therefore needs Bouncy Castle
 * (`org.bouncycastle:bcprov-jdk18on`) — which supplies both a no-AEAD ChaCha20
 * cipher and an HKDF implementation — or hand-rolled implementations of
 * ChaCha20 (no-AEAD) + HKDF. The project has so far avoided that dependency to
 * keep the APK lean and dependency-free.
 *
 * Until then, `decrypt(...)` throws so callers surface a clear, actionable
 * error rather than a partial or garbled parse.
 *
 * No URI scheme is used — files are matched purely by the `.hc` extension.
 */
object HttpCustomDecryptor : ConfigDecryptor {
    override val name = "HTTP Custom (.hc)"
    override val extension = ".hc"

    override fun decrypt(req: ImportRequest): ImportResult {
        throw DecryptException(
            "HTTP Custom (.hc) is not yet supported. " +
                "The Pantegnos reference (internal/modules/impl/httpcustom.go) uses ChaCha20 " +
                "without Poly1305 (javax.crypto on Android only offers ChaCha20-Poly1305, and " +
                "only from API 28+; we target minSdk 24), HKDF key derivation " +
                "(golang.org/x/crypto/hkdf — not in javax.crypto on any API level), and three " +
                "binary layouts (legacy, HCX1, HCCFG) with schema 2/5/7 schedule variants. " +
                "Add Bouncy Castle (org.bouncycastle:bcprov-jdk18on) as a Gradle dependency " +
                "to enable this format, or contribute a pure-Kotlin port of ChaCha20 (no-AEAD) + HKDF. " +
                "Reference: internal/modules/impl/httpcustom.go in FrontierTM/Pantegnos."
        )
    }
}
