package com.mlmvpn.scanner.engines.zapret

/**
 * zapret2 hostlist matcher.
 *
 * Parses zapret hostlist files and answers, for a given destination host,
 * whether tricks should apply. Mirrors zapret2's `--hostlist=<file>` /
 * `--hostlist-auto=<file>` semantics, minus the auto-update side (which is
 * a periodic file fetch, not a matching concern).
 *
 * Accepted line forms (zapret2 conventions):
 *
 *   example.com            exact match (any subdomain too, per zapret)
 *   *.example.com          wildcard subdomain
 *   /^regex$/              regular expression (anchored by the slashes)
 *   ipset:name             reference into a named IP set; resolved at first
 *                          use, then cached. We do not implement IP sets
 *                          here -- `ipset:` lines are recognised but
 *                          always return false (documented limitation).
 *   # ...                  comment
 *   (blank line)           ignored
 *
 * Matching is case-insensitive on the host. A bare `example.com` matches
 * both `example.com` and `sub.example.com` (zapret's documented behaviour:
 * "if a domain is in the list, all its subdomains are also in the list").
 */
class HostlistMatcher internal constructor(
    private val exact: Set<String>,
    private val wildcard: List<String>,     // "*.example.com" -> "example.com"
    private val regex: List<Regex>,
    private val ipsetRefs: Set<String>,     // names we recognised but can't resolve
) {

    /** True if any rule matches [host] (case-insensitive, FQDN without port). */
    fun matches(host: String): Boolean {
        if (host.isBlank()) return false
        val h = host.trim().lowercase().removeSuffix(".")
        if (h.isEmpty()) return false
        if (exact.contains(h)) return true
        // bare example.com matches sub.example.com too
        for (d in wildcard) {
            if (h == d || h.endsWith(".$d")) return true
        }
        for (r in regex) {
            if (r.matches(h)) return true
        }
        return false
    }

    /** True if the list is empty (so the matcher would match nothing). */
    val isEmpty: Boolean
        get() = exact.isEmpty() && wildcard.isEmpty() && regex.isEmpty()

    /**
     * True if any `ipset:` references were seen. The caller can surface
     * this in the UI so the user knows those rules were not honoured.
     */
    val hasUnresolvedIpsetRefs: Boolean get() = ipsetRefs.isNotEmpty()

    companion object {

        /**
         * Parse a hostlist file body into a [HostlistMatcher].
         *
         * Lines that we cannot parse are dropped, not fatal. The caller
         * can capture [ParseResult.warnings] to surface to the user.
         */
        fun parse(text: String): ParseResult {
            val exact = mutableSetOf<String>()
            val wildcard = mutableListOf<String>()
            val regex = mutableListOf<Regex>()
            val ipsetRefs = mutableSetOf<String>()
            val warnings = mutableListOf<String>()

            text.lineSequence().forEach { rawLine ->
                val line = rawLine.trim()
                if (line.isEmpty() || line.startsWith("#")) return@forEach
                when {
                    line.startsWith("/^") || line.startsWith("/") -> {
                        val body = line.trim('/')
                        if (body.isNotEmpty()) {
                            try {
                                regex.add(Regex(body, RegexOption.IGNORE_CASE))
                            } catch (e: Exception) {
                                warnings += "Bad regex skipped: $line (${e.message})"
                            }
                        }
                    }
                    line.startsWith("ipset:", ignoreCase = true) -> {
                        val name = line.substringAfter(":").trim()
                        if (name.isNotEmpty()) ipsetRefs += name
                    }
                    line.startsWith("*.") -> {
                        val tail = line.substring(2).trim().lowercase().removeSuffix(".")
                        if (tail.isNotEmpty()) wildcard += tail
                    }
                    else -> {
                        // bare hostname or IPv4 literal
                        val v = line.lowercase().removeSuffix(".")
                        if (v.isNotEmpty() && v.matches(HOST_OR_IP)) {
                            exact += v
                        } else {
                            warnings += "Unrecognised line skipped: $line"
                        }
                    }
                }
            }
            return ParseResult(HostlistMatcher(exact, wildcard, regex, ipsetRefs), warnings)
        }

        /** Parse result + any warnings collected along the way. */
        data class ParseResult(val matcher: HostlistMatcher, val warnings: List<String>)

        // bare hostname (with dots, hyphens) or IPv4 literal
        private val HOST_OR_IP = Regex("""^[a-z0-9._-]+$""")
    }

    /**
     * In-memory builder for presets that want to compose a matcher without
     * serialising to text first. Used by [StrategyPresets].
     */
    class Builder {
        private val exact = mutableSetOf<String>()
        private val wildcard = mutableListOf<String>()
        private val regex = mutableListOf<Regex>()
        private val ipsetRefs = mutableSetOf<String>()

        fun addExact(host: String): Builder = apply {
            exact += host.lowercase().removeSuffix(".")
        }
        fun addWildcard(domain: String): Builder = apply {
            wildcard += domain.lowercase().removeSuffix(".")
        }
        fun addRegex(pattern: String): Builder = apply {
            try { regex += Regex(pattern, RegexOption.IGNORE_CASE) } catch (_: Exception) {}
        }
        fun build(): HostlistMatcher = HostlistMatcher(exact.toSet(), wildcard.toList(), regex.toList(), ipsetRefs.toSet())
    }
}
