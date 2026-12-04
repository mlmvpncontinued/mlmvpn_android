# zapret2 + HTTP Injector integration plan

Branch: `feature/zapret-dpi-http-injector` (off `main` @ `5d86d628`)
Packages: `com.mlmvpn.scanner.engines.zapret`, `com.mlmvpn.scanner.engines.injector`

---

## 1. Can we add `bol-van/zapret2` directly? **No — not as the upstream binaries.**

`zapret2` ships three C daemons that all need **kernel packet interception**:

| binary   | interception primitive         | Android app can use it?                          |
|----------|--------------------------------|--------------------------------------------------|
| `nfqws2` | NFQUEUE + nftables/iptables    | **No.** NFQUEUE requires `CAP_NET_ADMIN` to install queue rules, and most Android kernels do not expose `nfnetlink_queue` to non-root userspace. Even with root, the kernel module is often missing. |
| `dvtws2` | divert sockets + `ipfw`/`pf`   | **No.** `ipfw`/`pf` do not exist on Android.    |
| `winws2` | WinDivert                      | **No.** Windows-only.                            |

There is **no Android port upstream**, and the original `tpws` (TCP proxy that needed no kernel hooks) was dropped between `zapret` and `zapret2`. So bol-van's binaries can't be cross-compiled with NDK and dropped into `app/libs/` the way `libv2ray.aar` and `slipnet-core.aar` were.

Cross-compiling `nfqws2` and running it under `su` is technically possible on rooted devices, but the project's whole value proposition is **non-root VpnService-based operation**, so a root-only feature is a non-starter as a primary path.

## 2. What we CAN port: zapret's *strategies*, reimplemented in user-space Kotlin

`zapret2`'s DPI-evasion logic is split across two layers:

- **mechanism layer** — the C daemons that intercept packets and call into Lua
- **strategy layer** — Lua scripts (`zapret-lib.lua`, `zapret-antidpi.lua`, `zapret-auto.lua`) that decide *what* to do to each packet

The strategy layer is portable. Because our app already terminates TCP in user space via `Tun2SocksManager` (badvpn/lwIP), we own the outgoing socket and can apply the same tricks zapret applies to NFQUEUE packets:

| zapret strategy                  | portable to user-space Kotlin? | how                                                          |
|----------------------------------|--------------------------------|--------------------------------------------------------------|
| `--split-http-request` / `--split-pos` | **Yes**                  | Write the first request bytes in two `write()` calls with a flush in between, forcing TCP to emit two segments split at the chosen offset. |
| `--hostspell` (`Host` → `host`/`HoSt`) | **Yes**                  | String rewrite of the request line / Host header before write. |
| `--hostlist` / `--iplist`         | **Yes**                  | Pre-resolve destination, match against a hostlist, gate the other tricks on the match. |
| MSS clamp                        | **Yes**                  | `Socket.setOption(TCP_MAXSEG, …)` on the outgoing socket.   |
| TLS ClientHello splitting at SNI  | **Yes**                  | Read ClientHello from the inbound socket, parse SNI offset, write the outgoing stream in two chunks split at the SNI marker. |
| `--fake` (fake ClientHello / fake packets) | **No**           | Requires crafting raw IP packets with a short TTL — needs `CAP_NET_RAW`, not granted by `VpnService`. |
| `--disorder` (out-of-order TCP segments) | **Partial**        | True IP-level disorder needs raw sockets. A user-space approximation: write the second chunk first into a small back-buffer, flush, then write the first chunk — depends on the kernel's Nagle behaviour and is unreliable. Documented as best-effort only. |
| `--oob` (out-of-band TCP byte)    | **Yes (best-effort)**     | `Socket.sendUrgentData()` — supported by the kernel, but many middleboxes strip OOB. |

So we port **5 tricks fully, 2 best-effort, 1 not at all**. That is enough to cover the cases zapret's presets target on the open internet (YouTube, Discord, ChatGPT, Instagram), where the active attacks are split + hostlist + MSS clamp + ClientHello split — not fake packets.

## 3. zapret DPI engine — design

Package: `com.mlmvpn.scanner.engines.zapret`

Files (all written for this branch):

| file                       | role                                                                                          |
|----------------------------|-----------------------------------------------------------------------------------------------|
| `ZapretStrategy.kt`        | Data class describing one DPI-evasion strategy: split positions, hostspell mode, MSS, fake-clienthello-byte layout, hostlist refs, applicable protocols. |
| `HostlistMatcher.kt`       | Parses zapret hostlist files (`/^regex$/`, `*.example.com`, plain `example.com`, `ipset:` references). Compiled to a `Matcher` that decides per-destination whether to apply tricks. |
| `StrategyPresets.kt`       | Named presets ported from zapret's `create_ipset`/`install_binpkg` defaults: `youtube`, `discord`, `chatgpt`, `instagram`, `auto` (zapret-style auto-discovery via `blockcheck`-like probing), `custom`. |
| `ZapretConfig.kt`          | User-facing config: enabled, preset name, custom hostlist text, custom split positions, MSS, port. Persisted via `PreferenceManager` like `SniEch`. |
| `ZapretInterceptor.kt`     | A SOCKS5 server on `127.0.0.1:<port>` (default 10810). For each accepted connection: resolves the destination, consults `HostlistMatcher`, opens the outgoing TCP socket, applies the chosen strategy to the first bytes (HTTP request or TLS ClientHello), then pipes the rest of the stream. Plug-in upstream for `Tun2SocksManager` the same way `SlipNetEngine` is. |

### Integration point

The app already routes the VpnService TUN to a SOCKS5 upstream via `Tun2SocksManager`:

```
TUN → Tun2SocksManager → SOCKS5 <engine port> → engine → internet
```

Each engine picks its port:
- SlipNet gomobile core → 10808
- Xray HTTP inbound → 10809 (existing)
- **ZapretInterceptor → 10810 (new)** — sits between TUN and the *real* outbound socket, no other engine in the path. This is the only way DPI tricks reach the wire: if you chain Zapret → Xray → tunnel, the DPI sees the tunnel's encrypted frames, not the original stream, so the tricks are pointless. Zapret mode is for **direct connections to the destination**, used when the destination is reachable but DPI-blocked, not when an upstream tunnel is needed.

So the engine selector grows a new mode:

```
[ engine selector ]
  - xray (v2ray core, default tunnel)
  - slipnet (DNS tunnel)
  - zapret (DPI-bypass, direct outbound, no upstream tunnel)
  - http-injector (chains into xray's HTTP inbound)
```

## 4. HTTP Injector — design

Package: `com.mlmvpn.scanner.engines.injector`

You are right that v2ray/Xray supports HTTP inbound+outbound. The HTTP Injector feature uses that as its tunnel backend and adds the **header-rewriting layer** that HTTP Injector (the app) is known for.

Files:

| file                       | role                                                                                       |
|----------------------------|--------------------------------------------------------------------------------------------|
| `InjectorConfig.kt`        | User config: enabled, listen port (default 10811), upstream HTTP proxy URL (Xray's inbound, e.g. `http://127.0.0.1:10809`), header rules, front host, default User-Agent. Persisted via `PreferenceManager`. |
| `HeaderRule.kt`            | One rule: `set` / `append` / `remove` / `set-if-absent`, header name (case-insensitive), value. Supports the canonical HTTP-Injector headers (`Host`, `X-Online-Host`, `X-Forward-Host`, `X-Real-IP`, `User-Agent`) and arbitrary custom lines. |
| `HttpInjectorServer.kt`    | Local HTTP CONNECT proxy on `127.0.0.1:<port>`. Accepts plain HTTP requests and HTTPS CONNECT. For plain HTTP: parses the request, applies `HeaderRule`s, writes the modified request to the upstream HTTP proxy (Xray), pipes the response back. For CONNECT: extracts the target host, applies `Host` rewriting if a front host is set, then tunnels bytes both ways to the upstream. No third-party deps — built on `java.net.ServerSocket` + `java.io.InputStream`, matches how `engines/rstaspoof` and `engines/scout` are written. |

### Integration point

The injector chains into the existing Xray HTTP inbound, so it works regardless of which transport the user has configured on the Xray side (VLESS+WS+TLS, REALITY, xhttp, gRPC, …). The flow is:

```
app/browser (system HTTP proxy = 127.0.0.1:10811)
   → HttpInjectorServer (rewrites headers)
      → Xray HTTP inbound (127.0.0.1:10809)
         → Xray outbound (VLESS / REALITY / …)
            → remote server
```

The user gets the injector for two reasons:
1. **Zero-rating / captive-portal bypass** — set `Host` and `X-Online-Host` to a host the carrier zero-rates (e.g. the carrier's own portal domain), so the request is metered as free traffic, while Xray egresses to the real destination.
2. **HTTP-based DPI evasion** — set a custom request line + headers that confuse HTTP-aware DPI (split headers, fake `Referer`, etc.). This is complementary to zapret-mode, which is TCP-level.

## 5. What this branch contains

Eight Kotlin files (≈ 1.1k lines total), no new native binaries, no new Gradle dependencies:

```
app/src/main/java/com/mlmvpn/scanner/engines/zapret/
  ZapretStrategy.kt        ~150 lines
  HostlistMatcher.kt       ~180 lines
  StrategyPresets.kt       ~140 lines
  ZapretConfig.kt          ~110 lines
  ZapretInterceptor.kt     ~300 lines

app/src/main/java/com/mlmvpn/scanner/engines/injector/
  InjectorConfig.kt        ~110 lines
  HeaderRule.kt            ~90 lines
  HttpInjectorServer.kt    ~280 lines
```

These are **self-contained modules** — they compile against `org.json`, `android.util.Log`, `androidx.preference.PreferenceManager`, and Kotlin stdlib only, all already used by the project. They do **not** wire into the engine selector UI yet (that would require touching `engines/scout/ScoutEngine.kt`, `ui/home/ActiveEngines.kt`, `utils/XrayJsonGenerator.kt`, `MyVpnService.kt`, all of which were already touched by the SlipNet work and the in-progress Kotlin compile failure). 

The intended workflow is: land this branch, get `:app:compileDebugKotlin` green again, then a *follow-up* branch wires the two engines into the selector and settings UI.

## 6. What is explicitly NOT in scope

- **No `nfqws2`/`dvtws2`/`winws2` binary bundling.** Those don't run non-root on Android; pretending otherwise would be dishonest.
- **No `--fake` packet trick.** It needs raw IP sockets (`CAP_NET_RAW`), which `VpnService` does not grant. Any "fake packet" code in user space would be a no-op pretending to be a feature.
- **No root-only fallback path.** The project is non-root-only by design.
- **No new Gradle dependencies.** Everything uses `java.net`, `java.io`, `org.json`, `androidx.preference`, `android.util.Log`.
- **No UI wiring in this branch.** Engine selector + settings screens come in a follow-up, after `:app:compileDebugKotlin` is green.

## 7. Build / verify plan

1. Push this branch.
2. In CI (`android.yml`), build `assembleDebug` against the branch.
3. Confirm `:app:compileDebugKotlin` is green for the two new packages. (If it isn't, the failure is local to the new files — no risk to `main`.)
4. Follow-up branch: wire engine selector + UI.
