# omega-httpd Hardware Benchmark Receipt

**Evidence Classes:**
- `MEASURED_DGX_SPARK_GRACE_A64` — NVIDIA DGX Spark (Grace ARMv9, 1-vCPU Cortex-X925 `CPU 6`, `512 MiB` cgroup v2 hard cap)
- `MEASURED_RASPBERRY_PI_5_A76` — Raspberry Pi 5 (`hub`, 1-core Cortex-A76 `CPU 3`, `128 MiB` cgroup v2 hard cap)

**Recorded:** `2026-11-27T00:50:34Z` (Spark) and `2026-11-27T00:54:29Z` (Raspberry Pi 5)  
**Raw Machine-Readable Data:** [`results.json`](results.json)  
**Security & Adversarial Receipt:** [`CWE-CVE-SECURITY-RECEIPT.md`](CWE-CVE-SECURITY-RECEIPT.md)

---

## 1. Compiler Pin & Artifact Digests

| Artifact | Size | SHA-256 | Notes |
|---|---:|---|---|
| Pinned `seed/out/omc` | `962,240 B` | `28fca13d44054e26f78c33d1753fd5c005d08e9144d95985c90bd75b60885072` | Seeded OM-2 AArch64 compiler (`omega-mv` `f80e211e`) |
| `om/sha256.om` (`seed/ng/sha256.om`) | `4,004 B` | `d1493267d0c2e5f574c0a5634e81e122b17322ac05f67b3b3a8034bc39097c5e` | Verbatim FIPS 180-4 SHA-256 pure-Omega unit |
| `bin/omega-httpd` | **`32,620 B`** (`31.86 KiB`) | `6adb830ca239087f0c71dad292b1964ba94c55e63b6210a09868a979e23174d9` | Static AArch64 ELF, zero C, zero libc, zero heap |
| `bin/httpd-gate` | **`30,724 B`** (`30.00 KiB`) | `16b79f3aa353d698e3a0aaca6b5de6b4d0f9b310e55a907576076fa7bbf5cc49` | Pure-OM-2 9-gate live functional & attack verifier |

The exact same `32,620 B` static AArch64 ELF (`6adb830c...`) built on DGX Spark ran unmodified on the Raspberry Pi 5 (`Linux 7.0.0-1023-raspi`) with zero runtime dependencies.

---

## 2. Test Box & Fair-Isolation Methodology

### Box A — DGX Spark ("$20 Cheap VPS" 1-vCPU + 512 MiB Box)
- **Kernel:** `Linux spark-b87b 7.0.0-1019-nvidia #19~24.04.2-Ubuntu SMP PREEMPT_DYNAMIC aarch64`
- **Server Pin & Memory Cap:** Strictly pinned to 1 Cortex-X925 core (`taskset -c 6`, `3.90 GHz`) inside a kernel cgroup v2 scope (`systemd-run --user --scope -p MemoryMax=512M -p MemorySwapMax=0`, verified `memory.max = 536870912`).
- **Load Generator Isolation:** Pinned strictly to 5 separate Cortex-A725 cores (`taskset -c 10-14`, `2.81 GHz`) so client traffic generation never competes with the 1-vCPU server on `CPU 6`.
- **Ephemeral Ports:** `18701` (`omega-httpd`), `18702` (`nginx`), `18703` (`node`), `18704` (`python3`). System nginx and ports `80/443` untouched; `/dev/aien-gpu` untouched.
- **Baselines (Full-Strength Single-Core Tuned):**
  - `nginx/1.24.0 (Ubuntu)`: `worker_processes 1`, `use epoll`, `multi_accept on`, `worker_connections 2048`, `access_log off`, `tcp_nodelay on`, `keepalive_requests 1000000`, `client_header_timeout 2s`, direct in-memory `return 200`.
  - `Node.js v24.21.0`: `node:http` with pre-allocated `Buffer` responses, `TCP_NODELAY`, `keepAliveTimeout = 15000`, `headersTimeout = 2000`, OpenSSL `crypto.createHash('sha256')` for `/proof`.
  - `Python 3.12.3`: stdlib `http.server.ThreadingHTTPServer` (`protocol_version = "HTTP/1.1"`, `TCP_NODELAY`, `daemon_threads = True`, silent logging, `timeout = 2.0`, OpenSSL `hashlib.sha256` for `/proof`).
- **Load Tools:**
  1. `bench/wrk_lite.c` (`gcc -O3 -pthread`, 5 `epoll` worker threads, 0.5 s warmup + 3.0 s timed measure, 1-µs latency histogram, strict HTTP `200 OK` + exact body verification on every reply).
  2. Standard Ubuntu `/usr/bin/ab` (`ApacheBench 2.3`, `-k -t 3`) cross-check.

### Box B — Real Raspberry Pi 5 (`hub`, 1 Core + 128 MiB Cap)
- **Kernel:** `Linux hub 7.0.0-1023-raspi #23-Ubuntu SMP PREEMPT_DYNAMIC aarch64` (`4× Cortex-A76 @ 2.40 GHz`, 8 GB RAM).
- **Production Safety Isolation:** `hub` serves live production `https://www.aienos.com/` and `https://interplane.io/`. CPUs `0–1`, system nginx, and ports `80/443` were never touched.
  - Server strictly pinned to `CPU 3` (`taskset -c 3`) under cgroup v2 `MemoryMax=128M`.
  - Load generator (`wrk_lite_static`, 1 thread) pinned to `CPU 2` (`taskset -c 2`), 0.4 s warmup + 3.0 s measure per arm.
  - Ephemeral ports `18711–18714` only; staging directory `/tmp/omega-httpd-pi` removed immediately afterward.
  - **Live Site Verification:** `https://www.aienos.com/` → `HTTP/2 200` (before & after); `https://interplane.io/` → `HTTP/2 200` (before & after); ports `18711–18714` verified closed.
- **Installed Pi Baselines:** `nginx/1.28.3 (Ubuntu)`, `Node.js v22.18.0`, `Python 3.14.4`.

---

## 3. Binary Footprint, Cold Startup & Peak Memory (`MEASURED_DGX_SPARK_GRACE_A64`)

| Metric | Pure-OM-2 `omega-httpd` | `nginx/1.24.0` | `Node.js v24.21` | `Python 3.12.3` |
|---|---:|---:|---:|---:|
| **Executable Size** | **`32,620 B`** (`31.9 KiB`, static) | `1,338,416 B` (`1.28 MiB`, dyn) | `122,893,672 B` (`117.2 MiB`, dyn) | `7,845,048 B` (`7.48 MiB`, dyn) |
| **Size Ratio vs Omega** | `1.00×` | `41.03×` larger | `3,767.4×` larger | `240.50×` larger |
| **Bare Cold Start (median / min, 7 runs)** | **`1.456 ms`** (`1.274 ms`) | `3.103 ms` (`2.666 ms`) | `39.430 ms` (`37.509 ms`) | `24.229 ms` (`23.900 ms`) |
| **Cgroup-Scoped Cold Start (`systemd-run`, median)** | **`20.610 ms`** | `20.755 ms` | `59.234 ms` | `41.686 ms` |
| **Idle `VmRSS` (after boot)** | **`104 KB`** (`0.10 MiB`) | `9,716 KB` (`9.49 MiB`) | `59,936 KB` (`58.53 MiB`) | `19,276 KB` (`18.82 MiB`) |
| **Peak `VmHWM` (`C=1..512` flood)** | **`2,184 KB`** (`2.13 MiB`) | `9,968 KB` (`9.73 MiB`) | `96,280 KB` (`94.02 MiB`) | `36,948 KB` (`36.08 MiB`) |
| **Peak `VmHWM` (incl. `/proof` & `C=1024`)** | **`4,316 KB`** (`4.21 MiB`) | `10,140 KB` (`9.90 MiB`) | `161,884 KB` (`158.09 MiB`) | `41,116 KB` (`40.15 MiB`) |

*Note: `nginx` memory sums both master + worker processes (`2` PIDs). `omega-httpd` runs as a single process (`1` thread, `0` heap allocations; static BSS pages fault in lazily at `4 KiB` per active connection).*

---

## 4. DGX Spark 1-vCPU (`CPU 6`, `512 MiB`) Throughput & Latency (`wrk_lite`, CPUs `10–14`)

### 4.1 `/json` Endpoint (`{"message":"Hello, World!"}`, 27-byte JSON body)

| Conns (`C`) | `omega-httpd` RPS (`p50` / `p99` / `max`, errs) | `nginx/1.24` RPS (`p50` / `p99` / `max`, errs) | `Node.js v24` RPS (`p50` / `p99` / `max`, errs) | `Python 3.12` RPS (`p50` / `p99` / `max`, errs) |
|---:|---|---|---|---|
| **`1`** | `44,620` (`20` / `44` / `3,474 µs`, `0`) | **`45,114`** (`20` / `38` / `4,643 µs`, `0`) | `41,080` (`22` / `60` / `3,479 µs`, `0`) | `24,928` (`37` / `68` / `3,625 µs`, `0`) |
| **`16`** | **`154,032`** (`91` / `204` / `3,304 µs`, `0`) | `138,220` (`115` / `134` / `3,778 µs`, `0`) | `91,871` (`160` / `350` / `4,010 µs`, `0`) | `36,842` (`434` / `785` / `4,375 µs`, `0`) |
| **`64`** | **`161,045`** (`389` / `783` / `4,562 µs`, `0`) | `148,457` (`432` / `491` / `1,493 µs`, `0`) | `94,436` (`671` / `1,210` / `4,320 µs`, `0`) | `36,752` (`1,718` / `3,043` / `62,282 µs`, `0`) |
| **`256`** | **`174,051`** (`1,473` / `2,754` / `5,681 µs`, `0`) | `160,753` (`1,601` / `1,804` / `5,161 µs`, `0`) | `88,043` (`2,877` / `3,382` / `9,661 µs`, `0`) | `34,149` (`5,674` / `52,294` / `2,281,316 µs`, `0`) |
| **`512`** | **`182,591`** (`2,808` / `4,745` / `7,293 µs`, `0`) | `164,436` (`3,117` / `3,488` / `6,603 µs`, `0`) | `75,884` (`6,584` / `10,448` / `1,036,371 µs`, `0`) | `33,374` (`6,220` / `27,251` / `2,981,847 µs`, `244` = `0.24%`) |
| **`1024`** *(ceiling probe)* | **`182,017`** (`5,609` / `7,236` / `484,194 µs`, **`1` = `0.0002%`**) | `149,235` (`6,865` / `7,588` / `10,556 µs`, **`0`**) | `70,465` (`10,828` / `13,246` / `3,020,225 µs`, `160` = `0.076%`) | *omitted (already dropping at `C=512`)* |

- At `C=512` `/json`: `omega-httpd` leads `nginx` by **`+11.0%`** (`1.11×`), `Node.js` by **`2.41×`**, and `Python 3` by **`5.47×`** with `0` errors and `2,184 KB` peak RSS.
- At `C=1` `/json`: `nginx` (`45,114 RPS`) slightly edged `omega-httpd` (`44,620 RPS`, `-1.1%`, within run-to-run noise; `p50` tied at `20 µs`).

### 4.2 `/plaintext` Endpoint (`Hello, World!`, 13-byte text body)

| Conns (`C`) | `omega-httpd` RPS (`p50` / `p99` / `max`, errs) | `nginx/1.24` RPS (`p50` / `p99` / `max`, errs) | `Node.js v24` RPS (`p50` / `p99` / `max`, errs) | `Python 3.12` RPS (`p50` / `p99` / `max`, errs) |
|---:|---|---|---|---|
| **`1`** | **`46,335`** (`20` / `30` / `4,004 µs`, `0`) | `45,554` (`21` / `38` / `3,735 µs`, `0`) | `41,305` (`22` / `60` / `3,093 µs`, `0`) | `23,242` (`38` / `122` / `4,122 µs`, `0`) |
| **`16`** | **`172,912`** (`81` / `171` / `3,927 µs`, `0`) | `137,227` (`116` / `139` / `3,746 µs`, `0`) | `90,260` (`162` / `372` / `3,449 µs`, `0`) | `36,245` (`441` / `786` / `3,349 µs`, `0`) |
| **`64`** | **`170,666`** (`366` / `737` / `3,640 µs`, `0`) | `148,462` (`434` / `500` / `4,123 µs`, `0`) | `93,324` (`676` / `1,207` / `3,804 µs`, `0`) | `36,709` (`1,726` / `3,507` / `36,898 µs`, `0`) |
| **`256`** | **`190,315`** (`1,339` / `2,535` / `5,257 µs`, `0`) | `162,427` (`1,583` / `1,811` / `5,536 µs`, `0`) | `85,715` (`2,955` / `4,536` / `10,644 µs`, `0`) | `33,320` (`6,128` / `40,825` / `2,868,260 µs`, `0`) |
| **`512`** | **`203,500`** (`2,416` / `4,950` / `6,190 µs`, `0`) | `154,876` (`3,304` / `3,735` / `10,736 µs`, `0`) | `71,869` (`7,050` / `7,923` / `1,077,552 µs`, `0`) | `32,268` (`9,864` / `61,706` / `2,989,695 µs`, `152` = `0.16%`) |

- At `C=512` `/plaintext`: `omega-httpd` hits **`203,500 RPS`** on 1 vCPU — **`+31.4%`** (`1.31×`) ahead of `nginx`, **`2.83×`** ahead of `Node.js`, and **`6.31×`** ahead of `Python 3`.

### 4.3 `/proof` Endpoint (Live FIPS 180-4 SHA-256 Receipt Per Request)

Every request hashes `GET /proof HTTP/1.1|<monotonic_seq>` and returns JSON `{"engine":"...","sha256":"<64-hex>","seq":<N>}`. Stock `nginx` core has no native built-in SHA-256 response generator without `njs`/`lua` modules, so `/proof` compares `omega-httpd` (pure scalar OM-2 `sha256.om`), `Node.js` (OpenSSL ARMv8 hardware SHA2), and `Python 3` (OpenSSL `hashlib.sha256`).

| Conns (`C`) | `omega-httpd` (pure scalar OM-2) | `Node.js v24` (OpenSSL SHA2) | `Python 3.12` (OpenSSL SHA2) |
|---:|---|---|---|
| **`1`** | **`41,078 RPS`** (`p50=23 µs`, `p99=35 µs`, `2,188 KB` HWM) | `40,174 RPS` (`p50=23 µs`, `p99=64 µs`, `108,196 KB` HWM) | `24,102 RPS` (`p50=38 µs`, `p99=83 µs`, `39,852 KB` HWM) |
| **`16`** | **`105,954 RPS`** (`p50=134 µs`, `p99=281 µs`, `2,204 KB` HWM) | `81,073 RPS` (`p50=179 µs`, `p99=407 µs`, `139,408 KB` HWM) | `35,130 RPS` (`p50=456 µs`, `p99=804 µs`, `39,852 KB` HWM) |
| **`64`** | **`109,377 RPS`** (`p50=573 µs`, `p99=1,149 µs`, **`2,272 KB`** HWM) | `82,457 RPS` (`p50=756 µs`, `p99=1,349 µs`, `161,884 KB` HWM) | `35,982 RPS` (`p50=1,768 µs`, `p99=3,081 µs`, `39,852 KB` HWM) |

- At `C=64` `/proof`, pure scalar OM-2 `omega-httpd` outperforms Node.js's hardware-accelerated OpenSSL SHA-256 by **`+32.6%`** (`109,377` vs `82,457 RPS`) while consuming **`71.3×` less peak RAM** (`2.22 MiB` vs `158.1 MiB`), and beats Python 3 by **`3.04×`**.

### 4.4 Independent Standardized Tool Cross-Check: ApacheBench (`/usr/bin/ab -k`, `/json`, 3 s)

| Conns (`C`) | `omega-httpd` RPS (`p50`/`p99` ms, fail) | `nginx/1.24` RPS (`p50`/`p99` ms, fail) | `Node.js v24` RPS (`p50`/`p99` ms, fail) | `Python 3.12`* |
|---:|---|---|---|---|
| **`1`** | **`43,201`** (`0`/`0`, `0`) | `42,657` (`0`/`0`, `0`) | `38,461` (`0`/`0`, `0`) | `0.5*` (`2,002 ms`) |
| **`16`** | **`133,265`** (`0`/`0`, `0`) | `127,552` (`0`/`0`, `0`) | `90,192` (`0`/`0`, `0`) | `4.2*` (`2,003 ms`) |
| **`64`** | **`131,626`** (`0`/`1`, `0`) | `118,994` (`1`/`1`, `0`) | `92,202` (`1`/`1`, `0`) | `16.2*` (`2,005 ms`) |
| **`256`** | **`128,541`** (`2`/`2`, `0`) | `107,768` (`2`/`3`, `0`) | `82,594` (`3`/`4`, `0`) | `64.2*` (`2,014 ms`) |
| **`512`** | **`129,703`** (`4`/`4`, `0`) | `99,067` (`5`/`6`, `0`) | `70,686` (`7`/`8`, `0`) | `128.1*` (`2,026 ms`) |

*\*Honest methodology note on Python `ab -k`: ApacheBench 2.3 sends `HTTP/1.0` with `Connection: Keep-Alive`. Python's stdlib `BaseHTTPRequestHandler` ignores HTTP/1.0 keep-alive and holds the socket until its `2.0 s` read timeout expires before closing, artificially capping `ab -k` to `C / 2.0 s`. Python's true HTTP/1.1 keep-alive throughput (`24,928–36,842 RPS`) is accurately measured by `wrk_lite` in §4.1–§4.2.*

---

## 5. Real Raspberry Pi 5 (`hub`, 1× Cortex-A76 `CPU 3`, `128 MiB` Cap) — `MEASURED_RASPBERRY_PI_5_A76`

| Endpoint & `C` | Pure-OM-2 `omega-httpd` (`32.6 KB`) | `nginx/1.28.3` (`epoll`) | `Node.js v22.18` | `Python 3.14.4` |
|---|---|---|---|---|
| **`/json C=1`** | **`41,944 RPS`** (`p50=23`, `p99=28 µs`, `0` err) | `37,447 RPS` (`26` / `32 µs`, `0`) | `14,302 RPS` (`60` / `231 µs`, `0`) | `10,041 RPS` (`97` / `123 µs`, `0`) |
| **`/json C=16`** | **`135,830 RPS`** (`p50=95`, `p99=203 µs`, `0` err) | `90,608 RPS` (`175` / `194 µs`, `0`) | `15,255 RPS` (`990` / `1,349 µs`, `0`) | `10,995 RPS` (`1,443` / `3,378 µs`, `0`) |
| **`/json C=64`** | **`137,223 RPS`** (`p50=416`, `p99=849`, **`max=984 µs`**, `0` err) | `91,526 RPS` (`697` / `734` / `3,499 µs`, `0`) | `14,722 RPS` (`4,300` / `4,597` / `5,407 µs`, `0`) | `9,810 RPS` (`6,333` / `24,567` / `111,214 µs`, `0`) |
| **`/plaintext C=1`** | **`41,803 RPS`** (`p50=23`, `p99=28 µs`, `0` err) | `37,270 RPS` (`26` / `32 µs`, `0`) | `15,453 RPS` (`61` / `155 µs`, `0`) | `9,911 RPS` (`97` / `140 µs`, `0`) |
| **`/plaintext C=16`** | **`135,312 RPS`** (`p50=101`, `p99=210 µs`, `0` err) | `89,788 RPS` (`176` / `214 µs`, `0`) | `15,408 RPS` (`1,012` / `1,247 µs`, `0`) | `11,030 RPS` (`1,440` / `3,305 µs`, `0`) |
| **`/plaintext C=64`** | **`135,793 RPS`** (`p50=431`, `p99=876`, **`max=1,046 µs`**, `0` err) | `80,678 RPS` (`749` / `1,304` / `4,489 µs`, `0`) | `14,510 RPS` (`4,394` / `5,777` / `10,979 µs`, `0`) | `9,829 RPS` (`6,293` / `24,995` / `186,359 µs`, `0`) |
| **Peak `VmHWM` RAM** | **`356 KB`** (`0.35 MiB`) | `14,808 KB` (`14.46 MiB`) | `73,852 KB` (`72.12 MiB`) | `50,144 KB` (`48.97 MiB`) |

On a real $60–$80 Raspberry Pi 5 (1× Cortex-A76 core), the advantage of a `32.6 KiB` L1I-resident static OM-2 server widens dramatically: **`+49.9%` to `+68.3%` faster than `nginx/1.28.3`**, **`9.32×` faster than Node.js** (`207×` less RAM), and **`13.99×` faster than Python 3.14** (`141×` less RAM), holding `< 1.05 ms` worst-case latency across >400,000 requests at `C=64`.

---

## 6. 100% Honest Losses, Architectural Ceilings & Caveats

1. **Nginx `epoll` wins `p99` tail latency at `C=16..512` (Spark) and `C=64` (Pi `/json`):**
   - On DGX Spark `/json`, Nginx's `epoll` delivered tighter `p99` tail latency (`134 µs` vs `204 µs` at `C=16`; `491 µs` vs `783 µs` at `C=64`; `1,804 µs` vs `2,754 µs` at `C=256`; `3,488 µs` vs `4,745 µs` at `C=512`).
   - Root cause: `omc` exposes `pollfds` (`ppoll`, O(C) array scan, max 1,024 fds) rather than `epoll_wait` (O(ready) FIFO queue), and `omega-httpd` scans active slots in reverse index order (`nconns` down to `1`) for safe O(1) swap-removal, creating mild slot-index priority skew under heavy saturation.
2. **Hard `1,023`-Connection Concurrency Cap (`C=1024` saturation proof):**
   - `omc`'s `pollfds` host word enforces an `8,192`-byte (`1,024 × 8 B` `struct pollfd`) bounds check, giving `omega-httpd` a strict ceiling of `1` listener + `1,023` simultaneous active client sockets.
   - Measured honestly at `C=1024`: `omega-httpd` sustained `182,017 RPS` on the 1,023 active slots (`4,316 KB` RAM) while the 1,024th socket waited in the kernel accept backlog and logged **`1` timeout (`0.0002%`)**, whereas Nginx (`epoll`, `worker_connections 2048`) handled all `1,024` connections with **`0` errors** (`149,235 RPS`). Scaling past `1,023` persistent sockets in Omega requires either `SO_REUSEPORT` multi-worker sharding or adding `epoll` host words to `omc`.
3. **Wire Response Length Difference (`Date:` header):**
   - `omega-httpd` emits pre-rendered `143 B` (`/json`) and `123 B` (`/plaintext`) HTTP/1.1 responses without a dynamic RFC 9110 `Date:` header, whereas Nginx emits a formatted `Date: ... GMT` header (`174 B` `/json`, `154 B` `/plaintext`, +31 bytes per reply). That 31-byte wire difference plus Nginx's general-purpose config/filter pipeline both contribute to `omega-httpd`'s RPS lead.
4. **Single-Core Scope & Feature Surface:**
   - `omega-httpd` is a focused HTTP/1.1 `GET`/`HEAD` API server (`/plaintext`, `/json`, `/health`, `/proof`) with no built-in TLS 1.3, HTTP/2, static filesystem serving, or reverse-proxy engine. Nginx is a full-featured production web server and reverse proxy.
5. **Loopback & Shared-Host Conditions:**
   - All runs used Linux loopback (`127.0.0.1`) with explicit core separation (`CPU 6` vs `CPUs 10–14` on Spark; `CPU 3` vs `CPU 2` on Pi 5) while sibling cores ran normal host services; `C=1` variance between `omega-httpd` and `nginx` (`~1%`) falls within normal single-core jitter.
