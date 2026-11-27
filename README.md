# `omega-httpd` — The "$20 Cheap Server" Standardized API Flood & Break-It Benchmark

A **`32.6 KiB` (`32,620 B`) pure seeded OM-2** static AArch64 HTTP/1.1 API server — zero C, zero libc, zero heap allocation, zero dependencies — benchmarked head-to-head against **Nginx**, **Node.js**, and **Python 3** inside strictly capped 1-vCPU boxes on **DGX Spark (`CPU 6`, `512 MiB` cgroup v2)** and a real **Raspberry Pi 5 (`CPU 3`, `128 MiB` cgroup v2)**, then hammered with a live CWE/CVE adversarial attack battery.

- **Full Hardware Benchmark Receipt:** [`docs/evidence/RECEIPT.md`](docs/evidence/RECEIPT.md)
- **MITRE CWE / CVE / CISA KEV Security Receipt:** [`docs/evidence/CWE-CVE-SECURITY-RECEIPT.md`](docs/evidence/CWE-CVE-SECURITY-RECEIPT.md)
- **Raw Machine-Readable Data:** [`docs/evidence/results.json`](docs/evidence/results.json)
- **Cryptographic Checksums (`shasum -a 256 -c`):** [`docs/evidence/SHA256SUMS.txt`](docs/evidence/SHA256SUMS.txt)

---

## Headline Results (100% Hardware-Measured)

### 1. DGX Spark — 1-vCPU Cheap-VPS Box (`CPU 6` Cortex-X925, `512 MiB` cgroup v2, clients on A725 `CPUs 10–14`)

| Server (1 vCPU, `512 MiB` Cap) | Binary Size | Bare Cold Start | Idle / Peak RAM (`C<=512`) | `/json` `C=512` (`wrk_lite`) | `/plaintext` `C=512` (`wrk_lite`) | `/proof` SHA-256 `C=64` | `ab -k /json` `C=512` |
|---|---:|---:|---:|---:|---:|---:|---:|
| **Pure-OM-2 `omega-httpd`** | **`32.6 KiB`** (static) | **`1.46 ms`** | **`104 KB` / `2.13 MiB`** | **`182,591 RPS`** (`0` err) | **`203,500 RPS`** (`0` err) | **`109,377 RPS`** (`2.2 MiB`) | **`129,703 RPS`** (`0` fail) |
| **`nginx/1.24.0`** (`epoll`, 1 worker) | `1.28 MiB` (dyn) | `3.10 ms` | `9.49` / `9.73 MiB` | `164,436 RPS` (`0` err) | `154,876 RPS` (`0` err) | *N/A (no core SHA-256)* | `99,067 RPS` (`0` fail) |
| **`Node.js v24.21.0`** (`node:http`) | `117.2 MiB` (dyn) | `39.43 ms` | `58.5` / `94.0 MiB` | `75,884 RPS` (`0` err, `1.04 s` max) | `71,869 RPS` (`0` err, `1.08 s` max) | `82,457 RPS` (`158.1 MiB`) | `70,686 RPS` (`0` fail) |
| **`Python 3.12.3`** (`ThreadingHTTPServer`) | `7.48 MiB` (dyn) | `24.23 ms` | `18.8` / `36.1 MiB` | `33,374 RPS` (`244` errs, `2.98 s` max) | `32,268 RPS` (`152` errs, `2.99 s` max) | `35,982 RPS` (`38.9 MiB`) | `128 RPS`* *(HTTP/1.0 KA)* |

### 2. Real Raspberry Pi 5 (`hub` — 1× Cortex-A76 `CPU 3`, `128 MiB` cgroup v2, client on `CPU 2`)

The exact same `32,620 B` static AArch64 ELF ran unmodified on Raspberry Pi 5 while live production sites (`www.aienos.com`, `interplane.io`) stayed `HTTP/2 200` on CPUs `0–1`:

| Server (Pi 5, 1× Cortex-A76, `128 MiB` Cap) | `/json` `C=1` | `/json` `C=64` | `/plaintext` `C=64` | Peak `VmHWM` RAM |
|---|---:|---:|---:|---:|
| **Pure-OM-2 `omega-httpd` (`32.6 KiB`)** | **`41,944 RPS`** (`23 µs`) | **`137,223 RPS`** (`p50=416 µs`, `max=984 µs`) | **`135,793 RPS`** (`max=1,046 µs`) | **`356 KB`** (`0.35 MiB`) |
| **`nginx/1.28.3`** (`epoll`, 1 worker) | `37,447 RPS` (`26 µs`) | `91,526 RPS` (`p50=697 µs`, `p99=734 µs`) | `80,678 RPS` (`p50=749 µs`) | `14,808 KB` (`14.46 MiB`) |
| **`Node.js v22.18.0`** | `14,302 RPS` (`60 µs`) | `14,722 RPS` (`p50=4,300 µs`) | `14,510 RPS` (`p50=4,394 µs`) | `73,852 KB` (`72.12 MiB`) |
| **`Python 3.14.4`** | `10,041 RPS` (`97 µs`) | `9,810 RPS` (`p50=6,333 µs`) | `9,829 RPS` (`p50=6,293 µs`) | `50,144 KB` (`48.97 MiB`) |

- On a real Raspberry Pi 5 core, `omega-httpd` runs **`1.50×–1.68×` faster than `nginx/1.28.3`** (`41.6×` less RAM), **`9.32×` faster than Node.js** (`207×` less RAM), and **`13.99×` faster than Python 3.14** (`141×` less RAM).

### 3. "Try To Break It" Adversarial Stress Battery (`CWE-22 / 20 / 119 / 400 / 444 / 770 / 772`)

- **Pure-OM-2 `bin/httpd-gate`:** **`GATE PASS gates=9 pass=9 fail=0`** (`0` crashes, `0` leaked FDs `4 -> 4`, `VmHWM = 240 KB`).
- **Live 4-server attack comparison (`scripts/break_it_battery.py`):**
  - `omega-httpd`: **`431`** on 64 KB header bomb, **`5/5` live `200 OK`** during 32-socket Slowloris + **`32/32` evicted with `408`**, **`400`** on all path traversals & null-byte injections, **`4/4` `400`** on HTTP Request Smuggling (`CL.TE`, duplicate `Content-Length`, bare `LF`, space-before-colon), **`1,000/1,000`** connection RST storm survived with exact `/plaintext`, `/json`, and monotonic FIPS 180-4 `/proof` SHA-256 receipts (`VmHWM = 236 KB`, `0` leaked FDs).
  - By contrast, `nginx/1.24.0` accepted bare-`LF` smuggling (`200 OK`), `Node.js v24` evicted `0/32` Slowloris sockets within `2.4 s` and spiked to `70.5 MiB` RSS, and `Python 3.12` accepted all `4/4` `CWE-444` smuggling payloads with `200 OK`. See [`docs/evidence/CWE-CVE-SECURITY-RECEIPT.md`](docs/evidence/CWE-CVE-SECURITY-RECEIPT.md).

---

## Honest Trade-Offs & Where Nginx Wins

1. **Tighter `p99` tail latency under saturation:** Nginx's `epoll` wins `p99` latency at `C=16..512` on DGX Spark (`134–3,488 µs` vs `204–4,745 µs` on `/json`) and `C=64` on Raspberry Pi 5 (`734 µs` vs `849 µs`), because `omc` currently exposes `pollfds` (`ppoll`, O(C) scan) rather than `epoll_wait` (O(ready) FIFO).
2. **Hard `1,023`-connection ceiling:** `omc`'s `pollfds` bounds check caps the poll slice at `8,192 B` (`1,024` fds = `1` listener + `1,023` clients). At `C=1024`, `omega-httpd` sustained `182,017 RPS` (`4.21 MiB` RAM) with **`1` timeout (`0.0002%`)** on the 1,024th socket, whereas Nginx (`worker_connections 2048`) handled all `1,024` connections with **`0` errors** (`149,235 RPS`).
3. **Wire bytes & feature scope:** `omega-httpd` emits pre-rendered `143 B` (`/json`) and `123 B` (`/plaintext`) responses without a dynamic `Date:` header (Nginx includes `Date:`, +31 B), and is a specialized HTTP/1.1 `GET`/`HEAD` API server without built-in TLS 1.3, HTTP/2, static file serving, or reverse-proxy capabilities.

---

## Architecture & Repository Layout

- [`om/omega_httpd.om`](om/omega_httpd.om) — Pure seeded OM-2 non-blocking `pollfds` HTTP/1.1 server (`Keep-Alive`, pipelining, `TCP_NODELAY`, `SO_REUSEADDR`/`SO_REUSEPORT`, `MSG_NOSIGNAL`, O(1) swap-remove connection table, `2.0 s` Slowloris header deadline, RFC 9112 smuggling & traversal guards, live `/proof` SHA-256 receipts).
- [`om/sha256.om`](om/sha256.om) — Verbatim `seed/ng/sha256.om` FIPS 180-4 SHA-256 (`d1493267...`).
- [`om/httpd_gate.om`](om/httpd_gate.om) — Pure seeded OM-2 9-gate live functional & adversarial test suite (`bin/httpd-gate`).
- [`bench/wrk_lite.c`](bench/wrk_lite.c) — Multi-threaded Linux `epoll` HTTP/1.1 keep-alive load generator with 1-µs latency histogram and strict body verification.
- [`configs/nginx_bench.conf.tmpl`](configs/nginx_bench.conf.tmpl), [`bench/server_node.mjs`](bench/server_node.mjs), [`bench/server_python.py`](bench/server_python.py) — Fair isolated single-core baselines.
- [`scripts/build.sh`](scripts/build.sh), [`scripts/break_it_battery.py`](scripts/break_it_battery.py), [`scripts/run_spark_bench.py`](scripts/run_spark_bench.py), [`scripts/run_pi_bench.py`](scripts/run_pi_bench.py) — Reproducible build, attack, and benchmark runners.

## Quick Start (Linux AArch64)

```bash
# 1. Build pure-OM-2 static ELFs with pinned seed/out/omc (28fca13d...)
bash scripts/build.sh

# 2. Run server on ephemeral port 18701 and verify all 9 security + functional gates
taskset -c 6 ./bin/omega-httpd 18701 &
SRV_PID=$!
./bin/httpd-gate 18701
kill "$SRV_PID"

# 3. Verify evidence bundle integrity
shasum -a 256 -c docs/evidence/SHA256SUMS.txt
```
