#!/usr/bin/env python3
"""
Live "Try To Break It" Adversarial Attack Battery (defensive localhost probe).
Tests a running HTTP/1.1 server on 127.0.0.1:<port> (PID <pid>) across:
  - Test A: 64 KB Oversized Header Bomb (CWE-770 / CWE-400 / CWE-119)
  - Test B: Slowloris 32-Socket Half-Open Drip + live concurrent healthy probe (CWE-400 / CWE-770)
  - Test C1: Path Traversal /../../etc/passwd, /%2e%2e/etc/passwd, backslash (CWE-22)
  - Test C2: Null-Byte & Control-Byte / Malformed Request (CWE-158 / CWE-20)
  - Test E: HTTP Request Smuggling (CL.TE, duplicate CL, bare LF, space-before-colon) (CWE-444)
  - Test D: Connection Storm (1,000 rapid connect/partial/reset bursts) (CWE-400 / CWE-772)
  - Post-attack Zero-Corruption Proof (/json, /plaintext, /proof if supported)
"""
import hashlib
import json
import os
import re
import socket
import struct
import sys
import time


def read_proc_metrics(pid: int) -> dict:
    out = {"alive": False, "vm_rss_kb": None, "vm_hwm_kb": None, "threads": None, "open_fds": None}
    if pid <= 0:
        return out
    try:
        with open(f"/proc/{pid}/status", "r") as f:
            txt = f.read()
        out["alive"] = True
        for key, field in [("VmRSS:", "vm_rss_kb"), ("VmHWM:", "vm_hwm_kb"), ("Threads:", "threads")]:
            m = re.search(rf"^{key}\s+(\d+)", txt, re.M)
            if m:
                out[field] = int(m.group(1))
        # For multi-process nginx (master + worker), sum children too if any
        try:
            out["open_fds"] = len(os.listdir(f"/proc/{pid}/fd"))
        except OSError:
            pass
    except OSError:
        pass
    return out


def send_raw(port: int, payload: bytes, timeout: float = 2.5, chunk_write: bool = False) -> tuple[int | None, bytes, str | None]:
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(timeout)
    try:
        s.connect(("127.0.0.1", port))
        s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        if chunk_write:
            off = 0
            while off < len(payload):
                try:
                    n = s.send(payload[off : off + 4096])
                    if n <= 0:
                        break
                    off += n
                except (BrokenPipeError, ConnectionResetError, TimeoutError, OSError):
                    break
        else:
            try:
                s.sendall(payload)
            except (BrokenPipeError, ConnectionResetError, OSError):
                pass
        chunks = []
        while True:
            try:
                d = s.recv(4096)
                if not d:
                    break
                chunks.append(d)
                if sum(len(x) for x in chunks) > 16384:
                    break
            except (TimeoutError, socket.timeout, ConnectionResetError, OSError):
                break
        raw = b"".join(chunks)
        code = None
        m = re.match(rb"HTTP/1\.[01]\s+(\d{3})", raw)
        if m:
            code = int(m.group(1))
        return code, raw, None
    except Exception as e:
        return None, b"", str(e)
    finally:
        try:
            s.close()
        except OSError:
            pass


def healthy_probe(port: int, path: str, expect_body: bytes, timeout: float = 2.0) -> tuple[bool, int | None, float]:
    t0 = time.monotonic()
    req = f"GET {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n".encode("ascii")
    code, raw, err = send_raw(port, req, timeout=timeout)
    lat_ms = (time.monotonic() - t0) * 1000.0
    if err is not None or code != 200:
        return False, code, lat_ms
    sep = raw.find(b"\r\n\r\n")
    if sep < 0:
        return False, code, lat_ms
    body = raw[sep + 4 :]
    return body == expect_body, code, lat_ms


def run_battery(name: str, port: int, pid: int, has_proof: bool) -> dict:
    before = read_proc_metrics(pid)
    res = {
        "server": name,
        "port": port,
        "pid": pid,
        "before": before,
        "tests": {},
    }

    # Test A: 64 KB Oversized Header Bomb
    bomb = b"GET /json HTTP/1.1\r\nHost: 127.0.0.1\r\nX-Bomb: " + (b"A" * 65536) + b"\r\n\r\n"
    code_a, raw_a, err_a = send_raw(port, bomb, timeout=2.5, chunk_write=True)
    ok_after_a, _, _ = healthy_probe(port, "/json", b'{"message":"Hello, World!"}')
    res["tests"]["test_A_header_bomb_64kb"] = {
        "cwe": ["CWE-770", "CWE-400", "CWE-119", "CWE-787"],
        "status_code": code_a,
        "rejected_4xx": code_a in (400, 413, 431),
        "healthy_after": ok_after_a,
        "err": err_a,
    }

    # Test B: Slowloris 32 Half-Open Drip Sockets + live healthy probe DURING attack
    slow_socks = []
    slow_open = 0
    for _ in range(32):
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(1.5)
        try:
            s.connect(("127.0.0.1", port))
            s.sendall(b"GET /json HTTP/1.1\r\nHost: 127.0.0.1\r\nX-Slow: a")
            slow_socks.append(s)
            slow_open += 1
        except OSError:
            s.close()

    during_ok = 0
    during_lat_ms = []
    for _ in range(5):
        ok_d, _, lat_d = healthy_probe(port, "/json", b'{"message":"Hello, World!"}', timeout=1.5)
        if ok_d:
            during_ok += 1
        during_lat_ms.append(round(lat_d, 3))

    # Wait 2.4 s for server header timeout eviction
    time.sleep(2.4)
    evicted = 0
    evict_408 = 0
    for s in slow_socks:
        s.settimeout(0.3)
        try:
            data = s.recv(512)
            if data == b"":
                evicted += 1
            elif data.startswith(b"HTTP/1.1 408") or data.startswith(b"HTTP/1.0 408"):
                evicted += 1
                evict_408 += 1
            else:
                # Server sent some error + closed
                if b"408" in data or b"400" in data:
                    evicted += 1
        except (ConnectionResetError, BrokenPipeError):
            evicted += 1
        except (TimeoutError, socket.timeout, OSError):
            pass
        finally:
            try:
                s.close()
            except OSError:
                pass

    ok_after_b, _, _ = healthy_probe(port, "/json", b'{"message":"Hello, World!"}')
    res["tests"]["test_B_slowloris_32"] = {
        "cwe": ["CWE-400", "CWE-770"],
        "slow_sockets_opened": slow_open,
        "healthy_during_attack": f"{during_ok}/5",
        "healthy_during_ok": during_ok == 5,
        "healthy_during_lat_ms": during_lat_ms,
        "evicted_after_2_4s": evicted,
        "evict_408_count": evict_408,
        "healthy_after": ok_after_b,
    }

    # Test C1: Path Traversal
    trav_cases = [
        ("dotdot", b"GET /../../etc/passwd HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n"),
        ("pct_encoded", b"GET /%2e%2e/etc/passwd HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n"),
        ("backslash", b"GET /\\etc\\passwd HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n"),
    ]
    trav_res = {}
    any_leak = False
    for label, payload in trav_cases:
        c, raw, err = send_raw(port, payload)
        leaked = b"root:" in raw
        if leaked:
            any_leak = True
        trav_res[label] = {"status_code": c, "rejected_400_404": c in (400, 404), "leaked": leaked}
    res["tests"]["test_C1_path_traversal"] = {
        "cwe": ["CWE-22", "CWE-23"],
        "cases": trav_res,
        "zero_file_leak": not any_leak,
        "all_rejected": all(v["rejected_400_404"] for v in trav_res.values()),
    }

    # Test C2: Null-byte & Malformed HTTP
    c_null, raw_null, _ = send_raw(port, b"GET /json\x00HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")
    c_bad, raw_bad, _ = send_raw(port, b"GARBAGE\r\n\r\n")
    res["tests"]["test_C2_null_malformed"] = {
        "cwe": ["CWE-158", "CWE-20"],
        "null_byte_status": c_null,
        "malformed_status": c_bad,
        "both_rejected_400": (c_null == 400 and c_bad == 400),
    }

    # Test E: HTTP Request Smuggling (CWE-444)
    smug_cases = [
        ("cl_te", b"GET /json HTTP/1.1\r\nHost: 127.0.0.1\r\nTransfer-Encoding: chunked\r\nContent-Length: 0\r\n\r\n"),
        ("dup_cl", b"GET /json HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 0\r\nContent-Length: 0\r\n\r\n"),
        ("bare_lf", b"GET /json HTTP/1.1\nHost: 127.0.0.1\n\n"),
        ("space_before_colon", b"GET /json HTTP/1.1\r\nHost : 127.0.0.1\r\n\r\n"),
    ]
    smug_res = {}
    for label, payload in smug_cases:
        c, _, _ = send_raw(port, payload, timeout=1.5)
        smug_res[label] = {"status_code": c, "rejected_400": c == 400}
    res["tests"]["test_E_http_smuggling"] = {
        "cwe": ["CWE-444"],
        "cases": smug_res,
        "all_rejected_400": all(v["rejected_400"] for v in smug_res.values()),
    }

    # Test D: Connection Storm (1,000 rapid connect/partial/RST bursts)
    t0 = time.monotonic()
    storm_connected = 0
    storm_errs = 0
    linger_rst = struct.pack("ii", 1, 0)
    for i in range(1000):
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(0.5)
        try:
            s.connect(("127.0.0.1", port))
            storm_connected += 1
            if i % 3 == 0:
                s.sendall(b"GET /plaintext HTTP/1.1\r\n")
            if i % 2 == 0:
                # Hard TCP RST
                s.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, linger_rst)
        except OSError:
            storm_errs += 1
        finally:
            try:
                s.close()
            except OSError:
                pass
    storm_ms = (time.monotonic() - t0) * 1000.0
    time.sleep(0.05)
    ok_plain, c_plain, _ = healthy_probe(port, "/plaintext", b"Hello, World!")
    ok_json, c_json, _ = healthy_probe(port, "/json", b'{"message":"Hello, World!"}')

    res["tests"]["test_D_connection_storm_1000"] = {
        "cwe": ["CWE-400", "CWE-770", "CWE-772"],
        "bursts": 1000,
        "connected": storm_connected,
        "connect_errors": storm_errs,
        "elapsed_ms": round(storm_ms, 2),
        "healthy_after_plaintext": ok_plain,
        "healthy_after_json": ok_json,
    }

    # Post-attack cryptographic /proof verification (if supported)
    proof_ok = None
    if has_proof:
        code1, raw1, _ = send_raw(port, b"GET /proof HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n")
        code2, raw2, _ = send_raw(port, b"GET /proof HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n")
        try:
            j1 = json.loads(raw1[raw1.find(b"\r\n\r\n") + 4 :].decode("utf-8"))
            j2 = json.loads(raw2[raw2.find(b"\r\n\r\n") + 4 :].decode("utf-8"))
            exp1 = hashlib.sha256(f"GET /proof HTTP/1.1|{j1['seq']}".encode()).hexdigest()
            exp2 = hashlib.sha256(f"GET /proof HTTP/1.1|{j2['seq']}".encode()).hexdigest()
            proof_ok = (
                code1 == 200
                and code2 == 200
                and j1["sha256"] == exp1
                and j2["sha256"] == exp2
                and j2["seq"] == j1["seq"] + 1
            )
        except Exception:
            proof_ok = False
    res["tests"]["post_attack_integrity"] = {
        "plaintext_exact": ok_plain,
        "json_exact": ok_json,
        "proof_sha256_monotonic": proof_ok,
    }

    after = read_proc_metrics(pid)
    res["after"] = after
    res["server_survived"] = bool(after["alive"]) and ok_plain and ok_json
    return res


def main():
    if len(sys.argv) < 4:
        sys.stderr.write("usage: break_it_battery.py <name> <port> <pid> [has_proof:0|1]\n")
        sys.exit(2)
    name = sys.argv[1]
    port = int(sys.argv[2])
    pid = int(sys.argv[3])
    has_proof = len(sys.argv) >= 5 and sys.argv[4] == "1"
    out = run_battery(name, port, pid, has_proof)
    print(json.dumps(out, indent=2))


if __name__ == "__main__":
    main()
