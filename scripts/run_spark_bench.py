#!/usr/bin/env python3
"""
Master DGX Spark 1-vCPU ("$20 Cheap Server") Benchmark & Break-It Suite.
- Every server pinned strictly to Cortex-X925 CPU 6 + 512 MB cgroup v2 cap (MemoryMax=512M).
- Every load generator pinned strictly to Cortex-A725 CPUs 10-14.
- Ephemeral ports 18701-18704 only (never touches port 80/443 or system nginx).
"""
import json
import os
import re
import shutil
import signal
import socket
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
BIN = ROOT / "bin"
BENCH = ROOT / "bench"
CONFIGS = ROOT / "configs"
SCRIPTS = ROOT / "scripts"
NGINX_TMP = Path("/tmp/omega-nginx-bench")

SERVER_CPU = "6"
CLIENT_CPUS = "10-14"
MEM_CAP = "512M"

PORTS = {
    "omega-httpd": 18701,
    "nginx": 18702,
    "node": 18703,
    "python3": 18704,
}


def wait_port_ready(port: int, timeout_s: float = 5.0) -> float:
    t0 = time.monotonic()
    deadline = t0 + timeout_s
    req = f"GET /health HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n".encode()
    while time.monotonic() < deadline:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(0.2)
        try:
            s.connect(("127.0.0.1", port))
            s.sendall(req)
            data = s.recv(256)
            if b"200 OK" in data:
                return (time.monotonic() - t0) * 1000.0
        except OSError:
            pass
        finally:
            s.close()
        time.sleep(0.005)
    raise RuntimeError(f"port {port} did not become ready in {timeout_s}s")


def get_tree_pids(root_pid: int) -> list[int]:
    pids = []
    try:
        # Walk /proc to collect root_pid and descendants
        children = {}
        for entry in os.listdir("/proc"):
            if not entry.isdigit():
                continue
            p = int(entry)
            try:
                with open(f"/proc/{p}/stat", "r") as f:
                    st = f.read()
                rparen = st.rfind(")")
                fields = st[rparen + 2 :].split()
                ppid = int(fields[1])
                children.setdefault(ppid, []).append(p)
            except OSError:
                continue
        stack = [root_pid]
        seen = set()
        while stack:
            cur = stack.pop()
            if cur in seen or not os.path.exists(f"/proc/{cur}"):
                continue
            seen.add(cur)
            pids.append(cur)
            stack.extend(children.get(cur, []))
    except OSError:
        pass
    return pids


def sample_tree_mem(root_pid: int) -> dict:
    pids = get_tree_pids(root_pid)
    rss = 0
    hwm = 0
    threads = 0
    fds = 0
    for p in pids:
        try:
            with open(f"/proc/{p}/status", "r") as f:
                txt = f.read()
            for key, var in [("VmRSS:", "rss"), ("VmHWM:", "hwm"), ("Threads:", "thr")]:
                m = re.search(rf"^{key}\s+(\d+)", txt, re.M)
                if m:
                    val = int(m.group(1))
                    if var == "rss":
                        rss += val
                    elif var == "hwm":
                        hwm += val
                    elif var == "thr":
                        threads += val
            fds += len(os.listdir(f"/proc/{p}/fd"))
        except OSError:
            pass
    return {"pids": pids, "vm_rss_kb": rss, "vm_hwm_kb": hwm, "threads": threads, "open_fds": fds}


def find_leaf_server_pid(root_pid: int, name: str) -> int:
    """Return the actual server worker PID (skipping systemd-run/taskset wrappers)."""
    pids = get_tree_pids(root_pid)
    want = {
        "omega-httpd": "omega-httpd",
        "nginx": "nginx",
        "node": "node",
        "python3": "python3",
    }[name]
    matches = []
    for p in pids:
        try:
            with open(f"/proc/{p}/comm", "r") as f:
                comm = f.read().strip()
            if comm == want:
                matches.append(p)
        except OSError:
            pass
    if not matches:
        return root_pid
    # For nginx master+worker, return worker (higher PID) for /proc fd check, though tree sum tracks both
    return max(matches)


def build_server_cmd(name: str, port: int) -> list[str]:
    if name == "omega-httpd":
        cmd = [str(BIN / "omega-httpd"), str(port)]
    elif name == "nginx":
        if NGINX_TMP.exists():
            shutil.rmtree(NGINX_TMP, ignore_errors=True)
        for sub in ["body", "proxy", "fastcgi", "uwsgi", "scgi"]:
            (NGINX_TMP / sub).mkdir(parents=True, exist_ok=True)
        tmpl = (CONFIGS / "nginx_bench.conf.tmpl").read_text()
        conf = NGINX_TMP / "nginx.conf"
        conf.write_text(tmpl.replace("__PORT__", str(port)))
        cmd = ["/usr/sbin/nginx", "-c", str(conf), "-g", "daemon off;"]
    elif name == "node":
        cmd = ["/usr/bin/node", str(BENCH / "server_node.mjs"), str(port)]
    elif name == "python3":
        cmd = ["/usr/bin/python3", str(BENCH / "server_python.py"), str(port)]
    else:
        raise ValueError(name)
    return [
        "systemd-run",
        "--user",
        "--scope",
        "-q",
        f"-p",
        f"MemoryMax={MEM_CAP}",
        "-p",
        "MemorySwapMax=0",
        "--",
        "taskset",
        "-c",
        SERVER_CPU,
        *cmd,
    ]


def start_server(name: str, port: int):
    cmd = build_server_cmd(name, port)
    logf = open(f"/tmp/omega_bench_{name}.log", "w")
    proc = subprocess.Popen(cmd, stdout=logf, stderr=logf, start_new_session=True)
    startup_ms = wait_port_ready(port, timeout_s=8.0)
    return proc, logf, startup_ms


def stop_server(proc, logf, name: str):
    if proc is not None:
        pids = get_tree_pids(proc.pid)
        for p in pids:
            try:
                os.kill(p, signal.SIGTERM)
            except OSError:
                pass
        try:
            proc.wait(timeout=3.0)
        except subprocess.TimeoutExpired:
            for p in get_tree_pids(proc.pid):
                try:
                    os.kill(p, signal.SIGKILL)
                except OSError:
                    pass
            try:
                proc.wait(timeout=2.0)
            except subprocess.TimeoutExpired:
                pass
    if logf is not None:
        logf.close()
    if name == "nginx" and NGINX_TMP.exists():
        shutil.rmtree(NGINX_TMP, ignore_errors=True)
    time.sleep(0.15)


def measure_cold_startup(name: str, port: int, trials: int = 5) -> dict:
    samples = []
    for _ in range(trials):
        proc, logf, ms = start_server(name, port)
        samples.append(round(ms, 3))
        stop_server(proc, logf, name)
    samples_sorted = sorted(samples)
    return {
        "trials_ms": samples,
        "median_ms": samples_sorted[len(samples_sorted) // 2],
        "min_ms": samples_sorted[0],
        "max_ms": samples_sorted[-1],
    }


def run_wrk_lite(port: int, path: str, conns: int, duration_s: float = 3.0, warmup_s: float = 0.5, expect_body: str = "") -> dict:
    threads = min(5, conns)
    cmd = [
        "taskset",
        "-c",
        CLIENT_CPUS,
        str(BIN / "wrk_lite"),
        str(port),
        path,
        str(threads),
        str(conns),
        f"{duration_s:.2f}",
        f"{warmup_s:.2f}",
        expect_body,
    ]
    out = subprocess.check_output(cmd, text=True, timeout=int(duration_s + warmup_s + 20))
    return json.loads(out.strip())


def run_ab(port: int, path: str, conns: int, secs: int = 3) -> dict:
    url = f"http://127.0.0.1:{port}{path}"
    # Cap -n generously so -t stops cleanly after secs
    cmd = [
        "taskset",
        "-c",
        CLIENT_CPUS,
        "/usr/bin/ab",
        "-k",
        "-c",
        str(conns),
        "-t",
        str(secs),
        "-n",
        "2000000",
        "-s",
        "5",
        url,
    ]
    try:
        p = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, timeout=secs + 20)
    except subprocess.TimeoutExpired:
        return {"rc": -1, "conns": conns, "path": path, "complete_requests": 0, "failed_requests": -1, "non_2xx": 0, "rps": 0.0, "mean_ms": 0.0, "timeout": True}
    txt = p.stdout
    res = {"rc": p.returncode, "conns": conns, "path": path}
    m = re.search(r"Complete requests:\s+(\d+)", txt)
    res["complete_requests"] = int(m.group(1)) if m else 0
    m = re.search(r"Failed requests:\s+(\d+)", txt)
    res["failed_requests"] = int(m.group(1)) if m else -1
    m = re.search(r"Non-2xx responses:\s+(\d+)", txt)
    res["non_2xx"] = int(m.group(1)) if m else 0
    m = re.search(r"Requests per second:\s+([0-9.]+)", txt)
    res["rps"] = float(m.group(1)) if m else 0.0
    m = re.search(r"Time per request:\s+([0-9.]+)\s+\[ms\]\s+\(mean\)", txt)
    res["mean_ms"] = float(m.group(1)) if m else 0.0
    for pct, key in [("50%", "p50_ms"), ("95%", "p95_ms"), ("99%", "p99_ms"), ("100%", "max_ms")]:
        mp = re.search(rf"^\s*{pct}\s+(\d+)", txt, re.M)
        res[key] = int(mp.group(1)) if mp else None
    return res


def get_binary_sizes() -> dict:
    def fsize(path):
        try:
            return os.path.getsize(os.path.realpath(path))
        except OSError:
            return None

    return {
        "omega-httpd_bytes": fsize(BIN / "omega-httpd"),
        "httpd-gate_bytes": fsize(BIN / "httpd-gate"),
        "nginx_bin_bytes": fsize("/usr/sbin/nginx"),
        "node_bin_bytes": fsize("/usr/bin/node"),
        "python3_bin_bytes": fsize("/usr/bin/python3"),
    }


def main():
    results = {
        "evidence_class": "MEASURED_DGX_SPARK_GRACE_A64",
        "timestamp_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "host": {
            "uname": subprocess.check_output(["uname", "-a"], text=True).strip(),
            "server_cpu": f"CPU {SERVER_CPU} (Cortex-X925 @ 3.90 GHz)",
            "client_cpus": f"CPUs {CLIENT_CPUS} (5x Cortex-A725 @ 2.81 GHz)",
            "memory_cap": f"{MEM_CAP} (cgroup v2 MemoryMax=536870912, MemorySwapMax=0)",
            "omc_sha256": subprocess.check_output(
                ["sha256sum", os.path.expanduser("~/canon/omega-mv/seed/out/omc")], text=True
            ).split()[0],
            "nginx_version": subprocess.check_output(["/usr/sbin/nginx", "-v"], stderr=subprocess.STDOUT, text=True).strip(),
            "node_version": subprocess.check_output(["/usr/bin/node", "-v"], text=True).strip(),
            "python_version": subprocess.check_output(["/usr/bin/python3", "--version"], text=True).strip(),
            "ab_version": subprocess.check_output(["/usr/bin/ab", "-V"], text=True).splitlines()[0].strip(),
        },
        "binary_sizes": get_binary_sizes(),
        "cold_startup": {},
        "servers": {},
        "omega_gate": {},
        "break_it": {},
    }

    # 1. Cold startup latency (5 trials each)
    for name in ["omega-httpd", "nginx", "node", "python3"]:
        print(f"=== Cold startup: {name} ===", flush=True)
        results["cold_startup"][name] = measure_cold_startup(name, PORTS[name], trials=5)
        print(json.dumps(results["cold_startup"][name]), flush=True)

    # 2. Full Concurrency Ramp + ApacheBench Cross-Check + Break-It Battery per server
    conns_main = [1, 16, 64, 256, 512]
    for name in ["omega-httpd", "nginx", "node", "python3"]:
        port = PORTS[name]
        print(f"\n================ SERVER: {name} (port {port}, CPU {SERVER_CPU}, {MEM_CAP}) ================", flush=True)
        proc, logf, _ = start_server(name, port)
        try:
            idle_mem = sample_tree_mem(proc.pid)
            srv_data = {
                "port": port,
                "idle_mem": idle_mem,
                "wrk_json": {},
                "wrk_plaintext": {},
                "wrk_proof": {},
                "wrk_saturation_c1024": None,
                "ab_json": {},
                "peak_vm_hwm_kb": idle_mem["vm_hwm_kb"],
                "peak_vm_rss_kb": idle_mem["vm_rss_kb"],
            }

            def track_mem():
                m = sample_tree_mem(proc.pid)
                if m["vm_hwm_kb"] > srv_data["peak_vm_hwm_kb"]:
                    srv_data["peak_vm_hwm_kb"] = m["vm_hwm_kb"]
                if m["vm_rss_kb"] > srv_data["peak_vm_rss_kb"]:
                    srv_data["peak_vm_rss_kb"] = m["vm_rss_kb"]
                return m

            # 2a. /json concurrency ramp
            for c in conns_main:
                r = run_wrk_lite(port, "/json", c, duration_s=3.0, warmup_s=0.5, expect_body='{"message":"Hello, World!"}')
                m = track_mem()
                r["vm_rss_kb"] = m["vm_rss_kb"]
                r["vm_hwm_kb"] = m["vm_hwm_kb"]
                r["threads_srv"] = m["threads"]
                srv_data["wrk_json"][str(c)] = r
                print(f"[{name} /json C={c}] rps={r['rps']:.1f} p50={r['p50_us']}us p99={r['p99_us']}us max={r['max_us']}us errs={r['total_errs']} hwm={m['vm_hwm_kb']}KB", flush=True)

            # 2b. /plaintext concurrency ramp
            for c in conns_main:
                r = run_wrk_lite(port, "/plaintext", c, duration_s=3.0, warmup_s=0.5, expect_body="Hello, World!")
                m = track_mem()
                r["vm_rss_kb"] = m["vm_rss_kb"]
                r["vm_hwm_kb"] = m["vm_hwm_kb"]
                srv_data["wrk_plaintext"][str(c)] = r
                print(f"[{name} /plaintext C={c}] rps={r['rps']:.1f} p50={r['p50_us']}us p99={r['p99_us']}us max={r['max_us']}us errs={r['total_errs']} hwm={m['vm_hwm_kb']}KB", flush=True)

            # 2c. /proof FIPS 180-4 SHA-256 endpoint (omega-httpd, node, python3)
            if name in ("omega-httpd", "node", "python3"):
                for c in [1, 16, 64]:
                    r = run_wrk_lite(port, "/proof", c, duration_s=3.0, warmup_s=0.5, expect_body="")
                    m = track_mem()
                    r["vm_rss_kb"] = m["vm_rss_kb"]
                    r["vm_hwm_kb"] = m["vm_hwm_kb"]
                    srv_data["wrk_proof"][str(c)] = r
                    print(f"[{name} /proof C={c}] rps={r['rps']:.1f} p50={r['p50_us']}us p99={r['p99_us']}us errs={r['total_errs']}", flush=True)

            # 2d. Honest high-concurrency ceiling probe C=1024 (omega-httpd vs nginx vs node)
            if name in ("omega-httpd", "nginx", "node"):
                r1024 = run_wrk_lite(port, "/json", 1024, duration_s=3.0, warmup_s=0.5, expect_body='{"message":"Hello, World!"}')
                m = track_mem()
                r1024["vm_rss_kb"] = m["vm_rss_kb"]
                r1024["vm_hwm_kb"] = m["vm_hwm_kb"]
                srv_data["wrk_saturation_c1024"] = r1024
                print(f"[{name} /json C=1024 SATURATION] rps={r1024['rps']:.1f} p50={r1024['p50_us']}us p99={r1024['p99_us']}us errs={r1024['total_errs']} ({r1024['err_pct']:.3f}%) hwm={m['vm_hwm_kb']}KB", flush=True)

            # 2e. Independent ApacheBench (ab -k) cross-check on /json
            for c in conns_main:
                abr = run_ab(port, "/json", c, secs=3)
                track_mem()
                srv_data["ab_json"][str(c)] = abr
                print(f"[{name} ab -k /json C={c}] rps={abr['rps']:.1f} p50={abr['p50_ms']}ms p99={abr['p99_ms']}ms fail={abr['failed_requests']}", flush=True)

            results["servers"][name] = srv_data

            # 2f. Pure-OM-2 httpd-gate (on omega-httpd)
            if name == "omega-httpd":
                print("=== Running pure-OM-2 bin/httpd-gate ===", flush=True)
                gp = subprocess.run(
                    ["taskset", "-c", "10", str(BIN / "httpd-gate"), str(port)],
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    text=True,
                    timeout=30,
                )
                results["omega_gate"] = {
                    "rc": gp.returncode,
                    "stdout": gp.stdout.strip().splitlines(),
                    "stderr": gp.stderr.strip(),
                    "verdict": "PASS" if gp.returncode == 0 else "FAIL",
                }
                print(gp.stdout.strip(), flush=True)

            # 2g. Live Break-It Adversarial Battery on EVERY server (fresh restart so idle/after RSS is clean!)
        finally:
            stop_server(proc, logf, name)

        print(f"=== Break-It Live Attack Battery: {name} ===", flush=True)
        proc, logf, _ = start_server(name, port)
        try:
            leaf_pid = find_leaf_server_pid(proc.pid, name)
            has_proof = "1" if name in ("omega-httpd", "node", "python3") else "0"
            bp = subprocess.check_output(
                ["taskset", "-c", CLIENT_CPUS, "/usr/bin/python3", str(SCRIPTS / "break_it_battery.py"), name, str(port), str(leaf_pid), has_proof],
                text=True,
                timeout=60,
            )
            bdata = json.loads(bp)
            bdata["tree_mem_after"] = sample_tree_mem(proc.pid)
            results["break_it"][name] = bdata
            print(f"[{name} break-it] survived={bdata['server_survived']} bomb={bdata['tests']['test_A_header_bomb_64kb']['status_code']} slowloris_during={bdata['tests']['test_B_slowloris_32']['healthy_during_attack']} evict={bdata['tests']['test_B_slowloris_32']['evicted_after_2_4s']}/32 trav={bdata['tests']['test_C1_path_traversal']['all_rejected']} smug={bdata['tests']['test_E_http_smuggling']['all_rejected_400']} storm_ok={bdata['tests']['test_D_connection_storm_1000']['healthy_after_json']}", flush=True)
        finally:
            stop_server(proc, logf, name)

    out_path = ROOT / "results_spark.json"
    out_path.write_text(json.dumps(results, indent=2) + "\n")
    print(f"\nWROTE {out_path}", flush=True)


if __name__ == "__main__":
    main()
