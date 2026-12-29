#!/usr/bin/env python3
"""
Bounded, Production-Safe Raspberry Pi 5 ('hub') 1-Core Benchmark Runner.
CRITICAL SAFETY INVARIANTS:
  - hub serves live https://www.aienos.com/ and https://github.com/drakestapleton on port 80/443.
  - NEVER touches system nginx, /etc/nginx, /var/log/nginx, or CPUs 0 and 1.
  - Servers run strictly pinned to CPU 3 (taskset -c 3) with MemoryMax=128M if systemd-run works.
  - Load generator runs strictly pinned to CPU 2 (taskset -c 2), 1 thread, brief 3.0s arms.
  - Ephemeral ports 18711-18714 only; clean teardown after each arm.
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

WORK = Path(sys.argv[1]) if len(sys.argv) > 1 else Path("/tmp/omega-httpd-pi")
NGINX_TMP = Path("/tmp/omega-nginx-pi-bench")
SERVER_CPU = "3"
CLIENT_CPU = "2"

PORTS = {
    "omega-httpd": 18711,
    "nginx": 18712,
    "node": 18713,
    "python3": 18714,
}


def has_systemd_user_scope() -> bool:
    try:
        r = subprocess.run(
            ["systemd-run", "--user", "--scope", "-q", "-p", "MemoryMax=128M", "--", "true"],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=5,
        )
        return r.returncode == 0
    except Exception:
        return False


def wait_port(port: int, timeout_s: float = 5.0) -> float:
    t0 = time.monotonic()
    req = f"GET /health HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n".encode()
    while time.monotonic() - t0 < timeout_s:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(0.2)
        try:
            s.connect(("127.0.0.1", port))
            s.sendall(req)
            if b"200 OK" in s.recv(256):
                return (time.monotonic() - t0) * 1000.0
        except OSError:
            pass
        finally:
            s.close()
        time.sleep(0.01)
    raise RuntimeError(f"Pi port {port} not ready")


def get_tree_pids(root_pid: int) -> list[int]:
    children = {}
    for entry in os.listdir("/proc"):
        if not entry.isdigit():
            continue
        p = int(entry)
        try:
            st = open(f"/proc/{p}/stat").read()
            ppid = int(st[st.rfind(")") + 2 :].split()[1])
            children.setdefault(ppid, []).append(p)
        except OSError:
            pass
    out, stack, seen = [], [root_pid], set()
    while stack:
        cur = stack.pop()
        if cur in seen or not os.path.exists(f"/proc/{cur}"):
            continue
        seen.add(cur)
        out.append(cur)
        stack.extend(children.get(cur, []))
    return out


def sample_mem(root_pid: int) -> dict:
    rss = hwm = 0
    for p in get_tree_pids(root_pid):
        try:
            txt = open(f"/proc/{p}/status").read()
            m1 = re.search(r"^VmRSS:\s+(\d+)", txt, re.M)
            m2 = re.search(r"^VmHWM:\s+(\d+)", txt, re.M)
            if m1:
                rss += int(m1.group(1))
            if m2:
                hwm += int(m2.group(1))
        except OSError:
            pass
    return {"vm_rss_kb": rss, "vm_hwm_kb": hwm}


def build_cmd(name: str, port: int, use_cgroup: bool) -> list[str]:
    if name == "omega-httpd":
        cmd = [str(WORK / "omega-httpd"), str(port)]
    elif name == "nginx":
        if NGINX_TMP.exists():
            shutil.rmtree(NGINX_TMP, ignore_errors=True)
        for sub in ["body", "proxy", "fastcgi", "uwsgi", "scgi"]:
            (NGINX_TMP / sub).mkdir(parents=True, exist_ok=True)
        tmpl = (WORK / "nginx_bench.conf.tmpl").read_text()
        conf = NGINX_TMP / "nginx.conf"
        conf.write_text(
            tmpl.replace("/tmp/omega-nginx-bench", str(NGINX_TMP)).replace("__PORT__", str(port))
        )
        cmd = ["/usr/sbin/nginx", "-c", str(conf), "-g", "daemon off;"]
    elif name == "node":
        cmd = ["/usr/bin/node", str(WORK / "server_node.mjs"), str(port)]
    elif name == "python3":
        cmd = ["/usr/bin/python3", str(WORK / "server_python.py"), str(port)]
    else:
        raise ValueError(name)
    prefix = (
        ["systemd-run", "--user", "--scope", "-q", "-p", "MemoryMax=128M", "--"]
        if use_cgroup
        else []
    )
    return [*prefix, "taskset", "-c", SERVER_CPU, *cmd]


def stop_srv(proc, logf, name: str):
    if proc is not None:
        for p in get_tree_pids(proc.pid):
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
    if logf is not None:
        logf.close()
    if name == "nginx" and NGINX_TMP.exists():
        shutil.rmtree(NGINX_TMP, ignore_errors=True)
    time.sleep(0.15)


def run_wrk(port: int, path: str, conns: int, expect_body: str, duration_s: float = 3.0) -> dict:
    cmd = [
        "taskset",
        "-c",
        CLIENT_CPU,
        str(WORK / "wrk_lite"),
        str(port),
        path,
        "1",
        str(conns),
        f"{duration_s:.2f}",
        "0.40",
        expect_body,
    ]
    out = subprocess.check_output(cmd, text=True, timeout=20)
    return json.loads(out.strip())


def main():
    use_cg = has_systemd_user_scope()
    res = {
        "evidence_class": "MEASURED_RASPBERRY_PI_5_A76",
        "timestamp_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "host": {
            "uname": subprocess.check_output(["uname", "-a"], text=True).strip(),
            "server_cpu": f"CPU {SERVER_CPU} (Cortex-A76 @ 2.40 GHz)",
            "client_cpu": f"CPU {CLIENT_CPU} (Cortex-A76 @ 2.40 GHz; CPUs 0-1 untouched for production web)",
            "memory_cap": "128M (systemd-run cgroup v2)" if use_cg else "monitored <=128M (no user cgroup)",
            "nginx_version": subprocess.check_output(["/usr/sbin/nginx", "-v"], stderr=subprocess.STDOUT, text=True).strip(),
            "node_version": subprocess.check_output(["/usr/bin/node", "-v"], text=True).strip(),
            "python_version": subprocess.check_output(["/usr/bin/python3", "--version"], text=True).strip(),
        },
        "servers": {},
    }

    for name in ["omega-httpd", "nginx", "node", "python3"]:
        port = PORTS[name]
        cmd = build_cmd(name, port, use_cg)
        logf = open(f"/tmp/pi_bench_{name}.log", "w")
        proc = subprocess.Popen(cmd, stdout=logf, stderr=logf, start_new_session=True)
        try:
            startup_ms = wait_port(port)
            idle = sample_mem(proc.pid)
            sdata = {
                "port": port,
                "startup_ms": round(startup_ms, 3),
                "idle_vm_rss_kb": idle["vm_rss_kb"],
                "peak_vm_hwm_kb": idle["vm_hwm_kb"],
                "wrk_json": {},
                "wrk_plaintext": {},
            }
            for c in [1, 16, 64]:
                rj = run_wrk(port, "/json", c, '{"message":"Hello, World!"}', duration_s=3.0)
                m = sample_mem(proc.pid)
                sdata["peak_vm_hwm_kb"] = max(sdata["peak_vm_hwm_kb"], m["vm_hwm_kb"])
                rj["vm_hwm_kb"] = m["vm_hwm_kb"]
                sdata["wrk_json"][str(c)] = rj
                print(f"[Pi {name} /json C={c}] rps={rj['rps']:.1f} p50={rj['p50_us']}us p99={rj['p99_us']}us errs={rj['total_errs']} hwm={m['vm_hwm_kb']}KB", flush=True)
            for c in [1, 16, 64]:
                rp = run_wrk(port, "/plaintext", c, "Hello, World!", duration_s=3.0)
                m = sample_mem(proc.pid)
                sdata["peak_vm_hwm_kb"] = max(sdata["peak_vm_hwm_kb"], m["vm_hwm_kb"])
                rp["vm_hwm_kb"] = m["vm_hwm_kb"]
                sdata["wrk_plaintext"][str(c)] = rp
                print(f"[Pi {name} /plaintext C={c}] rps={rp['rps']:.1f} p50={rp['p50_us']}us p99={rp['p99_us']}us errs={rp['total_errs']} hwm={m['vm_hwm_kb']}KB", flush=True)
            res["servers"][name] = sdata
        finally:
            stop_srv(proc, logf, name)

    out_file = WORK / "results_pi.json"
    out_file.write_text(json.dumps(res, indent=2) + "\n")
    print(f"WROTE {out_file}", flush=True)


if __name__ == "__main__":
    main()
