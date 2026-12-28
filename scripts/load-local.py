#!/usr/bin/env python3
"""Bounded mixed authorization load test: only the local synthetic demo."""
import argparse
import collections
import concurrent.futures
import http.client
import http.cookies
import ipaddress
import json
import math
import pathlib
import ssl
import threading
import time
import urllib.request
from urllib.parse import urlsplit

ROOT = pathlib.Path(__file__).resolve().parents[1]


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--rate", type=int, required=True)
    p.add_argument("--seconds", type=int, required=True)
    p.add_argument("--output", type=pathlib.Path, required=True)
    p.add_argument("--workers", type=int, help="bounded concurrent client workers (default: min(256, max(32, rate)))")
    p.add_argument("--host", default="localhost")
    p.add_argument("--port", type=int, default=8443)
    p.add_argument("--origin")
    p.add_argument("--ca", type=pathlib.Path, default=ROOT / "deploy/pki/generated/ca.crt")
    p.add_argument("--login-rps", type=float, default=0.0,
                   help="optional low-rate concurrent client-a login load (maximum 0.1 RPS to respect the 10/minute limiter)")
    p.add_argument("--timing-url", action="append", default=[],
                   help="loopback /debug/timing endpoint; may be supplied once per service")
    args = p.parse_args()
    if not 1 <= args.rate <= 300 or not 1 <= args.seconds <= 1800:
        p.error("local load is limited to 1–300 RPS and 1–1800 seconds")
    if not 1 <= args.port <= 65535 or not math.isfinite(args.login_rps) or args.login_rps < 0 or args.login_rps > 0.1:
        p.error("port must be valid and login-rps must be between 0 and 0.1")
    try:
        local_host = args.host == "localhost" or ipaddress.ip_address(args.host).is_loopback
    except ValueError:
        local_host = False
    if not local_host:
        p.error("load target host must be localhost or a loopback IP")
    workers = args.workers if args.workers is not None else min(256, max(32, args.rate))
    if not 1 <= workers <= 256:
        p.error("workers must be between 1 and 256")
    config = dict(line.split("=", 1) for line in (ROOT / ".env.local").read_text().splitlines() if "=" in line)
    host, port = args.host, args.port
    host_for_origin = f"[{host}]" if ":" in host else host
    origin = args.origin or f"https://{host_for_origin}:{port}"
    origin_parts = urlsplit(origin)
    if (origin_parts.scheme != "https" or origin_parts.hostname != host or origin_parts.port != port or
            origin_parts.username is not None or origin_parts.password is not None or
            origin_parts.path != "" or origin_parts.query or origin_parts.fragment):
        p.error("origin must be the configured HTTPS loopback origin")
    for timing_url in args.timing_url:
        parts = urlsplit(timing_url)
        try:
            timing_loopback = parts.hostname == "localhost" or ipaddress.ip_address(parts.hostname or "").is_loopback
        except ValueError:
            timing_loopback = False
        if (parts.scheme != "http" or not timing_loopback or not parts.port or
                parts.path != "/debug/timing" or parts.username is not None or parts.password is not None or
                parts.query or parts.fragment):
            p.error("timing-url must be a loopback HTTP /debug/timing endpoint")
    tls = ssl.create_default_context(cafile=str(args.ca))
    tls.minimum_version = ssl.TLSVersion.TLSv1_3
    local = threading.local()
    tls_handshake_timings = []
    handshake_lock = threading.Lock()

    def connection():
        if not hasattr(local, "conn"):
            conn = http.client.HTTPSConnection(host, port, context=tls, timeout=3)
            handshake_started = time.perf_counter()
            conn.connect()
            handshake_ms = (time.perf_counter() - handshake_started) * 1000
            with handshake_lock:
                tls_handshake_timings.append(handshake_ms)
            local.conn = conn
        return local.conn

    def login(user, password):
        conn = connection()
        conn.request("POST", "/v1/login", json.dumps({"username": user, "password": password}),
                     {"Content-Type": "application/json", "Origin": origin})
        response = conn.getresponse()
        response.read()
        if response.status != 204:
            raise RuntimeError(f"fixture login failed with HTTP {response.status}")
        cookie = http.cookies.SimpleCookie()
        cookie.load(response.getheader("Set-Cookie", ""))
        if "session" not in cookie:
            raise RuntimeError("fixture login did not return a session")
        return cookie["session"].value

    revoked = login("client-a", config["DEMO_CLIENT_A_PASSWORD"])
    if args.login_rps > 0:
        # Keep the GET workload on client-b while client-a is rotated by the
        # concurrent login workload. The first client-a token remains revoked.
        login("client-a", config["DEMO_CLIENT_A_PASSWORD"])
        b = login("client-b", config["DEMO_CLIENT_B_PASSWORD"])
        a = b
        cases = [
            ("own-a", "order-b", a, 200), ("own-b", "order-b", b, 200),
            ("cross-a", "order-a", a, 404), ("cross-b", "order-a", b, 404),
            ("anonymous", "order-a", "", 401), ("revoked", "order-a", revoked, 401),
        ]
    else:
        a = login("client-a", config["DEMO_CLIENT_A_PASSWORD"])
        b = login("client-b", config["DEMO_CLIENT_B_PASSWORD"])
        cases = [
            ("own-a", "order-a", a, 200), ("own-b", "order-b", b, 200),
            ("cross-a", "order-b", a, 404), ("cross-b", "order-a", b, 404),
            ("anonymous", "order-a", "", 401), ("revoked", "order-a", revoked, 401),
        ]

    def read_timing(url):
        with urllib.request.urlopen(url, timeout=2) as response:
            return json.load(response)

    timing_before = {url: read_timing(url) for url in args.timing_url}
    forbidden = {"owner_subject_id", "tenant_id", "password", "session", "token"}
    results, timings = collections.Counter(), []
    lock = threading.Lock()
    login_lock = threading.Lock()
    login_results = collections.Counter()
    login_timings = []
    # Keep the client generator ahead of the offered arrival rate. A smaller
    # fixed pool silently queues scheduled requests and measures client queue
    # delay as if it were service latency.
    capacity = threading.BoundedSemaphore(workers)

    def request(case, scheduled):
        request_started = time.perf_counter()
        name, order, token, expected = case
        outcome = "transport_error"
        response_status = None
        try:
            conn = connection()
            headers = {"Cookie": "session=" + token} if token else {}
            conn.request("GET", f"/v1/orders/{order}/confirmation", headers=headers)
            response = conn.getresponse()
            response_status = response.status
            body = response.read(16385)
            if response.status == 200:
                if expected != 200:
                    outcome = "unauthorized_success"
                else:
                    data = json.loads(body)
                    outcome = ("ok" if data.get("order_id") == order and data.get("view_mode") == "read_only"
                               and not forbidden.intersection(data) else "invalid_protected_response")
            elif response.status == expected and b'"view_mode"' not in body:
                outcome = "ok"
            else:
                outcome = "unexpected_response"
        except (OSError, http.client.HTTPException, ValueError):
            if hasattr(local, "conn"):
                local.conn.close()
                del local.conn
        finally:
            finished = time.perf_counter()
            queue_ms = (request_started - scheduled) * 1000
            service_ms = (finished - request_started) * 1000
            elapsed = (finished - scheduled) * 1000
            with lock:
                results[outcome] += 1
                results[f"case:{name}"] += 1
                if response_status is not None:
                    results[f"http:{response_status}"] += 1
                timings.append(elapsed)
                queue_timings.append(queue_ms)
                service_timings.append(service_ms)
            capacity.release()

    started = time.perf_counter()
    total = args.rate * args.seconds
    queue_timings, service_timings = [], []

    login_total = math.floor(args.login_rps * args.seconds)

    def login_attempt(scheduled):
        delay = scheduled - time.perf_counter()
        if delay > 0:
            time.sleep(delay)
        attempt_started = time.perf_counter()
        outcome = "ok"
        try:
            login("client-a", config["DEMO_CLIENT_A_PASSWORD"])
        except (OSError, http.client.HTTPException, RuntimeError, ValueError):
            outcome = "error"
        elapsed_ms = (time.perf_counter() - attempt_started) * 1000
        with login_lock:
            login_results[outcome] += 1
            login_timings.append(elapsed_ms)

    def run_login_load():
        if login_total == 0:
            return
        login_workers = min(4, login_total)
        with concurrent.futures.ThreadPoolExecutor(max_workers=login_workers) as login_executor:
            futures = []
            for i in range(login_total):
                scheduled = started + i / args.login_rps
                delay = scheduled - time.perf_counter()
                if delay > 0:
                    time.sleep(delay)
                futures.append(login_executor.submit(login_attempt, scheduled))
            for future in futures:
                future.result()

    login_thread = None
    if login_total:
        login_thread = threading.Thread(target=run_login_load, name="login-load")
        login_thread.start()

    with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as executor:
        for i in range(total):
            scheduled = started + i / args.rate
            time.sleep(max(0, scheduled - time.perf_counter()))
            if not capacity.acquire(blocking=False):
                with lock:
                    results["dropped"] += 1
                continue
            executor.submit(request, cases[i % len(cases)], scheduled)
    if login_thread is not None:
        login_thread.join()
    elapsed = time.perf_counter() - started
    timings.sort()
    queue_timings.sort()
    service_timings.sort()
    tls_handshake_timings.sort()
    login_timings.sort()

    def percentile(q):
        return round(timings[max(0, math.ceil(q * len(timings)) - 1)], 2) if timings else None

    def percentile_of(values, q):
        return round(values[max(0, math.ceil(q * len(values)) - 1)], 2) if values else None

    error_rate = (total - results["ok"]) / total
    p95, p99 = percentile(.95), percentile(.99)
    passed = (error_rate < .01 and login_results["error"] == 0 and results["unauthorized_success"] == 0 and
              results["invalid_protected_response"] == 0 and p95 is not None and p95 <= 150 and p99 <= 400)
    report = {
        "target": origin, "configured_rps": args.rate, "duration_seconds": args.seconds,
        "client_workers": workers, "client_max_inflight": workers,
        "scheduled": total, "completed": len(timings), "elapsed_seconds": round(elapsed, 2),
        "actual_rps": round(len(timings) / elapsed, 2), "p50_ms": percentile(.5),
        "p95_ms": p95, "p99_ms": p99, "unexpected_error_rate": error_rate,
        "client_queue_p95_ms": percentile_of(queue_timings, .95),
        "service_p50_ms": percentile_of(service_timings, .5),
        "service_p95_ms": percentile_of(service_timings, .95),
        "service_p99_ms": percentile_of(service_timings, .99),
        "tls_handshakes": len(tls_handshake_timings),
        "tls_handshake_p50_ms": percentile_of(tls_handshake_timings, .5),
        "tls_handshake_p95_ms": percentile_of(tls_handshake_timings, .95),
        "tls_handshake_p99_ms": percentile_of(tls_handshake_timings, .99),
        "login_load": {
            "configured_rps": args.login_rps,
            "scheduled": login_total,
            "completed": sum(login_results.values()),
            "p50_ms": round(login_timings[max(0, math.ceil(.5 * len(login_timings)) - 1)], 2) if login_timings else None,
            "p95_ms": round(login_timings[max(0, math.ceil(.95 * len(login_timings)) - 1)], 2) if login_timings else None,
            "outcomes": dict(login_results),
        },
        "server_timing": {
            url: {"before": timing_before[url], "after": read_timing(url)}
            for url in args.timing_url
        },
        "outcomes": dict(results), "passed": passed,
    }
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(report, indent=2) + "\n")
    print(json.dumps(report, indent=2))
    if not passed:
        raise SystemExit(1)


if __name__ == "__main__":
    main()
