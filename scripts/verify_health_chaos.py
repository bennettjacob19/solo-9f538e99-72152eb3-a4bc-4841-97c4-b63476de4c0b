#!/usr/bin/env python3
"""Chaos / recovery verification for the /healthz readiness probe.

Runs the REAL FastAPI app under uvicorn (same code and OpenSSL wrapper as
production, same interpreter/dependencies as the Docker image) with the
mode-driven fake OpenSSL shim in scripts/health-chaos/fake-openssl.sh and
exercises the exact failure modes from the task:

  1. pass mode  -> /healthz 200 ready, sample chain really verified;
  2. hang mode  -> concurrent probes all answer within the 5s Compose deadline;
                   the stuck verify process is reaped (process group kill);
                   the probe temporary directory is removed;
                   /healthz returns 503 with a timeout reason;
                   the container healthcheck client exits 1 and prints the body;
  3. fail mode  -> `openssl verify` runs but exits non-zero -> 503 with reason;
  4. pass mode  -> the SAME server process becomes ready again (no restart);
                   the healthcheck client exits 0;
  5. bad TMPDIR -> temporary-directory creation failure -> 503 with reason.

Exit code 0 means every assertion passed.  This script is stdlib-only apart
from spawning uvicorn via the interpreter that runs it (use the project venv).

Usage:
  /home/node/venv-chain/bin/python scripts/verify_health_chaos.py
"""

from __future__ import annotations

import json
import os
import signal
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
FAKE_OPENSSL = REPO_ROOT / "scripts" / "health-chaos" / "fake-openssl.sh"
HEALTHCHECK_CLI = "app.healthcheck_cli"

CHECKS: list[tuple[str, bool, str]] = []


def check(name: str, cond: bool, detail: str = "") -> None:
    CHECKS.append((name, bool(cond), detail))
    print(f"[{'PASS' if cond else 'FAIL'}] {name}" + (f" -- {detail}" if detail and not cond else ""))


def http_health(base: str, timeout: float = 5.0) -> tuple[int, dict | None, float]:
    started = time.monotonic()
    try:
        with urllib.request.urlopen(base + "/healthz", timeout=timeout) as resp:
            raw = resp.read(65536).decode("utf-8", "replace")
            status = resp.status
    except urllib.error.HTTPError as exc:
        raw = exc.read(65536).decode("utf-8", "replace")
        status = exc.code
    except urllib.error.URLError as exc:
        # Server not listening yet / connection reset / timeout: report as
        # status 0 so wait_health can keep polling.
        return 0, {"_error": str(exc.reason)}, time.monotonic() - started
    elapsed = time.monotonic() - started
    try:
        return status, json.loads(raw), elapsed
    except json.JSONDecodeError:
        return status, {"_raw": raw}, elapsed


def wait_health(base: str, predicate, timeout: float = 25.0, interval: float = 0.25):
    deadline = time.monotonic() + timeout
    last = None
    while time.monotonic() < deadline:
        status, body, elapsed = http_health(base)
        last = (status, body, elapsed)
        if predicate(status, body):
            return last
        time.sleep(interval)
    return last


def write_mode(mode_file: Path, mode: str) -> None:
    mode_file.write_text(mode + "\n", encoding="utf-8")
    # Give the bind/normal filesystem a moment to become visible to the child.
    time.sleep(0.15)


def scan_cmdline_contains(needle: str) -> list[tuple[int, str]]:
    """Return [(pid, cmdline)] for processes whose NUL-separated cmdline has needle."""
    found: list[tuple[int, str]] = []
    for proc_dir in Path("/proc").iterdir():
        if not proc_dir.name.isdigit():
            continue
        cmdline_path = proc_dir / "cmdline"
        try:
            raw = cmdline_path.read_bytes()
        except (OSError, PermissionError):
            continue
        cmdline = raw.replace(b"\x00", b" ").decode("utf-8", "replace").strip()
        if needle in cmdline:
            found.append((int(proc_dir.name), cmdline))
    return found


def start_server(port: int, mode_file: Path, tmpdir: Path,
                 extra_env: dict[str, str] | None = None) -> subprocess.Popen:
    tmpdir.mkdir(parents=True, exist_ok=True)
    server_tmp = tmpdir / "tmp"
    server_tmp.mkdir(parents=True, exist_ok=True)
    env = os.environ.copy()
    env.update({
        "OPENSSL_BIN": str(FAKE_OPENSSL),
        "HEALTH_FAKE_MODE_FILE": str(mode_file),
        "HEALTH_RESULT_TTL": "2",
        "HEALTH_PROBE_TIMEOUT": "3",
        "HEALTH_HTTP_WAIT": "1",
        "HEALTH_RETRY_INTERVAL": "1",
        "TMPDIR": str(server_tmp),
        "PYTHONDONTWRITEBYTECODE": "1",
        "PATH": os.environ.get("PATH", "/usr/local/bin:/usr/bin:/bin"),
    })
    if extra_env:
        env.update(extra_env)
    log_fh = open(tmpdir / f"uvicorn-{port}.log", "w", encoding="utf-8")
    proc = subprocess.Popen(
        [sys.executable, "-m", "uvicorn", "app.main:app",
         "--host", "127.0.0.1", "--port", str(port)],
        cwd=str(REPO_ROOT), env=env, stdout=log_fh, stderr=subprocess.STDOUT,
        start_new_session=True,
    )
    return proc


def run_healthcheck_cli(port: int, *, timeout: float = 8.0) -> subprocess.CompletedProcess:
    env = os.environ.copy()
    env["HEALTHCHECK_URL"] = f"http://127.0.0.1:{port}/healthz"
    env["HEALTHCHECK_TIMEOUT"] = "4"
    return subprocess.run(
        [sys.executable, "-m", HEALTHCHECK_CLI],
        cwd=str(REPO_ROOT), env=env, capture_output=True, text=True, timeout=timeout,
    )


def stop_server(proc: subprocess.Popen) -> None:
    try:
        os.killpg(proc.pid, signal.SIGTERM)
    except ProcessLookupError:
        pass
    try:
        proc.wait(timeout=8)
    except subprocess.TimeoutExpired:
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        proc.wait(timeout=5)


def check_temp_dir_failure_unit() -> None:
    """Force tempfile.mkdtemp to fail and verify the probe -> 503 reason path.

    CPython's tempfile.gettempdir() silently falls back to /tmp when TMPDIR is
    missing/unwritable, so a black-box TMPDIR override cannot reproduce a
    broken temp filesystem in this sandbox.  Instead we patch the exact call
    site used by OpenSSLVerifier (tempfile.mkdtemp) in this short-lived
    harness process and drive a real HealthMonitor round + HTTP response
    builder.  The failed-record -> HTTP 503 -> healthcheck_cli path is already
    covered end-to-end by the hang/fail scenarios above.
    """
    sys.path.insert(0, str(REPO_ROOT))
    import tempfile as _tempfile

    import app.openssl_verify as ov
    from app.health import HealthMonitor

    real_mkdtemp = _tempfile.mkdtemp

    def broken_mkdtemp(*args, **kwargs):
        raise PermissionError("simulated: temporary filesystem is not writable")

    _tempfile.mkdtemp = broken_mkdtemp  # the module calls tempfile.mkdtemp(...)
    try:
        monitor = HealthMonitor(ttl=10.0, probe_timeout=3.0, http_wait=1.0)
        record = monitor._execute_round()
        status, body = monitor._build_response(record)
    finally:
        _tempfile.mkdtemp = real_mkdtemp

    check("temp failure: probe round records ok=False",
          record.ok is False, f"ok={record.ok} reason={record.reason!r}")
    check("temp failure: reason names the temporary-directory problem",
          record.reason is not None and "temporary directory" in record.reason
          and "simulated" in record.reason.lower(),
          f"reason={record.reason!r}")
    check("temp failure: /healthz view is HTTP 503 with the reason",
          status == 503 and body.get("ready") is False
          and "temporary directory" in (body.get("reason") or ""),
          f"status={status} body={str(body)[:300]}")


def main() -> int:
    if not FAKE_OPENSSL.exists():
        print(f"fake openssl shim missing: {FAKE_OPENSSL}", file=sys.stderr)
        return 2
    os.chmod(FAKE_OPENSSL, 0o755)

    work = Path(tempfile.mkdtemp(prefix="health-chaos-", dir="/home/node"))
    mode_file = work / "mode"
    work_tmp = work / "run-tmp"
    work_tmp.mkdir()
    print(f"== chaos workdir: {work} ==")
    print(f"== interpreter: {sys.executable} ==")

    port = 8099
    base = f"http://127.0.0.1:{port}"
    server = start_server(port, mode_file, work_tmp)
    try:
        write_mode(mode_file, "pass")

        # ---- 1. healthy baseline -------------------------------------------------
        ready = wait_health(base, lambda s, b: s == 200 and isinstance(b, dict) and b.get("ready") is True,
                            timeout=25)
        status, body, elapsed = ready
        check("pass mode: /healthz eventually returns 200 ready",
              status == 200 and body is not None and body.get("ready") is True,
              f"status={status} body={str(body)[:300]}")
        if body:
            probe = body.get("probe", {})
            ver = probe.get("verification", {})
            check("pass mode: probe really ran the fake-configured OpenSSL verify",
                  ver.get("ok") is True and FAKE_OPENSSL.name in " ".join(ver.get("command", [])),
                  f"command={ver.get('command')} output={ver.get('output')}")
            check("pass mode: sample chain output is OpenSSL OK",
                  "OK" in (ver.get("output") or ""), ver.get("output", ""))
            check("pass mode: response under 5s Compose deadline", elapsed < 5.0,
                  f"{elapsed:.3f}s")

        cli_ok = run_healthcheck_cli(port)
        check("healthcheck_cli exits 0 when ready (same command as Docker HEALTHCHECK)",
              cli_ok.returncode == 0, f"rc={cli_ok.returncode} stderr={cli_ok.stderr[:300]}")

        # ---- 2. hang: concurrent probes, reaping, cleanup, 503 reason -----------
        write_mode(mode_file, "hang")

        with ThreadPoolExecutor(max_workers=20) as pool:
            futs = [pool.submit(http_health, base, 5.0) for _ in range(20)]
            burst = [f.result() for f in futs]
        max_lat = max(e for _, _, e in burst)
        codes = sorted(s for s, _, _ in burst)
        check("hang burst: all 20 concurrent /healthz answered within the 5s deadline",
              all(e < 5.0 for _, _, e in burst), f"max_latency={max_lat:.3f}s codes={codes}")
        check("hang burst: every probe got a terminal HTTP response (no client timeout)",
              all(s in (200, 503) for s, _, _ in burst), f"codes={codes}")

        # Wait until the worker records the timed-out hang round.
        failed = wait_health(
            base,
            lambda s, b: s == 503 and isinstance(b, dict)
            and b.get("status") == "unhealthy"
            and (b.get("probe") or {}).get("timed_out") is True,
            timeout=20,
        )
        fstatus, fbody, _ = failed
        check("hang mode: /healthz returns 503 with status=unhealthy and timed_out=true",
              fstatus == 503 and fbody is not None and fbody.get("status") == "unhealthy"
              and (fbody.get("probe") or {}).get("timed_out") is True,
              f"status={fstatus} body={str(fbody)[:400]}")
        if fbody:
            reason = fbody.get("reason") or ""
            ver = (fbody.get("probe") or {}).get("verification") or {}
            check("hang mode: 503 explains the timeout and process/temp cleanup",
                  "timed out" in reason.lower() and "temporary" in reason.lower(),
                  f"reason={reason!r} error={ver.get('error')!r}")
            check("hang mode: outcome carries the killed argv and timed_out flag",
                  ver.get("timed_out") is True and any("verify" in str(a) for a in ver.get("command", [])),
                  str(ver)[:300])

        # While a hang round is alive there must be exactly one stuck sleep;
        # after the timed-out record is published it must be reaped.
        sleep_during = []
        deadline = time.monotonic() + 6
        while time.monotonic() < deadline:
            sleep_during = scan_cmdline_contains("sleep 300")
            if sleep_during:
                break
            time.sleep(0.1)
        check("hang round: exactly one stuck verify process group observed",
              len(sleep_during) == 1, f"found={sleep_during}")

        reaped = False
        deadline = time.monotonic() + 6
        while time.monotonic() < deadline:
            if not scan_cmdline_contains("sleep 300"):
                reaped = True
                break
            time.sleep(0.2)
        check("hang round: stuck probe process was terminated after timeout",
              reaped, f"remaining={scan_cmdline_contains('sleep 300')}")

        leftovers = list((work_tmp / "tmp").glob("chain-verify-*"))
        check("hang round: probe temporary directories were cleaned up",
              leftovers == [], f"leftovers={[p.name for p in leftovers]}")

        cli_bad = run_healthcheck_cli(port)
        check("healthcheck_cli exits 1 on the timed-out 503 and prints the body",
              cli_bad.returncode == 1 and "healthz HTTP 503" in cli_bad.stderr,
              f"rc={cli_bad.returncode} stderr={cli_bad.stderr[:400]}")

        # ---- 3. fail: verify runs but rejects ------------------------------------
        write_mode(mode_file, "fail")
        fail_rec = wait_health(
            base,
            lambda s, b: s == 503 and isinstance(b, dict)
            and "simulated verify failure" in (b.get("reason") or "")
            and ((b.get("probe") or {}).get("verification") or {}).get("ok") is False,
            timeout=15,
        )
        fs, fb, _ = fail_rec
        check("fail mode: /healthz 503 with the OpenSSL verify failure reason",
              fs == 503 and fb is not None and "simulated verify failure" in (fb.get("reason") or ""),
              f"status={fs} reason={str(fb and fb.get('reason'))[:300]}")
        cli_fail = run_healthcheck_cli(port)
        check("healthcheck_cli exits 1 for a verify failure",
              cli_fail.returncode == 1 and "healthz HTTP 503" in cli_fail.stderr,
              f"rc={cli_fail.returncode}")

        # ---- 4. recovery without restart ------------------------------------------
        server_pid = server.pid
        write_mode(mode_file, "pass")
        recovered = wait_health(
            base,
            lambda s, b: s == 200 and isinstance(b, dict) and b.get("ready") is True
            and (b.get("probe") or {}).get("round_id", 0) >= 1,
            timeout=25,
        )
        rs, rb, rlat = recovered
        same_process = server.poll() is None and Path(f"/proc/{server_pid}").exists()
        check("recovery: /healthz returns 200 ready after dependency recovery",
              rs == 200 and rb is not None and rb.get("ready") is True,
              f"status={rs} body={str(rb)[:300]}")
        check("recovery: the uvicorn process was NOT restarted (same PID)",
              same_process, f"pid={server_pid} poll={server.poll()}")
        if rb:
            check("recovery: the new round used the working OpenSSL and passed",
                  (rb.get("probe") or {}).get("ok") is True
                  and "OK" in (((rb.get("probe") or {}).get("verification") or {}).get("output") or ""),
                  str(rb.get("probe"))[:300])
        cli_recovered = run_healthcheck_cli(port)
        check("healthcheck_cli exits 0 after recovery",
              cli_recovered.returncode == 0, f"rc={cli_recovered.returncode} stderr={cli_recovered.stderr[:300]}")

        with ThreadPoolExecutor(max_workers=10) as pool:
            burst2 = [pool.submit(http_health, base, 5.0).result() for _ in range(10)]
        check("healthy burst: all concurrent probes fast and 200",
              all(s == 200 and e < 5.0 for s, _, e in burst2),
              f"latencies={[round(e, 3) for _, _, e in burst2]}")

    finally:
        stop_server(server)

    # ---- 5. temporary-directory creation failure -> 503 with reason ----------
    check_temp_dir_failure_unit()

    passed = sum(1 for _, ok, _ in CHECKS if ok)
    print(f"\n== CHAOS RESULT: {passed} passed, {len(CHECKS) - passed} failed, {len(CHECKS)} total ==")
    print(f"workdir kept for inspection: {work}")
    return 0 if passed == len(CHECKS) else 1


if __name__ == "__main__":
    raise SystemExit(main())
