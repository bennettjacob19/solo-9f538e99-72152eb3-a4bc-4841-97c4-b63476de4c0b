"""Readiness probe backed by a real OpenSSL verification round.

The old ``/healthz`` only ran ``openssl version`` in a throwaway verifier, so
a binary that reports a version but cannot execute ``verify`` (or a runtime
that cannot create its temporary directory) still produced HTTP 200 and made
Docker Compose mark the container healthy.

This module fixes that: a background :class:`HealthMonitor` repeatedly runs the
*same* :class:`app.openssl_verify.OpenSSLVerifier` code path used by
``POST /api/v1/chain/plan`` against the bundled sample PKI in
``app/healthcheck_pki/`` (leaf + health intermediate, anchored by the health
root, with ``-attime now -purpose sslserver -verify_hostname``).

Contract implemented here:

* The service is reported ready (HTTP 200) only after the first sample round
  succeeds.
* A successful result is served for at most ``HEALTH_RESULT_TTL`` seconds
  (default 10); afterwards a new round is required and ``/healthz`` answers
  503 ``rechecking`` until the replacement lands.
* There is exactly one probe round at a time (a single worker thread); all
  concurrent ``/healthz`` calls observe and wait on that same round via a
  condition variable -- they never spawn parallel probes.
* The HTTP handler waits at most ``HEALTH_HTTP_WAIT`` seconds (default 2s),
  comfortably inside the Compose healthcheck's 5s timeout; it never blocks a
  planning request (the planner has its own verifier and runs in the FastAPI
  thread pool).
* A failed round yields HTTP 503 with the reason and the full OpenSSL
  outcome.  Timeout rounds kill the whole verify process group and remove the
  temporary directory inside :class:`OpenSSLVerifier`.
* The worker keeps retrying (failed rounds after ``HEALTH_RETRY_INTERVAL``
  seconds), so recovering OpenSSL/the temp filesystem makes the endpoint
  ready again without restarting the process.
"""

from __future__ import annotations

import json
import logging
import os
import threading
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path

from . import __version__
from .openssl_verify import OpenSSLVerifier, VerifyOutcome, configured_openssl_binary

logger = logging.getLogger("chain_planner.health")

HEALTH_PKI_DIR = Path(__file__).resolve().parent / "healthcheck_pki"
SAMPLE_DOMAIN = "healthcheck.edge-chain-planner.local"
SAMPLE_LEAF = "health-leaf.pem"
SAMPLE_INTERMEDIATE = "health-intermediate.pem"
SAMPLE_ROOT = "health-root.pem"

#: Hard ceiling for serving a successful probe result (seconds).
DEFAULT_RESULT_TTL = 10.0
#: Per-round OpenSSL timeout for the background probe (seconds).  The HTTP
#: response timeout is independent and much shorter.
DEFAULT_PROBE_TIMEOUT = 10.0
#: How long a /healthz request may wait for the current/first round.
DEFAULT_HTTP_WAIT = 2.0
#: Pause between failed rounds before retrying (dependency recovery latency).
DEFAULT_RETRY_INTERVAL = 2.0


def _env_float(name: str, default: float, *, minimum: float = 0.1,
               maximum: float = 600.0) -> float:
    raw = os.environ.get(name)
    if raw is None or not raw.strip():
        return default
    try:
        value = float(raw.strip())
    except ValueError:
        logger.warning("ignoring invalid %s=%r; using %s", name, raw, default)
        return default
    return min(max(value, minimum), maximum)


def _utc_iso(epoch_seconds: float) -> str:
    return datetime.fromtimestamp(epoch_seconds, tz=timezone.utc).strftime(
        "%Y-%m-%dT%H:%M:%SZ"
    )


@dataclass
class ProbeRecord:
    round_id: int
    ok: bool
    timed_out: bool
    started_wall: float
    finished_wall: float
    started_mono: float
    finished_mono: float
    duration_seconds: float
    domain: str
    openssl_version: str
    reason: str | None = None
    outcome_dto: dict | None = None
    sample_files: list[str] = field(default_factory=list)

    def age_seconds(self, now_mono: float) -> float:
        return max(0.0, now_mono - self.finished_mono)

    def to_probe_dto(self, *, now_mono: float, ttl: float,
                     round_running: bool) -> dict:
        age = self.age_seconds(now_mono)
        return {
            "round_id": self.round_id,
            "ok": self.ok,
            "timed_out": self.timed_out,
            "in_flight": round_running,
            "domain": self.domain,
            "openssl_version": self.openssl_version,
            "started_at_utc": _utc_iso(self.started_wall),
            "finished_at_utc": _utc_iso(self.finished_wall),
            "duration_seconds": round(self.duration_seconds, 3),
            "age_seconds": round(age, 2),
            "ttl_seconds": ttl,
            "fresh": self.ok and age <= ttl,
            "reason": self.reason,
            "sample_chain_files": self.sample_files,
            "verification": self.outcome_dto,
        }


class HealthMonitor:
    """Owns the single background probe loop and the latest probe record."""

    def __init__(
        self,
        *,
        verifier: OpenSSLVerifier | None = None,
        ttl: float | None = None,
        probe_timeout: float | None = None,
        http_wait: float | None = None,
        retry_interval: float | None = None,
        binary: str | None = None,
        pki_dir: Path | None = None,
    ) -> None:
        self.ttl = _env_float("HEALTH_RESULT_TTL", DEFAULT_RESULT_TTL) if ttl is None else ttl
        self.probe_timeout = (
            _env_float("HEALTH_PROBE_TIMEOUT", DEFAULT_PROBE_TIMEOUT)
            if probe_timeout is None else probe_timeout
        )
        self.http_wait = (
            _env_float("HEALTH_HTTP_WAIT", DEFAULT_HTTP_WAIT, maximum=4.0)
            if http_wait is None else http_wait
        )
        self.retry_interval = (
            _env_float("HEALTH_RETRY_INTERVAL", DEFAULT_RETRY_INTERVAL)
            if retry_interval is None else retry_interval
        )
        self.binary = binary or configured_openssl_binary()
        self.pki_dir = Path(pki_dir) if pki_dir is not None else HEALTH_PKI_DIR
        self.sample_domain = os.environ.get("HEALTH_SAMPLE_DOMAIN", SAMPLE_DOMAIN)

        # The verifier (and its `openssl version` / `-help` capability probes)
        # is created lazily inside the worker thread so FastAPI startup and the
        # first /healthz response are never blocked by a slow OpenSSL binary.
        self._verifier: OpenSSLVerifier | None = verifier
        self._verifier_lock = threading.Lock()
        self._sample_chain_pem: str | None = None
        self._sample_root_pem: str | None = None
        self._sample_files: list[str] = []
        self._sample_load_error: str | None = None
        self._load_sample()

        self._cond = threading.Condition()
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self._last: ProbeRecord | None = None
        self._round_seq = 0
        self._round_running = False

    def _get_verifier(self) -> OpenSSLVerifier:
        if self._verifier is None:
            with self._verifier_lock:
                if self._verifier is None:
                    self._verifier = OpenSSLVerifier(
                        binary=self.binary, timeout=self.probe_timeout
                    )
        return self._verifier

    # ------------------------------------------------------------------ setup
    def _load_sample(self) -> None:
        try:
            leaf = (self.pki_dir / SAMPLE_LEAF).read_text(encoding="utf-8")
            inter = (self.pki_dir / SAMPLE_INTERMEDIATE).read_text(encoding="utf-8")
            root = (self.pki_dir / SAMPLE_ROOT).read_text(encoding="utf-8")
            manifest = self.pki_dir / "health-sample.json"
            if manifest.is_file():
                meta = json.loads(manifest.read_text(encoding="utf-8"))
                if meta.get("domain"):
                    self.sample_domain = str(meta["domain"])
            self._sample_chain_pem = leaf + inter
            self._sample_root_pem = root
            self._sample_files = [SAMPLE_LEAF, SAMPLE_INTERMEDIATE, SAMPLE_ROOT]
        except Exception as exc:  # pragma: no cover - fixture packaging issue
            self._sample_load_error = (
                f"built-in health sample PKI could not be loaded from {self.pki_dir}: {exc}"
            )
            logger.error(self._sample_load_error)

    @property
    def openssl_version(self) -> str:
        if self._verifier is None:
            return f"{self.binary} (version detection pending)"
        return self._verifier.version

    # ------------------------------------------------------------- lifecycle
    def start(self) -> None:
        """Start the single background probe worker (idempotent)."""
        with self._cond:
            if self._thread is not None and self._thread.is_alive():
                return
            self._stop.clear()
            self._thread = threading.Thread(
                target=self._worker_loop,
                name="health-probe",
                daemon=True,
            )
            self._thread.start()

    def stop(self, timeout: float = 2.0) -> None:
        self._stop.set()
        thread = self._thread
        if thread is not None and thread is not threading.current_thread():
            thread.join(timeout=timeout)

    # ----------------------------------------------------------------- round
    def _execute_round(self) -> ProbeRecord:
        """Run exactly one sample-chain verification round."""
        with self._cond:
            self._round_seq += 1
            round_id = self._round_seq
            self._round_running = True
        started_mono = time.monotonic()
        started_wall = time.time()
        verifier = self._get_verifier()
        try:
            if self._sample_load_error is not None:
                outcome = VerifyOutcome(
                    ok=False,
                    returncode=None,
                    output="",
                    argv=[],
                    openssl_version=verifier.version,
                    error=self._sample_load_error,
                )
            else:
                assert self._sample_chain_pem is not None
                assert self._sample_root_pem is not None
                outcome = verifier.verify_chain(
                    chain_pem=self._sample_chain_pem,
                    roots_pem=self._sample_root_pem,
                    activation_epoch=int(time.time()),
                    domain=self.sample_domain,
                    timeout=self.probe_timeout,
                )
        except Exception as exc:  # defensive: a probe round must never kill worker
            outcome = VerifyOutcome(
                ok=False,
                returncode=None,
                output="",
                argv=[],
                openssl_version=verifier.version,
                error=f"health probe round raised unexpectedly: {exc}",
            )
        finally:
            finished_mono = time.monotonic()
            finished_wall = time.time()
            with self._cond:
                self._round_running = False

        if outcome.ok:
            reason: str | None = None
        else:
            reason = outcome.error
            if not reason:
                snippet = " ".join(outcome.output.split())
                if snippet:
                    reason = f"openssl verify rejected the built-in sample chain: {snippet[:500]}"
                else:
                    reason = (
                        f"openssl verify failed for the built-in sample chain "
                        f"(returncode={outcome.returncode})"
                    )

        record = ProbeRecord(
            round_id=round_id,
            ok=outcome.ok,
            timed_out=outcome.timed_out,
            started_wall=started_wall,
            finished_wall=finished_wall,
            started_mono=started_mono,
            finished_mono=finished_mono,
            duration_seconds=finished_mono - started_mono,
            domain=self.sample_domain,
            openssl_version=outcome.openssl_version,
            reason=reason,
            outcome_dto=outcome.to_dto(),
            sample_files=list(self._sample_files),
        )
        if record.ok:
            logger.info(
                "health probe round #%s OK in %.2fs (openssl=%s)",
                round_id, record.duration_seconds, record.openssl_version,
            )
        else:
            logger.warning(
                "health probe round #%s FAILED in %.2fs timed_out=%s: %s",
                round_id, record.duration_seconds, record.timed_out, reason,
            )
        return record

    def _worker_loop(self) -> None:
        while not self._stop.is_set():
            record = self._execute_round()
            with self._cond:
                self._last = record
                self._cond.notify_all()

            if record.ok:
                # The record may be served until TTL after completion; then the
                # next round starts immediately.  A round that already consumed
                # longer than TTL is followed by an immediate re-check.
                age = time.monotonic() - record.finished_mono
                wait_for = max(0.0, self.ttl - age)
                self._stop.wait(wait_for)
            else:
                self._stop.wait(self.retry_interval)

    # ------------------------------------------------------------- HTTP view
    def evaluate(self) -> tuple[int, dict]:
        """Return ``(http_status, response_body)`` for ``GET /healthz``.

        Never blocks longer than ``http_wait``.  Concurrent callers share the
        single worker round and are all woken by the same condition notify.
        """
        self.start()
        with self._cond:
            last = self._last
            if last is None:
                # First round is still running (or about to start): wait a
                # little for it so a fast dependency yields 200 immediately.
                self._cond.wait(timeout=self.http_wait)
                last = self._last
            elif last.ok and last.age_seconds(time.monotonic()) > self.ttl:
                # Cached success aged out; the worker is starting its refresh.
                # Give the replacement one short window to land.
                self._cond.wait(timeout=self.http_wait)
                last = self._last
            return self._build_response(last)

    def _build_response(self, last: ProbeRecord | None) -> tuple[int, dict]:
        now_mono = time.monotonic()
        base: dict = {
            "service": "edge-chain-planner",
            "version": __version__,
            "openssl": self.openssl_version,
            "probe_config": {
                "result_ttl_seconds": self.ttl,
                "probe_timeout_seconds": self.probe_timeout,
                "http_wait_seconds": self.http_wait,
                "retry_interval_seconds": self.retry_interval,
                "openssl_bin": self.binary,
            },
        }

        if last is None:
            base.update({
                "status": "probing",
                "ready": False,
                "reason": (
                    "initial readiness probe is still running: verifying the built-in "
                    f"sample chain ({self.sample_domain}) with "
                    f"{self.binary!r} in a temporary directory"
                ),
                "probe": {
                    "round_id": 1,
                    "ok": False,
                    "in_flight": True,
                    "domain": self.sample_domain,
                    "openssl_version": self.openssl_version,
                },
            })
            return 503, base

        probe_dto = last.to_probe_dto(
            now_mono=now_mono, ttl=self.ttl, round_running=self._round_running
        )

        if last.ok and last.age_seconds(now_mono) <= self.ttl:
            base.update({
                "status": "ok",
                "ready": True,
                "check": (
                    "built-in sample chain verified with the same OpenSSL binary "
                    "and temporary-directory verification path as "
                    "POST /api/v1/chain/plan"
                ),
                "reason": None,
                "probe": probe_dto,
            })
            return 200, base

        if last.ok:
            base.update({
                "status": "rechecking",
                "ready": False,
                "reason": (
                    f"last successful sample verification is "
                    f"{last.age_seconds(now_mono):.1f}s old, past the {self.ttl:.0f}s "
                    "result TTL; a new probe round is in progress"
                ),
                "probe": probe_dto,
            })
            return 503, base

        base.update({
            "status": "unhealthy",
            "ready": False,
            "reason": last.reason or "sample chain verification failed",
            "probe": probe_dto,
            "recovery": (
                "the background probe retries automatically; once OpenSSL verify "
                "and the temporary directory work again, /healthz returns 200 "
                "without a restart"
            ),
        })
        return 503, base


_monitor: HealthMonitor | None = None
_monitor_lock = threading.Lock()


def get_health_monitor() -> HealthMonitor:
    """Process-wide :class:`HealthMonitor` singleton for the FastAPI app."""
    global _monitor
    if _monitor is None:
        with _monitor_lock:
            if _monitor is None:
                _monitor = HealthMonitor()
    return _monitor
