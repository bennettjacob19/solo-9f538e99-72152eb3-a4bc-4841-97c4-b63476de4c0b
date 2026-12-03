"""OpenSSL CLI verification of the exact deployed chain PEM.

For every terminal group the planner writes the *same* ordered chain string
that is returned to the caller into a temporary directory and runs::

    openssl verify \
        -no-CAfile -no-CApath -no-CAstore \
        -CAfile <group-roots.pem> \
        [-untrusted <chain-minus-leaf.pem>] \
        -attime <activation epoch seconds> \
        -purpose sslserver \
        -verify_hostname <domain> \
        leaf.pem

Only the group's own trusted roots are loaded as trust anchors: the default
CA file/path/store are explicitly disabled and SSL_CERT_* environment variables
are scrubbed.  Validity at the activation instant (``-attime``), TLS server
purpose (``-purpose sslserver``) and the DNS name (``-verify_hostname``) are all
enforced by OpenSSL itself.

The result (exit code, combined output, exact argv and OpenSSL version) is
returned and embedded in the API response for auditability.

The readiness probe (``app.health``) runs the *same* :class:`OpenSSLVerifier`
code path against a built-in sample chain, so a healthy ``/healthz`` proves
the exact binary and temporary-directory machinery that trial planning uses.

Timeout handling is strict: the child is spawned in its own process group and
on timeout the whole group is terminated (SIGTERM then SIGKILL), the child is
reaped and the temporary directory is always removed.
"""

from __future__ import annotations

import hashlib
import os
import shutil
import signal
import subprocess
import tempfile
import threading
from collections import OrderedDict
from dataclasses import dataclass

from .certstore import split_pem_blocks

# Environment variables that could make OpenSSL load extra trust anchors.
_SCRUB_ENV = ("SSL_CERT_FILE", "SSL_CERT_DIR", "SSL_CERT_PATH")

#: Maximum number of distinct verification outcomes kept in the memo cache.
#: The cache is keyed by full PEM hashes plus time/domain, so a long-running
#: service with many distinct requests must not grow it without bound.
DEFAULT_CACHE_MAX = 256

#: Grace period between SIGTERM and SIGKILL for a timed-out verify group.
_KILL_GRACE_SECONDS = 2.0


def configured_openssl_binary() -> str:
    """Resolve the OpenSSL binary used by BOTH planning and the health probe.

    Single source of truth for ``OPENSSL_BIN`` (default ``openssl``); the
    ``/healthz`` sample probe and ``POST /api/v1/chain/plan`` therefore always
    exercise the exact same configured executable.
    """
    return os.environ.get("OPENSSL_BIN", "openssl")


@dataclass
class VerifyOutcome:
    ok: bool
    returncode: int | None
    output: str
    argv: list[str]
    openssl_version: str
    timed_out: bool = False
    error: str | None = None

    def to_dto(self) -> dict:
        return {
            "ok": self.ok,
            "returncode": self.returncode,
            "timed_out": self.timed_out,
            "command": self.argv,
            "output": self.output.strip(),
            "openssl_version": self.openssl_version,
            "error": self.error,
        }


def _terminate_process_group(proc: subprocess.Popen) -> None:
    """Kill every process in ``proc``'s process group and reap it.

    The verify child is started with ``start_new_session=True`` so it is the
    leader of a dedicated group; killing the group also reaps any wrapper or
    grandchild (e.g. a misbehaving ``OPENSSL_BIN`` shim that spawns a hung
    helper instead of exec-ing openssl).
    """
    try:
        pgid = os.getpgid(proc.pid)
    except ProcessLookupError:
        pgid = None
    if pgid is not None:
        try:
            os.killpg(pgid, signal.SIGTERM)
        except ProcessLookupError:
            pass
        try:
            proc.wait(timeout=_KILL_GRACE_SECONDS)
            return
        except subprocess.TimeoutExpired:
            pass
        try:
            os.killpg(pgid, signal.SIGKILL)
        except ProcessLookupError:
            pass
    try:
        proc.kill()
    except ProcessLookupError:
        pass
    try:
        proc.wait(timeout=_KILL_GRACE_SECONDS)
    except subprocess.TimeoutExpired:
        # Last resort: leave the reaper to init; the SIGKILL above is pending.
        pass


class OpenSSLVerifier:
    """Memoizing wrapper around the ``openssl verify`` command."""

    def __init__(
        self,
        binary: str = "openssl",
        timeout: float = 30.0,
        cache_max: int = DEFAULT_CACHE_MAX,
    ) -> None:
        self.binary = binary
        self.timeout = timeout
        self._version = self._detect_version()
        self._no_castore = self._detect_no_castore()
        self._cache: "OrderedDict[str, VerifyOutcome]" = OrderedDict()
        self._cache_lock = threading.Lock()
        self._cache_max = max(0, int(cache_max))
        # Number of actual subprocess invocations (cache misses).
        self.invocations = 0

    def _detect_version(self) -> str:
        try:
            proc = subprocess.run(
                [self.binary, "version"],
                capture_output=True,
                text=True,
                timeout=10,
                check=False,
            )
            return (proc.stdout or proc.stderr).strip()
        except Exception as exc:  # pragma: no cover - environment issue
            return f"{self.binary} (version unavailable: {exc})"

    def _detect_no_castore(self) -> bool:
        """Some OpenSSL builds lack the -no-CAstore verify flag."""
        try:
            proc = subprocess.run(
                [self.binary, "verify", "-help"],
                capture_output=True,
                text=True,
                timeout=10,
                check=False,
            )
            return "-no-CAstore" in ((proc.stdout or "") + (proc.stderr or ""))
        except Exception:
            return False

    @property
    def version(self) -> str:
        return self._version

    def verify_chain(
        self,
        *,
        chain_pem: str,
        roots_pem: str,
        activation_epoch: int,
        domain: str,
        timeout: float | None = None,
    ) -> VerifyOutcome:
        cache_key = "|".join(
            [
                hashlib.sha256(chain_pem.encode("utf-8")).hexdigest(),
                hashlib.sha256(roots_pem.encode("utf-8")).hexdigest(),
                str(activation_epoch),
                domain,
            ]
        )
        with self._cache_lock:
            cached = self._cache.get(cache_key)
            if cached is not None:
                self._cache.move_to_end(cache_key)
                return cached

        outcome = self._run(
            chain_pem=chain_pem,
            roots_pem=roots_pem,
            activation_epoch=activation_epoch,
            domain=domain,
            timeout=self.timeout if timeout is None else timeout,
        )

        with self._cache_lock:
            self._cache[cache_key] = outcome
            self._cache.move_to_end(cache_key)
            while self._cache_max and len(self._cache) > self._cache_max:
                self._cache.popitem(last=False)
            self.invocations += 1
        return outcome

    def _run(
        self,
        *,
        chain_pem: str,
        roots_pem: str,
        activation_epoch: int,
        domain: str,
        timeout: float,
    ) -> VerifyOutcome:
        try:
            chain_blocks = split_pem_blocks(chain_pem, label="deployed chain")
        except Exception as exc:
            return VerifyOutcome(
                ok=False,
                returncode=None,
                output="",
                argv=[],
                openssl_version=self._version,
                error=f"cannot split deployed chain PEM: {exc}",
            )

        leaf_block = chain_blocks[0]
        untrusted_pem = "".join(chain_blocks[1:])

        argv = [
            self.binary,
            "verify",
            # Never inherit the host's default trust store.
            "-no-CAfile",
            "-no-CApath",
        ]
        if self._no_castore:
            argv.append("-no-CAstore")
        argv.extend([
            "-CAfile",
            "roots.pem",
            "-attime",
            str(int(activation_epoch)),
            "-purpose",
            "sslserver",
            "-verify_hostname",
            domain,
        ])
        if untrusted_pem.strip():
            argv.extend(["-untrusted", "untrusted.pem"])
        argv.append("leaf.pem")

        env = {k: v for k, v in os.environ.items() if k not in _SCRUB_ENV}
        env["LANG"] = "C.UTF-8"
        env["LC_ALL"] = "C.UTF-8"

        # The temporary directory is created explicitly and removed in a
        # finally block so a timeout/kill or a write failure never leaks it.
        try:
            tmp = tempfile.mkdtemp(prefix="chain-verify-")
        except Exception as exc:
            return VerifyOutcome(
                ok=False,
                returncode=None,
                output="",
                argv=argv,
                openssl_version=self._version,
                error=(
                    f"cannot create verification temporary directory "
                    f"(tempfile.mkdtemp under {os.environ.get('TMPDIR') or '/tmp'}): {exc}. "
                    "Check that the temporary filesystem is writable and has free space."
                ),
            )

        proc: subprocess.Popen | None = None
        try:
            try:
                with open(os.path.join(tmp, "chain.pem"), "w", encoding="utf-8") as fh:
                    fh.write(chain_pem)
                with open(os.path.join(tmp, "leaf.pem"), "w", encoding="utf-8") as fh:
                    fh.write(leaf_block)
                with open(os.path.join(tmp, "roots.pem"), "w", encoding="utf-8") as fh:
                    fh.write(roots_pem)
                if untrusted_pem.strip():
                    with open(os.path.join(tmp, "untrusted.pem"), "w", encoding="utf-8") as fh:
                        fh.write(untrusted_pem)
            except OSError as exc:
                return VerifyOutcome(
                    ok=False,
                    returncode=None,
                    output="",
                    argv=argv,
                    openssl_version=self._version,
                    error=f"cannot write verification files into {tmp}: {exc}",
                )

            # Own session/process group: on timeout we can reap the verify
            # process and any descendants with killpg.
            proc = subprocess.Popen(
                argv,
                cwd=tmp,
                env=env,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                start_new_session=True,
            )
            try:
                stdout, stderr = proc.communicate(timeout=timeout)
            except subprocess.TimeoutExpired:
                _terminate_process_group(proc)
                try:
                    stdout, stderr = proc.communicate(timeout=_KILL_GRACE_SECONDS)
                except Exception:
                    stdout, stderr = "", ""
                output = ((stdout or "") + (stderr or "")).strip()
                return VerifyOutcome(
                    ok=False,
                    returncode=proc.returncode,
                    output=output,
                    argv=argv,
                    openssl_version=self._version,
                    timed_out=True,
                    error=(
                        f"openssl verify timed out after {timeout:.0f}s; "
                        "the stuck probe process group was terminated and its "
                        "temporary directory was cleaned up"
                    ),
                )

            output = ((stdout or "") + (stderr or "")).strip()
            return VerifyOutcome(
                ok=proc.returncode == 0,
                returncode=proc.returncode,
                output=output,
                argv=argv,
                openssl_version=self._version,
            )
        except FileNotFoundError as exc:
            return VerifyOutcome(
                ok=False,
                returncode=None,
                output="",
                argv=argv,
                openssl_version=self._version,
                error=f"OpenSSL binary not found ({self.binary!r}): {exc}. "
                "Install openssl in the runtime image or set OPENSSL_BIN.",
            )
        except Exception as exc:  # pragma: no cover - defensive
            return VerifyOutcome(
                ok=False,
                returncode=None,
                output="",
                argv=argv,
                openssl_version=self._version,
                error=f"failed to run openssl verify: {exc}",
            )
        finally:
            if proc is not None and proc.poll() is None:
                _terminate_process_group(proc)
            shutil.rmtree(tmp, ignore_errors=True)
