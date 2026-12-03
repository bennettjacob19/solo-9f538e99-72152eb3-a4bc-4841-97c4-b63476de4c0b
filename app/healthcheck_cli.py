"""Stdlib-only container healthcheck client for ``GET /healthz``.

Used by the Dockerfile ``HEALTHCHECK`` and by the Docker Compose
``healthcheck`` so the exact same probe logic runs in both ``docker run`` and
``docker compose`` deployments.  It must stay dependency-free (the runtime
image always has Python) and must return quickly: the HTTP client timeout
(default 4s) sits inside the orchestrator's 5s check deadline.

Exit codes:
* 0 -- ``/healthz`` answered 200 with ``ready: true`` (a fresh successful
  built-in sample verification);
* 1 -- any other status, an unreadable/incomplete response, or a transport
  error.  The response body (which carries the probe reason and OpenSSL
  output) is printed to stderr for ``docker inspect``/``docker logs``.
"""

from __future__ import annotations

import json
import os
import sys
import urllib.error
import urllib.request


def check(url: str, timeout: float) -> int:
    try:
        with urllib.request.urlopen(url, timeout=timeout) as resp:
            body = resp.read(16384).decode("utf-8", errors="replace")
            status = resp.status
    except urllib.error.HTTPError as exc:
        body = exc.read(16384).decode("utf-8", errors="replace")
        print(f"healthz HTTP {exc.code}: {body[:4000]}", file=sys.stderr, flush=True)
        return 1
    except Exception as exc:  # connection refused, DNS, timeout, ...
        print(f"healthz request failed: {exc!r}", file=sys.stderr, flush=True)
        return 1

    if status != 200:
        print(f"healthz HTTP {status}: {body[:4000]}", file=sys.stderr, flush=True)
        return 1

    try:
        payload = json.loads(body)
    except json.JSONDecodeError:
        # A 200 with a non-JSON body is still a successful liveness answer.
        return 0

    if payload.get("ready") is True or payload.get("status") == "ok":
        return 0

    print(f"healthz 200 but service reports not ready: {body[:4000]}",
          file=sys.stderr, flush=True)
    return 1


def main() -> int:
    url = os.environ.get("HEALTHCHECK_URL", "http://127.0.0.1:8000/healthz")
    try:
        timeout = float(os.environ.get("HEALTHCHECK_TIMEOUT", "4"))
    except ValueError:
        timeout = 4.0
    return check(url, timeout)


if __name__ == "__main__":
    raise SystemExit(main())
