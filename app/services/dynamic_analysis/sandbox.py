"""
PhishGuard — Docker sandbox manager (Phase 2: Dynamic Analysis).

Responsibilities
1.  Spin up an *ephemeral* Docker container from a hardened image.
2.  Pass the target URL into the container via an env-var (never as a
    volume-mounted file — prevents path-traversal attacks).
3.  Wait for the container to finish or hit the timeout.
4.  Collect its JSON output from stdout.
5.  **Force-remove** the container regardless of success or failure.

Security hardening applied to every container:
-   ``--network <isolated-bridge>`` — the container can reach the
    internet but NOT the Docker host or other containers.
-   ``--cap-drop ALL`` — no Linux capabilities.
-   ``--read-only`` — read-only root filesystem.
-   ``--tmpfs /tmp`` — writable scratch space.
-   CPU + memory limits from settings.
-   ``--rm`` + explicit ``container.remove(force=True)`` for guaranteed
    self-destruct.
"""

from __future__ import annotations

import json
import logging
from typing import Any

import docker
from docker.errors import APIError, ContainerError, DockerException, ImageNotFound

from app.config import get_settings
from app.models.schemas import (
    DynamicAnalysisResult,
    SSLInfo,
    WHOISInfo,
)

logger = logging.getLogger(__name__)


async def run_sandbox_analysis(url: str) -> DynamicAnalysisResult:
    """
    Launch a sandboxed container to visit *url* and return extracted data.

    The container image (``SANDBOX_IMAGE_NAME``) is expected to:
    -   Read the env-var ``TARGET_URL``.
    -   Run a Playwright headless browser.
    -   Print a single JSON object to stdout with the analysis results.
    -   Exit promptly.

    See ``docker/sandbox_entrypoint.py`` for the in-container script and
    ``docker/Dockerfile.sandbox`` for the image definition.
    """
    settings = get_settings()
    client: docker.DockerClient | None = None
    container = None

    try:
        client = docker.from_env()

        # ── Run the ephemeral container ───────────────────────
        container = client.containers.run(
            image=settings.sandbox_image_name,
            environment={"TARGET_URL": url},
            network=settings.sandbox_network,
            # Security hardening:
            cap_drop=["ALL"],
            read_only=True,
            tmpfs={"/tmp": "size=64M,noexec,nosuid"},
            mem_limit=settings.sandbox_memory_limit,
            nano_cpus=int(settings.sandbox_cpu_limit * 1e9),
            # Container lifecycle:
            detach=True,
            auto_remove=False,  # We handle removal ourselves for reliability
        )

        # Wait (blocking) up to sandbox_timeout_seconds
        exit_info = container.wait(timeout=settings.sandbox_timeout_seconds)
        exit_code = exit_info.get("StatusCode", -1)

        stdout_raw = container.logs(stdout=True, stderr=False).decode("utf-8", errors="replace")
        stderr_raw = container.logs(stdout=False, stderr=True).decode("utf-8", errors="replace")

        if exit_code != 0:
            logger.warning(
                "Sandbox exited with code %d. stderr: %s",
                exit_code,
                stderr_raw[:500],
            )
            return DynamicAnalysisResult(
                sandbox_executed=False,
                error=f"Sandbox exited with code {exit_code}",
            )

        # ── Parse the JSON payload from stdout ────────────────
        payload: dict[str, Any] = json.loads(stdout_raw.strip())
        return _parse_sandbox_payload(payload)

    except ImageNotFound:
        logger.error(
            "Sandbox image '%s' not found. Build it with: "
            "docker build -t %s -f docker/Dockerfile.sandbox docker/",
            settings.sandbox_image_name,
            settings.sandbox_image_name,
        )
        return DynamicAnalysisResult(
            sandbox_executed=False,
            error=f"Sandbox image '{settings.sandbox_image_name}' not found.",
        )

    except (ContainerError, APIError, DockerException, json.JSONDecodeError) as exc:
        logger.exception("Sandbox analysis failed: %s", exc)
        return DynamicAnalysisResult(
            sandbox_executed=False,
            error=f"Docker sandbox unavailable: {exc}",
        )

    finally:
        # ── GUARANTEED SELF-DESTRUCT ──────────────────────────
        if container is not None:
            try:
                container.remove(force=True)
                logger.info("Sandbox container %s destroyed.", container.short_id)
            except Exception:
                logger.exception("Failed to remove sandbox container!")
        if client is not None:
            client.close()


# ── Internal helpers ──────────────────────────────────────────


def _parse_sandbox_payload(payload: dict[str, Any]) -> DynamicAnalysisResult:
    """Convert the raw JSON from the sandbox script into typed models."""
    ssl_raw = payload.get("ssl", {})
    whois_raw = payload.get("whois", {})

    return DynamicAnalysisResult(
        sandbox_executed=True,
        error=payload.get("browser_error"),
        final_url=payload.get("final_url"),
        redirect_chain=payload.get("redirect_chain", []),
        page_title=payload.get("page_title"),
        html_snippet=(payload.get("html_snippet") or "")[:10_000],
        screenshot_path=payload.get("screenshot_path"),
        screenshot_base64=payload.get("screenshot_base64"),
        ssl=SSLInfo(**ssl_raw) if ssl_raw else None,
        whois=WHOISInfo(**whois_raw) if whois_raw else None,
    )
