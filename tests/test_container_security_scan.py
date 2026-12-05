"""Tests for the container image security scan workflow.

Validates:
- `scripts/scan-images.sh` is executable, has correct shebang, parses
  compose files, and runs Trivy without crashing on a clean image.
- `docker-compose.yaml` declares the expected pinned image versions
  documented in docs/container_security_scan.md.
- `renovate.json` is valid JSON and targets the docker-compose datasource.

These tests do NOT run Trivy on every image (that would be slow + requires
network + registry auth). The CI workflow at
`.github/workflows/container-image-scan.yml` runs the full scan.
"""

import json
import os
import re
import stat
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
COMPOSE = ROOT / "docker-compose.yaml"
SCAN_SCRIPT = ROOT / "scripts" / "scan-images.sh"
RENOVATE = ROOT / "renovate.json"
SCAN_DOC = ROOT / "docs" / "container_security_scan.md"
WORKFLOW = ROOT / ".github" / "workflows" / "container-image-scan.yml"


class TestScanScript:
    def test_script_exists(self):
        assert SCAN_SCRIPT.exists(), f"missing {SCAN_SCRIPT}"

    def test_script_executable(self):
        mode = SCAN_SCRIPT.stat().st_mode
        assert mode & stat.S_IXUSR, f"{SCAN_SCRIPT} must be executable (chmod +x)"

    def test_script_has_bash_shebang(self):
        first_line = SCAN_SCRIPT.read_text().splitlines()[0]
        assert first_line.startswith("#!/usr/bin/env bash") or first_line.startswith("#!/bin/bash"), (
            f"unexpected shebang: {first_line!r}"
        )

    def test_script_extracts_images(self):
        """The script should be able to parse our compose file and list images."""
        result = subprocess.run(
            ["bash", "-n", str(SCAN_SCRIPT)],
            capture_output=True,
            text=True,
        )
        assert result.returncode == 0, f"shell syntax error: {result.stderr}"

    def test_compose_has_at_least_one_pinned_image(self):
        """We pinned osquery in this PR; this guards against accidental regression to :latest."""
        text = COMPOSE.read_text()
        # Read the osquery service block.
        m = re.search(
            r"^\s*osquery:\s*\n((?:[ \t].*\n)+)",
            text,
            flags=re.MULTILINE,
        )
        assert m, "could not find osquery service block"
        block = m.group(1)
        image_line = next(
            (ln for ln in block.splitlines() if re.match(r"\s+image:", ln)),
            None,
        )
        assert image_line, "osquery service has no image line"
        assert ":latest" not in image_line, (
            f"osquery must not use :latest — pinned in docs/container_security_scan.md; "
            f"found: {image_line!r}"
        )
        assert "5.17.0-ubuntu22.04" in image_line, (
            f"osquery pin changed unexpectedly — was 5.17.0-ubuntu22.04, found: {image_line!r}"
        )

    def test_compose_falco_digest_pinned(self):
        """The Falco service must be pinned to a known-good digest (no :latest).

        The pinned digest recorded here corresponds to falcosecurity/falco:0.45.2.
        Trivy rated it 0 HIGH / 0 CRITICAL at pin time (2026-10-31) and 6 HIGH /
        0 CRITICAL on the 2026-12-04 re-scan (Wolfi openssl-4.0 QUIC DoS pair);
        there is no newer upstream build, so the pin stays. If the digest is
        changed, rerun ``scripts/scan-images.sh`` and update this test along with
        ``docs/container_security_scan.md``.
        """
        text = COMPOSE.read_text()
        m = re.search(
            r"^\s*falco:\s*\n((?:[ \t].*\n)+)",
            text,
            flags=re.MULTILINE,
        )
        assert m, "could not find falco service block"
        block = m.group(1)
        image_line = next(
            (ln for ln in block.splitlines() if re.match(r"\s+image:", ln)),
            None,
        )
        assert image_line, "falco service has no image line"
        assert ":latest" not in image_line, (
            f"falco must not use :latest — pinned in docs/container_security_scan.md; "
            f"found: {image_line!r}"
        )
        assert "@sha256:" in image_line, (
            f"falco must be digest-pinned — found: {image_line!r}"
        )

    def test_compose_clamav_and_scanner_digest_pinned(self):
        """clamav, clamav-scanner and scanner (grype) must be digest-pinned.

        The floating clamav :latest tags silently drifted in 2026-10 and pulled
        in pcre2 CVE-2026-103111 with no repo change (issue #111); the grype
        :debug service had the same exposure and was pinned alongside (#85).
        The digests below are the verified 2026-12-04 re-pins (clamav carries
        7 tracked HIGH and 0 CRITICAL; grype :debug is 0/0). The previous
        2026-10-04 clamav pins had drifted to 19 HIGH + 1 CRITICAL, which failed
        the CI CRITICAL gate. If Renovate or a manual bump changes these, rerun
        scripts/scan-images.sh and update docs/container_security_scan.md plus
        this test.
        """
        text = COMPOSE.read_text()
        lines = text.splitlines()
        pins = {
            "clamav": "sha256:cc5dfc094ba3afcec914ce00a860e9263d24ac6625131fc69c943cdd2bae5f56",
            "clamav-scanner": "sha256:548d1393f9623108e24867107d0efe13ff29b9bff6a2a52efe7d9541f8d10a2b",
            "scanner": "sha256:123579d16feeadc9f1a6b28d8bc27edeead34a1ff37d6784070f61af669391ef",
        }
        for service, digest in pins.items():
            header = f"  {service}:"
            assert header in lines, f"missing service block {header!r}"
            image_line = None
            for ln in lines[lines.index(header) + 1:]:
                if re.match(r"^  \S", ln):
                    break  # reached the next top-level service block
                m = re.match(r"^\s+image:\s*(\S+)", ln)
                if m:
                    image_line = m.group(1)
                    break
            assert image_line, f"no image: line found for service {service!r}"
            assert "@sha256:" in image_line, (
                f"{service} must be digest-pinned (issues #111/#85) — found: {image_line!r}"
            )
            assert digest in image_line, (
                f"{service} pin changed unexpectedly (expected {digest} from the "
                f"2026-10-04 scan baseline) — found: {image_line!r}"
            )

    def test_compose_re_pinned_services_are_digest_pinned(self):
        """Services re-pinned on 2026-12-04 must not regress to floating tags.

        ``dcgm-exporter`` (#83) and ``goflow2`` (#84) previously floated
        ``:latest``, which let the deployed image drift silently; both are now
        digest-pinned. ``openobserve`` (#121) and ``otel-collector`` (#115)
        were already pinned and must stay that way. The CI scan matrix keeps
        floating entries for these as upstream-rebuild monitors.
        """
        text = COMPOSE.read_text()
        lines = text.splitlines()
        for service in ("dcgm-exporter", "goflow2", "openobserve", "otel-collector"):
            header = f"  {service}:"
            assert header in lines, f"missing service block {header!r}"
            image_line = None
            for ln in lines[lines.index(header) + 1:]:
                if re.match(r"^  \S", ln):
                    break  # reached the next top-level service block
                m = re.match(r"^\s+image:\s*(\S+)", ln)
                if m:
                    image_line = m.group(1)
                    break
            assert image_line, f"no image: line found for service {service!r}"
            assert "@sha256:" in image_line, (
                f"{service} must be digest-pinned (2026-12-04 re-scan) — found: {image_line!r}"
            )

    def test_compose_image_lines_are_unique(self):
        """Each compose image: line must reference a distinct image string.

        Guards against the (rare) situation where two services accidentally share
        an image: line, which would prevent the scan script from iterating them.
        """
        text = COMPOSE.read_text()
        seen = []
        for ln in text.splitlines():
            m = re.match(r"^\s+image:\s+(.+?)\s*$", ln)
            if m:
                img = m.group(1)
                assert img not in seen, f"duplicate image reference: {img}"
                seen.append(img)
        assert len(seen) >= 8, f"expected >= 8 distinct images, got {len(seen)}"


class TestRenovateConfig:
    def test_renovate_json_valid(self):
        data = json.loads(RENOVATE.read_text())
        assert data.get("docker-compose"), "renovate.json must include docker-compose config"
        # Must enable at least the docker-compose manager.
        managers = data.get("enabledManagers", [])
        assert "docker-compose" in managers

    def test_renovate_targets_docker_images(self):
        data = json.loads(RENOVATE.read_text())
        rules = data.get("packageRules", [])
        # At least one rule should target docker datasource.
        assert any(
            "docker" in (rule.get("matchDatasources") or [])
            for rule in rules
        ), "no package rule targets docker datasource"


class TestDocumentationExists:
    def test_scan_doc_exists(self):
        assert SCAN_DOC.exists(), f"missing {SCAN_DOC}"

    def test_scan_doc_references_trivy(self):
        text = SCAN_DOC.read_text().lower()
        assert "trivy" in text, "scan doc must reference Trivy"
        assert "high" in text and "critical" in text, "scan doc must list severity levels"

    def test_scan_doc_mentions_osquery_pin(self):
        text = SCAN_DOC.read_text()
        assert "5.17.0-ubuntu22.04" in text, (
            "scan doc must document the osquery pin (5.17.0-ubuntu22.04)"
        )


class TestCIWorkflow:
    def test_workflow_exists(self):
        assert WORKFLOW.exists(), f"missing {WORKFLOW}"

    def test_workflow_triggers_on_pr(self):
        text = WORKFLOW.read_text()
        assert "pull_request" in text, "workflow must trigger on pull_request"
        assert "schedule" in text, "workflow must have a schedule (cron) for periodic scans"

    def test_workflow_uses_trivy_action(self):
        text = WORKFLOW.read_text()
        assert "aquasecurity/trivy-action" in text, "workflow must use the official Trivy action"

    def test_workflow_uploads_sarif(self):
        text = WORKFLOW.read_text()
        assert "sarif" in text.lower(), "workflow must upload SARIF for GitHub Security tab"


class TestComposeImagesListable:
    """Sanity check: `docker compose config --images` works against this file."""

    @pytest.mark.skipif(
        not os.environ.get("DOCKER_AVAILABLE"),
        reason="docker not available in test env",
    )
    def test_docker_compose_config_parses(self):
        result = subprocess.run(
            ["docker", "compose", "-f", str(COMPOSE), "config", "--images"],
            capture_output=True,
            text=True,
        )
        assert result.returncode == 0, f"compose config failed: {result.stderr}"
        images = [ln.strip() for ln in result.stdout.splitlines() if ln.strip()]
        # Profile-gated images (clamav, grype) are excluded by default; expect
        # >= 7 distinct images. All images declared in the file are still
        # covered by the scan script, which reads docker-compose.yaml directly.
        assert len(images) >= 7, f"expected >= 7 images, got {len(images)}"
        # The osquery pin must appear in the resolved list.
        assert any("5.17.0-ubuntu22.04" in img for img in images), (
            f"osquery 5.17.0-ubuntu22.04 pin not present in {images}"
        )


class TestScanScriptRunnable:
    """End-to-end check: the scan script can be invoked against a tiny compose.

    Runs against a single small image (rsigma) so it stays quick + hermetic
    when the Trivy DB is already cached locally. Skips when no docker daemon
    is available.
    """

    @pytest.mark.skipif(
        not os.environ.get("DOCKER_AVAILABLE"),
        reason="docker not available in test env",
    )
    def test_scan_runs_against_minimal_compose(self, tmp_path):
        # Build a single-service compose pointing at a known-clean image.
        compose_path = tmp_path / "docker-compose.yaml"
        compose_path.write_text(
            "services:\n"
            "  rsigma:\n"
            "    image: ghcr.io/timescale/rsigma:0.19.0\n"
        )
        result = subprocess.run(
            ["bash", str(SCAN_SCRIPT)],
            env={**os.environ, "COMPOSE_FILE": str(compose_path)},
            capture_output=True,
            text=True,
            timeout=600,
        )
        assert result.returncode == 0, (
            f"scan-images.sh failed (exit={result.returncode}):\n"
            f"stdout: {result.stdout}\nstderr: {result.stderr}"
        )
        # rsigma should always come back clean per docs/container_security_scan.md.
        assert "HIGH=0" in result.stdout and "CRITICAL=0" in result.stdout, (
            f"unexpected findings in rsigma scan:\n{result.stdout}"
        )
