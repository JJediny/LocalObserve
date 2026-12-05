"""Static checks for self-authored image release automation."""

import os
import re
import subprocess
from pathlib import Path


ROOT = Path(__file__).resolve().parent.parent
WORKFLOW = ROOT / ".github" / "workflows" / "release-container-images.yml"
DOCKERFILE = ROOT / "alerts" / "webhook" / "Dockerfile"
SNITCH_DOCKERFILE = ROOT / "images" / "snitch" / "Dockerfile"
DOC = ROOT / "docs" / "container_image_releases.md"
COMPOSE = ROOT / "docker-compose.yaml"
REMOTE_COMPOSE = ROOT / "docker-compose.remote.yaml"


def test_release_workflow_and_real_dockerfile_exist():
    assert WORKFLOW.exists()
    assert DOCKERFILE.exists()
    assert DOC.exists()


def test_webhook_runtime_bases_are_digest_pinned():
    text = DOCKERFILE.read_text(encoding="utf-8")
    # Runtime base must stay digest-pinned and reproducible.
    assert "FROM alpine@sha256:" in text
    # The webhook binary is compiled from source against a pinned commit with
    # a modern Go toolchain; the prebuilt almir/webhook runtime image (old Go
    # stdlib + OpenSSL CVEs, see docs/container_security_scan.md) is gone.
    # NOTE: the pin is a commit hash, not a semver tag — upstream tags are
    # unversioned (no `v` prefix) and stale (newest 2.6.11), so @vX.Y.Z is
    # unresolvable. 2bbdeb9f90b5 is the 2026-09-04 commit reporting 2.8.3.
    assert "go install github.com/adnanh/webhook@2bbdeb9f90b5" in text
    assert "apk add --no-cache git" in text
    assert "almir/webhook" not in text


def test_release_is_tag_driven_and_semver_validated():
    text = WORKFLOW.read_text(encoding="utf-8")
    assert "tags:" in text
    assert "'v*.*.*'" in text
    assert "^v[0-9]+\\.[0-9]+\\.[0-9]+" in text
    assert "Invalid release tag" in text


def test_release_pushes_only_the_buildable_self_authored_image():
    text = WORKFLOW.read_text(encoding="utf-8")
    assert "localobserve-webhook" in text
    assert "./alerts/webhook" in text
    assert "./alerts/webhook/Dockerfile" in text
    assert "config/image_sourcing.yaml" not in text
    assert "Dockerfile.openobserve.distroless" not in text


def test_release_matrix_covers_every_self_authored_dockerfile():
    """Each Dockerfile this repo owns must be a release target.

    `images/snitch/Dockerfile` shipped and was scanned in CI
    (.github/workflows/container-image-scan.yml) long before it was published;
    this guards against a self-authored image silently missing from the release
    matrix again.
    """
    assert SNITCH_DOCKERFILE.exists(), "missing images/snitch/Dockerfile"
    text = WORKFLOW.read_text(encoding="utf-8")
    assert "localobserve-snitch" in text
    assert "./images/snitch" in text
    assert "./images/snitch/Dockerfile" in text


def test_snitch_dockerfile_is_reproducible():
    """Snitch is a release artifact: bases must stay digest-pinned."""
    text = SNITCH_DOCKERFILE.read_text(encoding="utf-8")
    assert "golang:" in text and "@sha256:" in text, "builder base must be digest-pinned"
    assert "gcr.io/distroless/static-debian12:nonroot@sha256:" in text
    assert "CGO_ENABLED=0" in text
    # The module version is the only knob that clears its x/text findings, so it
    # must be an explicit build arg rather than an implicit `latest`.
    assert "ARG SNITCH_VERSION=" in text


def test_release_has_registry_security_and_attestations():
    text = WORKFLOW.read_text(encoding="utf-8")
    assert "packages: write" in text
    assert "id-token: write" in text
    assert "attestations: write" in text
    assert "docker/login-action@v4" in text
    assert "docker/metadata-action@v6" in text
    assert "docker/build-push-action@v7" in text
    assert "actions/attest-build-provenance@v4" in text
    assert "provenance: mode=max" in text
    assert "sbom: true" in text


def test_release_creates_github_release_for_pushed_version_tags():
    text = WORKFLOW.read_text(encoding="utf-8")
    assert "gh release create" in text
    assert "--generate-notes" in text
    assert "startsWith(github.ref, 'refs/tags/v')" in text


class TestRemoteImageOverride:
    """The base compose file builds locally; the override runs published images."""

    def test_base_compose_still_builds_self_authored_services(self):
        text = COMPOSE.read_text(encoding="utf-8")
        assert "image: localobserve-webhook:latest" in text
        assert "image: localobserve-snitch:0.2.2" in text
        assert "context: ./alerts/webhook" in text
        assert "context: ./images/snitch" in text

    def test_remote_override_resets_build_and_pulls_published_images(self):
        assert REMOTE_COMPOSE.exists(), "missing docker-compose.remote.yaml"
        text = REMOTE_COMPOSE.read_text(encoding="utf-8")
        # Count only real service keys — the header comment also mentions them.
        body = "\n".join(
            ln for ln in text.splitlines() if not ln.lstrip().startswith("#")
        )
        # Without `!reset` Compose merges the base build section and still builds.
        assert body.count("build: !reset null") == 2
        assert body.count("pull_policy: always") == 2
        assert "ghcr.io/jjediny/localobserve-webhook:" in text
        assert "ghcr.io/jjediny/localobserve-snitch:" in text
        # Operators must be able to pin a specific release or override a ref.
        assert "LOCALOBSERVE_VERSION" in text
        assert "WEBHOOK_IMAGE" in text
        assert "SNITCH_IMAGE" in text

    def test_release_doc_documents_both_image_modes(self):
        text = DOC.read_text(encoding="utf-8")
        assert "docker-compose.remote.yaml" in text
        assert "ghcr.io/jjediny/localobserve-snitch" in text
        assert "LOCALOBSERVE_VERSION" in text

    @staticmethod
    def _render(extra_file=None):
        cmd = ["docker", "compose", "-f", str(COMPOSE)]
        if extra_file:
            cmd += ["-f", str(extra_file)]
        cmd += ["--profile", "network-inspect", "config"]
        return subprocess.run(cmd, capture_output=True, text=True, cwd=ROOT)

    def test_compose_renders_local_and_remote_modes(self):
        """`docker compose config` must render both modes (needs a Docker CLI)."""
        if not os.environ.get("DOCKER_AVAILABLE"):
            import pytest

            pytest.skip("docker not available in test env")
        local = self._render()
        assert local.returncode == 0, f"local config failed: {local.stderr}"
        assert "localobserve-webhook:latest" in local.stdout
        assert "build:" in local.stdout

        remote = self._render(REMOTE_COMPOSE)
        assert remote.returncode == 0, f"remote config failed: {remote.stderr}"
        assert "ghcr.io/jjediny/localobserve-webhook:" in remote.stdout
        assert "ghcr.io/jjediny/localobserve-snitch:" in remote.stdout
        # The build sections must be gone, otherwise Compose would rebuild.
        assert not re.search(r"^\s+build:", remote.stdout, flags=re.MULTILINE)
