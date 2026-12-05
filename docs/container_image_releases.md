# Self-authored container image releases

LocalObserve publishes only images that have a real Dockerfile in this repository.
The release workflow is `.github/workflows/release-container-images.yml`.

## Published images

| Image | Build context | Dockerfile | Compose service |
|---|---|---|---|
| `ghcr.io/jjediny/localobserve-webhook` | `./alerts/webhook` | `./alerts/webhook/Dockerfile` | `alert-receiver` |
| `ghcr.io/jjediny/localobserve-snitch` | `./images/snitch` | `./images/snitch/Dockerfile` | `snitch` (`network-inspect` profile) |

Both are built from Dockerfiles in this repository. The webhook runtime stage is
pinned to an Alpine digest and the upstream webhook binary is copied from a
separately pinned build stage; snitch is a static Go binary on a digest-pinned
`gcr.io/distroless/static-debian12:nonroot` base. The aspirational entries in
`config/image_sourcing.yaml` are not release targets until their Dockerfiles
are implemented and independently scanned.

> [!NOTE]
> `localobserve-snitch` was added to the release matrix on 2026-12-04 and is
> published from **v1.2.0** onward. Releases before v1.2.0 contain only
> `localobserve-webhook`.

## Release a version

Create and push a SemVer tag from a clean `main` commit:

```bash
git checkout main
git pull --ff-only origin main
git tag -a v1.0.0 -m "LocalObserve v1.0.0"
git push origin v1.0.0
```

The workflow then:

1. Validates the `vMAJOR.MINOR.PATCH` tag format.
2. Builds each matrix image for `linux/amd64` with Buildx.
3. Runs Trivy against each built image and blocks the release on any
   CRITICAL vulnerability.
4. Publishes the version tag, normalized SemVer tag, minor tag, and
   `latest` for stable releases to GHCR.
5. Publishes BuildKit provenance and SBOM attestations.
6. Creates a GitHub release with generated notes.

The release gate intentionally blocks only CRITICAL findings so known
upstream-rebuild-only Go issues do not prevent a version from being published.
Current evidence (Trivy 0.74.0, DB 2026-12-05, `--scanners vuln --severity
HIGH,CRITICAL --ignore-unfixed`):

| Image | HIGH | CRITICAL | Notes |
|---|---:|---:|---|
| `localobserve-webhook` (fresh local build) | 0 | 0 | `webhook` 2.8.3 @ `2bbdeb9f90b5`, go1.27.4, Alpine 3.24.1 |
| `localobserve-snitch` (fresh local build) | 2 | 0 | `golang.org/x/text` v0.28.0 → CVE-2026-56851 / CVE-2026-56852; needs a snitch release or a `go.mod` replace, not a base bump |
| `ghcr.io/jjediny/localobserve-webhook:1.1.0` (published) | 14 | 0 | Same recipe, but its `apk upgrade` ran 2026-11-10 — stale Alpine packages. Rebuilding and re-publishing clears them. |

Both self-authored images are **0 CRITICAL**, so both pass the release gate.
See `docs/container_security_scan.md` and `.artifacts/rescan-2026-12-04.md`.

> [!WARNING]
> Re-scanning these images locally requires `docker build --pull` (or
> `--pull --no-cache`). A fully cached build of `alerts/webhook` reproduces a
> months-old layer snapshot and reports 30 HIGH / 1 CRITICAL that do not exist
> in the current source tree.

## Running with local vs remote images

The base `docker-compose.yaml` keeps `build:` for both self-authored services,
so the default is a **local build** from this checkout. `docker-compose.remote.yaml`
is an override that swaps both services to the **published GHCR images** and
removes the build sections:

```bash
# Local build (default) — builds ./alerts/webhook and ./images/snitch
docker compose up -d

# Published remote images — pulls ghcr.io/jjediny/localobserve-*:1.2.0
docker compose -f docker-compose.yaml -f docker-compose.remote.yaml up -d
```

Environment variables for the remote override:

| Variable | Default | Purpose |
|---|---|---|
| `LOCALOBSERVE_VERSION` | `1.2.0` | Release tag to pull for both images |
| `WEBHOOK_IMAGE` | `ghcr.io/jjediny/localobserve-webhook:${LOCALOBSERVE_VERSION}` | Full override of the alert-receiver ref |
| `SNITCH_IMAGE` | `ghcr.io/jjediny/localobserve-snitch:${LOCALOBSERVE_VERSION}` | Full override of the snitch ref |

The override uses `build: !reset null` (Compose ≥ 2.24) to drop the base
file's build section and `pull_policy: always` so the deployed artifact is the
published one rather than whatever is in the local image store.

Verified on 2026-12-04 with Docker Compose v5.1.3: both modes start
`alert-receiver` to `healthy` and serve HTTP 200. The published webhook image
also runs under Podman (`podman run … ghcr.io/jjediny/localobserve-webhook:1.1.0`
reported `webhook version 2.8.3`). **Not verified:** nerdctl — no containerd
engine was available on the verification host, so the `!reset` tag is untested
under `nerdctl compose`.

The GHCR packages are public; no registry login is needed to pull:

```bash
docker pull ghcr.io/jjediny/localobserve-webhook:1.1.0
```

If a package is ever made private, log in with a token that has `read:packages`:

```bash
echo "$GITHUB_TOKEN" | docker login ghcr.io -u JJediny --password-stdin
```

## Adding another self-authored image

1. Add and test a real Dockerfile in the repository.
2. Add one `matrix.include` entry to the release workflow with its image name,
   context, and Dockerfile path.
3. Add a static test for the new path and run Trivy against the built image.
4. Update `docker-compose.yaml`, `docker-compose.remote.yaml`, and this
   document only after the image is reproducibly buildable.

Do not add vendor images or the unimplemented distroless targets to the
release matrix. This keeps the release action limited to artifacts owned and
built by LocalObserve.
