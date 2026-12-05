# Container Image Vulnerability Scan

**Scan date:** 2026-09-28 (full stack) · **2026-10-03** (`localobserve-webhook` rebuild verification) · **2026-10-10** (recheck: new Go stdlib/x-net wave hit pinned/floating images — see #115) · **2026-10-31** (falco re-pin 0.45.0 → 0.45.2 after CRITICAL regression) · **2026-12-04** (full re-scan + re-pin gate; raw evidence in [`.artifacts/rescan-2026-12-04.md`](../.artifacts/rescan-2026-12-04.md))
**Scanner:** [Trivy](https://github.com/aquasecurity/trivy) v0.74.0 (local install via Docker / mise)
**Severity filter:** `HIGH`, `CRITICAL` (MEDIUM/LOW intentionally excluded to focus on actionable risk)
**Methodology:** All images declared in `docker-compose.yaml` were pulled locally and scanned. The self-built `localobserve-webhook` and `localobserve-snitch` images are included: Trivy's `gobinary` scanner reads the Go module and stdlib info embedded in the compiled binaries, so local builds have real vulnerability findings too. Host filesystem / mounted volumes are out of scope (covered separately by the secret scanner evaluation, see issue #58).

> [!IMPORTANT]
> **Re-scan required.** The current numbers reflect the Trivy vulnerability database as of **2026-12-05**. New CVEs are published continuously; this report is a snapshot. The scheduled workflow in `.github/workflows/container-image-scan.yml` re-runs weekly and posts PR comments on regressions.

## Executive Summary

Current state (2026-12-04 re-scan, 12 images):

| Status | Count | Notes |
|---|---:|---|
| ✅ Clean (0 HIGH / 0 CRITICAL) | 4 / 12 | `otel-collector-contrib`, `grype`, `localobserve-webhook`, `rsigma`\* |
| ⚠️ HIGH findings, upstream-waiting | 8 / 12 | `falco` 6, `clamav` 7 + `clamav-scanner` 7, `goflow2` 19, `dcgm-exporter` 5, `openobserve` 3, `osquery` 2, `localobserve-snitch` 2 |
| 🔴 CRITICAL findings | **0 / 12** | The ClamAV pins had drifted to 1 CRITICAL and were failing the CI gate; re-pinned 2026-12-04 |

\* `rsigma` returns **no Trivy results at all** (scratch image, Rust binary) — treat it as "nothing scannable", not "verified clean".

- **0 CRITICAL** across the stack after the 2026-12-04 re-pins.
- **42 HIGH** total on the re-pinned stack, down from the 66 recorded in the September baseline. The largest remaining blocks are profile-gated (`goflow2` 19, `dcgm-exporter` 5) or in-distro base packages awaiting upstream rebuilds.
- The core ingest path is clean again: `otel-collector-contrib` went 9 HIGH → **0** by re-pinning to 0.166.0, reversing the 2026-10-10 "no churn" decision because upstream finally rebuilt (#115).
- **`falco` regressed 0 → 6 HIGH** (Wolfi `openssl-4.0` QUIC DoS pair) and there is no upstream candidate — `falcosecurity/falco:latest` is the pinned digest. This needs a tracking issue, not a suppression.
- **`.trivyignore` shrank from 26 entries to 22** (3 osquery + 19 goflow2) after the re-pins; two stale entries were dropped and one cross-image leak was closed — a goflow2 entry had been silently hiding a real `localobserve-snitch` finding.
- **2026-10-31 falco CRITICAL regression (historical):** the frozen 0.45.0 digest acquired 2 CRITICAL + 6 HIGH; `falcosecurity/falco:0.45.2` was adopted and cleared them.
- **Webhook rebuild verified (2026-10-03):** replacing the prebuilt `almir/webhook` runtime base with a from-source build (`go install github.com/adnanh/webhook@2bbdeb9f90b5` — the 2026-09-04 commit whose `version.go` reports 2.8.3 — on `golang:alpine`, on a pinned Alpine base) cut fixable findings from **2 CRITICAL / 37 HIGH → 0 / 0**. Upstream tags carry no `v` prefix and stop at 2.6.11, so semver pins like `@v2.8.3` are unresolvable; the build pins the commit instead and installs `git` in the builder for the direct VCS fetch.

## 2026-12-04 re-scan and re-pin gate

Full evidence (52 scans, per-CVE tables, ignore-file audit): [`.artifacts/rescan-2026-12-04.md`](../.artifacts/rescan-2026-12-04.md).
The re-pin gate rule is unchanged: adopt a candidate **only** when it is verified
equal-or-better against the *current* vuln DB. This round upstream had rebuilt,
so six of the seven backlog issues moved.

| Issue | Deployed before | Candidate | Verdict |
|---|---|---|---|
| #111 clamav | 19 HIGH / **1 CRITICAL** (failing the CI CRITICAL gate) | `clamav:latest@sha256:cc5dfc09…` 7 / 0 | ✅ re-pinned; pcre2 CVE-2026-103111 **and** the brotli CRITICAL are gone |
| #115 otel-contrib | 9 / 0 | `…-contrib@sha256:3e18fe04…` (0.166.0) **0 / 0** | ✅ re-pinned; reverses the 2026-10-10 "no churn" decision because upstream finally rebuilt |
| #121 openobserve | 4 / 0 | `openobserve@sha256:896361d5…` (v1.2.0) 3 / 0 | ✅ re-pinned; clears zlib1g CVE-2026-85091 |
| #84 goflow2 | 18 / 0 (raw 39) | `goflow2@sha256:f04e1d0e…` 10 / 0 | ⚠️ **pinned, but to the deployed digest** (`d060da53…`), not the cleaner candidate: the newer upstream build **dropped the `nfl` scheme** and breaks this service's NetFlow v5 listener. Upgrading is an operator decision (see below). `v2.2.6` regression reproduced (53 HIGH + 3 CRITICAL) — do not pin it |
| #83 dcgm-exporter | 20 / 0 (raw 22) | `dcgm-exporter@sha256:6cb85cec…` (4.10.0) 5 / 0 | ✅ pinned by digest (was floating `:latest`); Go stdlib findings gone |
| #85 grype | 8 / 0 | `grype:debug@sha256:123579d1…` (0.122.1) **0 / 0** | ✅ re-pinned |
| #87 osquery | 2 / 0 | `5.17.0-ubuntu24.04` 2 / 0 | ⛔ keep pin — no 5.17.1+/5.18.x exists; the 24.04 base carries the identical CVE set |

Net effect on the default compose path: **0 CRITICAL** again (the ClamAV pins
had drifted to 1 CRITICAL and were failing the `Check for CRITICAL findings`
gate on `main`), and the `.trivyignore` shrank from 26 entries to 22.

Three things the re-scan surfaced that are **not** in the backlog issues:

1. **falco regressed 0 → 6 HIGH** on the pinned 0.45.2 digest (Wolfi `openssl-4.0`
   QUIC DoS CVE-2026-107494 / CVE-2026-124709). `falcosecurity/falco:latest`
   resolves to that same digest, so there is no candidate — the pin stays and the
   finding needs a tracking issue rather than a suppression.
2. **`localobserve-snitch` had never been scanned.** It is 2 HIGH / 0 CRITICAL
   (`golang.org/x/text` v0.28.0 → CVE-2026-56851 / CVE-2026-56852). One of the
   two was being hidden *by accident* by a goflow2 entry in `.trivyignore`
   (ID-global suppression leaking across images). Both are now visible.
3. **New osquery finding:** `apt` / `libapt-pkg6.0` CVE-2026-109518 (2 HIGH),
   not covered by any backlog issue.

Known gaps in this round, stated rather than papered over: `rsigma` is a
scratch image with a Rust binary, so Trivy emits **no results at all** for it —
its "0 / 0" means "nothing scannable", not "verified clean". `CVE-2026-76844`
(named in #121) could not be reproduced at any severity against openobserve's
`zlib1g` version, so that issue's CVE ID needs re-checking.

## Per-Image Results

Counts below are post-`.trivyignore` unless noted. The "2026-12-04" column is the
current state; earlier columns are kept for history.

| # | Image | Tag (pinned vs latest) | Size | HIGH | CRIT | Action |
|---|---|---|---:|---:|---:|---|
| 1 | `falcosecurity/falco` | **`@sha256:1562a…` (0.45.2)** | 111 MB | 6 | 0 | ⚠️ Regressed 0 → 6 HIGH on 2026-12-04 (openssl-4.0 QUIC DoS pair). No upstream candidate — `falco:latest` is this same digest. Keep pin; track. |
| 2 | `openobserve/openobserve` | **re-pinned `@sha256:896361…` (v1.2.0, 2026-12-04)** | 308.2 MB | 3 | 0 | ✅ Clears zlib1g CVE-2026-85091 (#121). Remaining: openssl QUIC DoS pair + libzstd1 CVE-2026-124851. |
| 3 | `ghcr.io/timescale/rsigma` | `0.19.0` (pinned) | 39.3 MB | 0 | 0 | ⚠️ **Not a verified clean result** — scratch image + Rust binary, Trivy returns no `Results`. Needs a Rust-aware SCA step to make a real claim. |
| 4 | `clamav/clamav` | **re-pinned `latest@sha256:cc5dfc…` (ClamAV 1.5.5, 2026-12-04)** | 240 MB | 7 | 0 | ✅ Clears pcre2 CVE-2026-103111 (#111) and the brotli **CRITICAL** that the 2026-10-04 pin had drifted into. Remaining: busybox ×3, openssl ×4. |
| 5 | `clamav/clamav` (`:latest_base`) | **re-pinned `latest_base@sha256:548d13…`** | 127 MB | 7 | 0 | ✅ Same improvement as the daemon image. |
| 6 | `localobserve-webhook` | **rebuilt from source** (`webhook@2bbdeb9f90b5` ≈ v2.8.3, go1.27.4, pinned Alpine 3.24.1) | 81 MB | 0 | 0 | ✅ Clean when built with `--pull`. The published `ghcr.io/jjediny/localobserve-webhook:1.1.0` is 14 HIGH / 0 CRITICAL (its `apk upgrade` ran 2026-11-10) — see [container_image_releases.md](container_image_releases.md). |
| 7 | `localobserve-snitch` | **new row** — `snitch@v0.2.2` on distroless static | ~12 MB | 2 | 0 | ⚠️ First recorded scan. `golang.org/x/text` v0.28.0 (CVE-2026-56851/56852); fix needs a snitch release or `go.mod` replace, not a base bump. 0 CRITICAL → passes the release gate. |
| 8 | `osquery/osquery` | **pinned `5.17.0-ubuntu22.04`** | 187.8 MB | 2 | 0 | ⚠️ 2 in-distro base CVEs (libssl3, gpgv) + new `apt` CVE-2026-109518. No upstream rebuild exists (#87). Profile-gated to `agents`. |
| 9 | `otel/opentelemetry-collector-contrib` | **re-pinned `@sha256:3e18fe…` (0.166.0, 2026-12-04)** | 359.8 MB | 0 | 0 | ✅ Clears the whole #115 Go stdlib/x-net wave plus go-jose CVE-2026-116587 and the collector configgrpc/confighttp zstd GHSA. |
| 10 | `nvcr.io/nvidia/k8s/dcgm-exporter` | **pinned `@sha256:6cb85c…` (4.10.0, 2026-12-04)** | 146.9 MB | 5 | 0 | 🟡 20 → 5 HIGH; remaining are Debian 13 base packages. Gated to `gpu` profile. |
| 11 | `netsampler/goflow2` | **pinned `@sha256:d060da5…` (deployed v2.2.7 content)** | 25.5 MB | 19 | 0 | 🟡 Pinned to stop drift, but **not** to the cleaner upstream build — see the `nfl` regression note below. Gated to `netflow` profile. Do **not** pin `v2.2.6` (53 HIGH + 3 CRITICAL). |
| 12 | `anchore/grype` | **re-pinned `:debug@sha256:123579…` (0.122.1)** | — | 0 | 0 | ✅ 8 → 0 HIGH. Compose `scanner` service is gated behind the `scan` profile. |

**CI matrix drift monitors:** the entries for `dcgm-exporter`, `otel-collector-contrib`,
`clamav`, `clamav-base`, `goflow2` and `grype` deliberately float `:latest` in
`.github/workflows/container-image-scan.yml` while compose stays digest-pinned —
a floating entry dropping to 0 is the signal to run the re-pin gate again.

## Findings Detail

Full per-CVE tables for every image (both with and without `.trivyignore`) are in
[`.artifacts/rescan-2026-12-04.md`](../.artifacts/rescan-2026-12-04.md). The
subsections below record the *current* state and keep the history that explains
why each pin exists.

### ⚠️ `falcosecurity/falco:0.45.2` (6 HIGH, 0 CRITICAL) — pinned `sha256:1562a643…`

**History:** the 0.45.0 digest (788f1129...) was clean at pin time (September 2026),
but on 2026-10-31 Trivy reported **2 CRITICAL** (ca-certificates CVE-2026-91403,
brotli CVE-2026-111497) plus 6 HIGH against its frozen Wolfi packages — CVEs
published *after* the image was built can never be fixed by re-pinning the same
digest. Falco 0.45.2 (2026-10-29) cleared all of them and was adopted.

**Current (2026-12-04):** 6 HIGH, all the same pair counted against three
packages (`openssl-4.0`, `openssl-4.0-libcrypto`, `openssl-4.0-libssl`;
`4.0.3-r8` → `4.0.4-r0`): CVE-2026-107494 and CVE-2026-124709 (QUIC DoS).
`falcosecurity/falco:latest` resolves to **this same digest**, so there is no
upstream candidate. Verdict: keep the pin, track the finding, do **not**
suppress it.

### ✅ `openobserve/openobserve:v1.2.0` (3 HIGH, 0 CRITICAL) — re-pinned `sha256:896361d5…`

The previous v1.0.4 pin (`d4a878fa…`) had 4 HIGH, including zlib1g
CVE-2026-85091 (heap buffer overflow in `gz_vacate()`) — issue #121. v1.2.0
(2026-11-24) clears it. The 3 remaining HIGH are `libssl3t64` CVE-2026-107494 /
CVE-2026-124709 and `libzstd1` CVE-2026-124851, all unfixed upstream.

> [!NOTE]
> Issue #121 names a second zlib CVE, **CVE-2026-76844**, which could not be
> reproduced against openobserve's `zlib1g 1:1.3.dfsg+really1.3.1-1+b1` at any
> severity (the ID does exist in the Trivy DB). That issue's CVE list needs
> re-checking.

### ✅ `otel/opentelemetry-collector-contrib:0.166.0` (0 HIGH, 0 CRITICAL) — re-pinned `sha256:3e18fe04…`

The previous 0.161.0 pin (`fd328de2…`) accumulated 9 HIGH: the #115 Go stdlib /
x-net wave (CVE-2026-78667, CVE-2026-78669, CVE-2026-97031), CVE-2026-111943,
go-jose CVE-2026-116587, and GHSA-vf52-ppm4-c35w (collector configgrpc /
confighttp zstd pre-auth memory exhaustion). Upstream rebuilt to 0.166.0
(2026-11-25), verified 0 / 0. The 2026-10-10 re-pin gate had correctly rejected
a churn-only bump because `:latest` carried the same findings then; that is no
longer true, which is exactly what the floating CI matrix entry is for.

### ⚠️ `osquery/osquery:5.17.0-ubuntu22.04` (2 HIGH, 0 CRITICAL) — pin kept, #87

| CVE | Library | Notes |
|---|---|---|
| CVE-2026-45447 | libssl3 | OpenSSL PKCS7_verify heap UAF |
| CVE-2025-68973 | gpgv | GnuPG out-of-bounds write |

Both are **fixable in-distro** but the 5.17.0 image series has not been rebuilt:
Docker Hub's newest `osquery/osquery` tags are all `5.17.0-*`, last pushed
2025-06-27, and `5.17.0-ubuntu24.04` carries the identical CVE set. There is no
5.17.1+ and no 5.18.x, so the pin stays and these three IDs remain suppressed in
`.trivyignore` with a review date. A **new** finding not in any backlog issue is
`apt` / `libapt-pkg6.0` CVE-2026-109518 (2 HIGH, RCE via hard-link reuse during
package download retries), which is deliberately *not* suppressed.

The previous `:latest` (Ubuntu 20.04 base) had `libsystemd0` + `libudev1` affected
by **CVE-2021-33910** (kernel-level, far more severe), which the 22.04 pin avoids.

### ✅ `localobserve-webhook` (0 HIGH, 0 CRITICAL) — rebuilt from source

The alert receiver previously shipped the prebuilt `almir/webhook:latest` binary,
which embedded an **end-of-life Go toolchain** and its own Alpine OpenSSL. Trivy
(`--severity HIGH,CRITICAL --ignore-unfixed --scanners vuln`, same settings as
CI) against the baseline image:

| Image | CRITICAL | HIGH | Breakdown |
|---|---:|---:|---|
| `almir/webhook:latest` (baseline) | 2 | 37 | `stdlib` 22 (legacy Go toolchain, e.g. CVE-2026-25679, CVE-2026-32280), `libssl3`/`libcrypto3` 14 (incl. **CVE-2026-31789** ×2 CRITICAL), musl 2, zlib 1 |
| `localobserve-webhook` (rebuilt) | 0 | 0 | Compiled from source at commit `2bbdeb9f90b5` on a digest-pinned Alpine base (`apk upgrade` at build time) |

**Result: 39 → 0 fixable HIGH/CRITICAL findings.** Re-verified 2026-12-04: a
`--pull --no-cache` build is still 0 / 0 (webhook 2.8.3, go1.27.4, Alpine 3.24.1).
The published `ghcr.io/jjediny/localobserve-webhook:1.1.0` is 14 HIGH / 0
CRITICAL because its `apk upgrade` ran on 2026-11-10 — same recipe, older
packages; a rebuild + re-publish clears them.

### ⚠️ `localobserve-snitch` (2 HIGH, 0 CRITICAL) — first recorded scan

| CVE | Package | Installed → Fixed |
|---|---|---|
| CVE-2026-56851 | `golang.org/x/text` | v0.28.0 → 0.41.0 |
| CVE-2026-56852 | `golang.org/x/text` | v0.28.0 → 0.39.0 |

The distroless `static-debian12:nonroot` base contributes **0** findings — the
minimal-base choice is doing its job. Both findings come from a transitive Go
dependency of `github.com/karol-broda/snitch@v0.2.2`, so the fix is a snitch
release or a `go.mod` `replace` override, **not** a base-image bump. Builds are
deterministic (builder and runtime base are both digest-pinned).

This image was added to the release matrix on 2026-12-04 and is 0 CRITICAL, so
it passes the release gate. `CVE-2026-56852` was previously hidden by accident
by a goflow2 entry in `.trivyignore`; that entry has been removed.

### ✅ `clamav/clamav` latest + `:latest_base` (7 HIGH each, 0 CRITICAL) — re-pinned 2026-12-04, #111

The 2026-10-04 digests (`7659dcb0…` / `4bd75811…`) had drifted to **19 HIGH +
1 CRITICAL** each — the brotli CVE-2026-111497 CRITICAL was failing the weekly
workflow's `Check for CRITICAL findings` gate on `main`, and pcre2
CVE-2026-103111 (the original #111 finding) was still present. ClamAV 1.5.5
(2026-11-30) clears pcre2 **and** the CRITICAL, leaving 7 HIGH (busybox ×3,
openssl ×4). Both services are digest-pinned so the baseline cannot move
silently again. Virus-database freshness is unaffected by the image pin — CVDs
update at runtime.

### 🟡 `nvcr.io/nvidia/k8s/dcgm-exporter` (5 HIGH, 0 CRITICAL) — pinned 4.10.0, #83

Was 34 HIGH (Go stdlib + grpc dominated), then 20 HIGH on the host-current
`:latest`, now **5 HIGH** — all Debian 13 base packages (openssl QUIC DoS ×4,
libzstd1). The Go stdlib findings are gone. Previously a floating `:latest`;
now digest-pinned to `6cb85cec…` while the CI matrix entry keeps floating as the
rebuild monitor. Gated under the `gpu` profile.

### 🟡 `netsampler/goflow2` (19 HIGH, 0 CRITICAL) — pinned to the deployed digest, #84

Was 30 HIGH, then 18 HIGH on the host-current `:latest` (39 raw, 21 of them
suppressed). The current upstream build (`v2.2.5-45-g32242cf`, 2026-11-08) is
**10 HIGH** and needs **zero** suppressions — raw == post-ignore — which would
delete the entire goflow2 `.trivyignore` block.

**It was not adopted, because it breaks the service.** Runtime-verified on
2026-12-04 with the exact compose command:

| Image | `-listen=sflow://:6343,netflow://:2055,nfl://:2056` |
|---|---|
| `goflow2@sha256:d060da53…` (deployed, 2026-09-30) | ✅ all three collectors start |
| `goflow2@sha256:f04e1d0e…` (newest `:latest`) | ❌ `app run start: app: start collector: scheme does not exist: nfl` |
| `goflow2:v2.2.7` (release tag) | ❌ `scheme does not exist: nfl` |

Upstream removed the `nfl` (NetFlow v5) collector scheme, so upgrading means
dropping `-listen=...,nfl://:2056` and the published `2056/udp` port — a
capability change, not a security-only bump. The pin therefore stays on the
deployed digest, which is why the 19-entry goflow2 block is still in
`.trivyignore` (`CVE-2026-56852` deliberately excluded so it cannot hide the
snitch finding).

> [!CAUTION]
> Do **not** pin the `v2.2.6` release tag. The regression warned about in the old
> `.trivyignore` reproduced exactly on 2026-12-04: **53 HIGH + 3 CRITICAL**
> (openssl CVE-2026-31789 ×2, Go stdlib CVE-2025-68121). Pin the digest, not a
> version tag.

**Open decision for the operator:** accept the loss of NetFlow v5 and re-pin to
`sha256:f04e1d0e…` (10 HIGH, zero suppressions), or keep NetFlow v5 and carry
19 HIGH on a profile-gated service.

## Recommendations

1. **Keep image tags pinned** — every image in `docker-compose.yaml` is now digest-pinned, including the two that used to float (`goflow2`, `dcgm-exporter`). Pinned digests still acquire CVEs as the Trivy DB moves on, so re-scan weekly via the workflow. Findings that are upstream-waiting are suppressed per-CVE with a tracked reason and review date in `.trivyignore` (see issues #82/#83/#84/#87); entries must never be added without a tracking issue.
2. **Re-audit `.trivyignore` at every review date.** Entries are ID-global, so a suppression added for one image can silently hide a real finding on another. The 2026-12-04 audit found exactly that (a goflow2 entry was hiding a `localobserve-snitch` finding) and reduced the file from 26 entries to 22.
3. **Maintain runtime detection** — even with patched images, Go stdlib CVEs in auxiliary containers (`dcgm-exporter`, `goflow2`, `grype`) are mostly unfixed until upstream rebuilds. Falcosidekick + custom Falco rules catch exploitation at the syscall level, providing defense-in-depth.
4. **Re-pin when upstream rebuilds land.** The workflow (`.github/workflows/container-image-scan.yml`) and Renovate config (`renovate.json`) are designed to surface these automatically. Use the re-pin gate: scan the candidate and the current pin against the *same, current* DB and adopt only on verified equal-or-better.

## Reproducing the Scan

```bash
# Local Docker-managed Trivy (preferred — DB cached locally)
docker run --rm -v $HOME/.cache/trivy:/root/.cache/trivy aquasec/trivy:latest image \
  --severity HIGH,CRITICAL \
  --format table \
  <image>:<tag>

# Or run all in one go via the helper script
./scripts/scan-images.sh
```

> [!IMPORTANT]
> When re-scanning the self-authored images, build with `docker build --pull`
> (the helper script now does this). `alerts/webhook` floats `golang:alpine` and
> runs `apk upgrade` at build time, so a fully cached build reproduces a
> months-old layer snapshot: on 2026-12-04 that produced a phantom
> 30 HIGH / 1 CRITICAL, while a `--pull --no-cache` build of the same tree
> scanned 0 HIGH / 0 CRITICAL.
