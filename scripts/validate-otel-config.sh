#!/usr/bin/env bash
# Validate the OTel collector config with the same pinned image the stack runs.
set -euo pipefail
out="${1:-.artifacts/otel_validate.txt}"
mkdir -p "$(dirname "$out")"
# Take the first `image:` inside the otel-collector service block. Do not use a
# fixed `grep -A N` window: the block carries a multi-line pin rationale comment
# that pushes the image line further down (this broke the script on 2026-12-04).
IMAGE=$(awk '/^  otel-collector:/{f=1; next} f && /^  [a-z0-9-]+:/{exit} f && $1=="image:"{print $2; exit}' docker-compose.yaml)
if [[ -z "${IMAGE}" ]]; then
  echo "could not resolve the otel-collector image from docker-compose.yaml" >&2
  exit 1
fi
echo "validating config against ${IMAGE}"
docker run --rm \
  -v "$PWD/otel-collector-config.yaml:/cfg/config.yaml:ro" \
  --entrypoint /otelcol-contrib \
  "${IMAGE:-otel/opentelemetry-collector-contrib@sha256:fd328de2552466ad78385e1b1289c3f2402b1c45f265b252aab1955b42845ac1}" \
  validate --config /cfg/config.yaml >"$out" 2>&1
rc=$?
echo "otelcol validate exit=$rc (output in $out)"
exit $rc
