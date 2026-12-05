#!/usr/bin/env bash
# Shared runtime/Compose adapter for the local acceptance scripts.
#
# Source this file from a script that sets RUNTIME and, optionally,
# COMPOSE_PROJECT_NAME. It intentionally does not start an engine or install a
# Compose provider; those are host responsibilities documented in mise.toml.

RUNTIME_COMPOSE_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"

runtime_binary() {
  local runtime="${1:-}"
  case "$runtime" in
    docker)
      command -v docker
      ;;
    podman)
      # mise's Linux package may expose only podman-remote.
      if command -v podman >/dev/null 2>&1; then
        command -v podman
      elif command -v podman-remote >/dev/null 2>&1; then
        command -v podman-remote
      else
        return 1
      fi
      ;;
    nerdctl)
      command -v nerdctl
      ;;
    *)
      echo "unknown runtime: $runtime" >&2
      return 1
      ;;
  esac
}

runtime_compose() {
  local runtime="${1:-}"
  shift || true

  local binary
  binary="$(runtime_binary "$runtime")" || return 127

  local project_args=()
  if [[ -n "${COMPOSE_PROJECT_NAME:-}" ]]; then
    project_args=(-p "$COMPOSE_PROJECT_NAME")
  fi

  # Keep caller-supplied compose files first so the Podman override wins on
  # shared keys. Global options must precede the subcommand.
  local file_args=()
  local rest_args=()
  while (( $# > 0 )); do
    case "$1" in
      -f|--file)
        if (( $# < 2 )); then
          rest_args+=("$1")
          shift
        else
          file_args+=("$1" "$2")
          shift 2
        fi
        ;;
      *)
        rest_args+=("$1")
        shift
        ;;
    esac
  done

  local base_args=()
  local override_args=()
  local override_path="${RUNTIME_COMPOSE_DIR}/../docker-compose.podman.yaml"
  if [[ "$runtime" == "podman" && -f "$override_path" ]]; then
    override_args=(-f "$override_path")
    # Without a caller-supplied base file the override alone is not a valid
    # project; Docker's argument list stays exactly as before.
    if (( ${#file_args[@]} == 0 )); then
      base_args=(-f "${RUNTIME_COMPOSE_DIR}/../docker-compose.yaml")
    fi
  fi

  "$binary" compose "${project_args[@]}" "${base_args[@]}" "${file_args[@]}" "${override_args[@]}" "${rest_args[@]}"
}

runtime_engine_available() {
  local runtime="${1:-}"
  local binary
  binary="$(runtime_binary "$runtime")" || return 1
  "$binary" info >/dev/null 2>&1
}
