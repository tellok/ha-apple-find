#!/usr/bin/env bash
set -euo pipefail

TARGET_PLATFORM="linux/amd64"
LOCKED_BASE_IMAGE_DIGEST="sha256:8548aabd3961a19911cca28aabb3791b9301a018a99af27e5105b49db1b15b12"
LOCKED_BASE_IMAGE="python:3.14-slim@${LOCKED_BASE_IMAGE_DIGEST}"
IMAGE_TAG="apple-find-tests"
REPO_ROOT="."
OUT_JSON=""
VERIFY=1

usage() {
  cat <<'EOF'
Usage: build-locked.sh [--tag TAG] [--repo-root PATH] [--out-json PATH] [--no-verify]
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --tag)
      IMAGE_TAG="${2:?missing value for --tag}"
      shift 2
      ;;
    --repo-root)
      REPO_ROOT="${2:?missing value for --repo-root}"
      shift 2
      ;;
    --out-json)
      OUT_JSON="${2:?missing value for --out-json}"
      shift 2
      ;;
    --no-verify)
      VERIFY=0
      shift
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "Unknown argument: $1" >&2
      usage >&2
      exit 2
      ;;
  esac
done

REPO_ROOT="$(cd "$REPO_ROOT" && pwd)"
DOCKERFILE="${REPO_ROOT}/.github/actions/integration-check/Dockerfile"
REQ_TXT="${REPO_ROOT}/requirements.txt"
REQ_HA="${REPO_ROOT}/.github/actions/integration-check/requirements-ha.txt"
REQ_LOCK="${REPO_ROOT}/.github/actions/integration-check/requirements.lock"
ENV_SCRIPT="${REPO_ROOT}/.github/actions/integration-check/environment.py"

for required_file in "$DOCKERFILE" "$REQ_TXT" "$REQ_HA" "$REQ_LOCK" "$ENV_SCRIPT"; do
  if [[ ! -f "$required_file" ]]; then
    echo "ENV_UNRECOGNIZED: missing required file: $required_file" >&2
    exit 1
  fi
done

docker build \
  --platform "$TARGET_PLATFORM" \
  --build-arg INSTALL_MODE=locked \
  --build-arg "LOCKED_BASE_IMAGE=${LOCKED_BASE_IMAGE}" \
  --build-arg "LOCKED_BASE_IMAGE_DIGEST=${LOCKED_BASE_IMAGE_DIGEST}" \
  -f "$DOCKERFILE" \
  -t "$IMAGE_TAG" \
  "$REPO_ROOT"

IMAGE_ID="$(docker image inspect --format '{{.Id}}' "$IMAGE_TAG")"
IMAGE_PLATFORM="$(docker image inspect --format '{{.Os}}/{{.Architecture}}' "$IMAGE_TAG")"

if [[ -z "$IMAGE_ID" ]]; then
  echo "ENV_UNRECOGNIZED: failed to inspect built image ID for $IMAGE_TAG" >&2
  exit 1
fi

if [[ "$IMAGE_PLATFORM" != "$TARGET_PLATFORM" ]]; then
  echo "ENV_UNRECOGNIZED: expected image platform ${TARGET_PLATFORM}, got ${IMAGE_PLATFORM}" >&2
  exit 1
fi

if [[ "$VERIFY" -eq 1 ]]; then
  HOST_UID="$(id -u)"
  HOST_GID="$(id -g)"
  if [[ "$HOST_UID" -eq 0 ]]; then
    echo "ENV_UNRECOGNIZED: refusing to run verification container as uid 0" >&2
    exit 1
  fi

  TMP_VERIFY_DIR="$(mktemp -d "${TMPDIR:-/tmp}/apple-find-env-verify.XXXXXX")"
  chmod 0700 "$TMP_VERIFY_DIR"
  trap 'rm -rf "$TMP_VERIFY_DIR"' EXIT
  mkdir -p "$TMP_VERIFY_DIR/reports" "$TMP_VERIFY_DIR/home" "$TMP_VERIFY_DIR/tmp"
  chmod 0700 "$TMP_VERIFY_DIR/reports" "$TMP_VERIFY_DIR/home" "$TMP_VERIFY_DIR/tmp"

  docker run --rm --network none \
    --platform "$TARGET_PLATFORM" \
    --user "${HOST_UID}:${HOST_GID}" \
    -e HOME=/tmp/apple-find-home \
    -e TMPDIR=/tmp/apple-find-tmp \
    -e TZ=UTC \
    -e PYTHONHASHSEED=0 \
    -e "APPLE_FIND_IMAGE_ID=${IMAGE_ID}" \
    -v "${REPO_ROOT}:/workspace:ro" \
    -v "${TMP_VERIFY_DIR}/reports:/reports" \
    -v "${TMP_VERIFY_DIR}/home:/tmp/apple-find-home" \
    -v "${TMP_VERIFY_DIR}/tmp:/tmp/apple-find-tmp" \
    "$IMAGE_TAG" \
    python -B /opt/apple-find/environment.py verify-requirements \
      --requirements /workspace/requirements.txt \
      --requirements-ha /workspace/.github/actions/integration-check/requirements-ha.txt \
      --lock-file /workspace/.github/actions/integration-check/requirements.lock \
      > "$TMP_VERIFY_DIR/reports/requirements-check.json"

  docker run --rm --network none \
    --platform "$TARGET_PLATFORM" \
    --user "${HOST_UID}:${HOST_GID}" \
    -e HOME=/tmp/apple-find-home \
    -e TMPDIR=/tmp/apple-find-tmp \
    -e TZ=UTC \
    -e PYTHONHASHSEED=0 \
    -e "APPLE_FIND_IMAGE_ID=${IMAGE_ID}" \
    -v "${REPO_ROOT}:/workspace:ro" \
    -v "${TMP_VERIFY_DIR}/reports:/reports" \
    -v "${TMP_VERIFY_DIR}/home:/tmp/apple-find-home" \
    -v "${TMP_VERIFY_DIR}/tmp:/tmp/apple-find-tmp" \
    "$IMAGE_TAG" \
    python -B /opt/apple-find/environment.py collect \
      --repo-root /workspace \
      --image-id "$IMAGE_ID" \
      --require-non-root \
      --check-writable /reports \
      --check-writable /tmp/apple-find-home \
      --check-writable /tmp/apple-find-tmp \
      --probe-atomic-0600 /reports \
      --out /reports/environment.json \
      > /dev/null

  if [[ -n "$OUT_JSON" ]]; then
    mkdir -p "$(dirname "$OUT_JSON")"
    python3 - "$TMP_VERIFY_DIR/reports/environment.json" "$OUT_JSON" <<'PY'
import os
import sys
import tempfile
from pathlib import Path

src = Path(sys.argv[1])
dst = Path(sys.argv[2])
data = src.read_bytes()
with tempfile.NamedTemporaryFile(dir=dst.parent, prefix=f".{dst.name}.", delete=False) as handle:
    tmp = Path(handle.name)
    os.chmod(tmp, 0o600)
    handle.write(data)
    handle.flush()
    os.fsync(handle.fileno())
tmp.replace(dst)
PY
  fi

  FINGERPRINT_SHA256="$(python3 - "$TMP_VERIFY_DIR/reports/environment.json" <<'PY'
import json, sys
print(json.load(open(sys.argv[1], encoding="utf-8"))["fingerprint_sha256"])
PY
)"
  printf 'image_tag=%s\nimage_id=%s\nimage_platform=%s\nbase_image_digest=%s\nfingerprint_sha256=%s\n' \
    "$IMAGE_TAG" "$IMAGE_ID" "$IMAGE_PLATFORM" "$LOCKED_BASE_IMAGE_DIGEST" "$FINGERPRINT_SHA256"
else
  printf 'image_tag=%s\nimage_id=%s\nimage_platform=%s\nbase_image_digest=%s\n' \
    "$IMAGE_TAG" "$IMAGE_ID" "$IMAGE_PLATFORM" "$LOCKED_BASE_IMAGE_DIGEST"
fi
