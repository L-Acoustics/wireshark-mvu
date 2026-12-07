#!/bin/bash
set -euo pipefail

# Run Wireshark plugin tests inside Docker.
#
# Usage:
#   ./scripts/run_tests_docker.sh [pytest-args...]
#
# Examples:
#   ./scripts/run_tests_docker.sh                    # run all tests
#   ./scripts/run_tests_docker.sh -k "mvu"           # run only MVU tests
#   ./scripts/run_tests_docker.sh test/automated/mvu/ # run MVU folder only
#
# Environment variables:
#   TEST_IMAGE  - Docker image name (default: wireshark-mvu-tests)
#   TEST_TAG    - Docker image tag  (default: latest)
#   PYTEST_ADDOPTS - Optional override for pytest addopts (default: '-p no:cacheprovider')

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"

IMAGE="${TEST_IMAGE:-wireshark-mvu-tests}"
TAG="${TEST_TAG:-latest}"
FULL_IMAGE="$IMAGE:$TAG"

REBUILD=false
PYTEST_ARGS=()

# Parse script options
while [[ $# -gt 0 ]]; do
    case "$1" in
        --rebuild)
            REBUILD=true
            shift
            ;;
        *)
            PYTEST_ARGS+=("$1")
            shift
            ;;
    esac
done

# Build the image if requested or missing
if $REBUILD || ! docker image inspect "$FULL_IMAGE" >/dev/null 2>&1; then
    if $REBUILD; then
        echo "Forcing rebuild of $FULL_IMAGE..."
    else
        echo "Image $FULL_IMAGE not found locally, building..."
    fi

    docker build \
        -t "$FULL_IMAGE" \
        -f "$REPO_ROOT/test/automated/Dockerfile" \
        "$REPO_ROOT/test/automated/"
fi

# Create output directory on host
RESULTS_DIR="$REPO_ROOT/test-results"
mkdir -p "$RESULTS_DIR"

# By default disable pytest cache provider so tests run without cache.
# Users can override by exporting PYTEST_ADDOPTS before invoking this script.
PYTEST_ADDOPTS="${PYTEST_ADDOPTS:--p no:cacheprovider}"

# Run tests with repo mounted read-only, results directory mounted read-write
docker run --rm \
    -v "$REPO_ROOT:/workspace:ro" \
    -v "$RESULTS_DIR:/workspace/test-results:rw" \
    -e TEST_OUTPUT_DIR=/workspace/test-results \
    -e PYTEST_ADDOPTS="$PYTEST_ADDOPTS" \
    "$FULL_IMAGE" \
    "${PYTEST_ARGS[@]}"
