#!/bin/bash
set -euo pipefail

# Activate the virtual environment
source /opt/test-runner/venv/bin/activate

# Default output directory (can be overridden by mounting a volume)
OUTPUT_DIR="${TEST_OUTPUT_DIR:-/workspace/test-results}"
mkdir -p "$OUTPUT_DIR"

# Forward any extra arguments to pytest (e.g. -k, --tb, specific test paths)
PYTEST_ARGS=("${@:-test/automated/}")

echo "=== Wireshark Plugin Test Runner ==="
echo "tshark version: $(tshark --version | head -1)"
echo "Python version: $(python3 --version)"
echo "Output directory: $OUTPUT_DIR"
echo "pytest args: ${PYTEST_ARGS[*]}"
echo "====================================="

# Run tests with JUnit XML output for CI and verbose console output
pytest \
    --junitxml="$OUTPUT_DIR/results.xml" \
    -p no:cacheprovider \
    -v \
    --tb=short \
    "${PYTEST_ARGS[@]}"
EXIT_CODE=$?

echo ""
echo "=== Test run complete (exit code: $EXIT_CODE) ==="
echo "JUnit XML report: $OUTPUT_DIR/results.xml"

exit $EXIT_CODE
