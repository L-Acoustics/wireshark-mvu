# Testing

Automated tests verify the Wireshark dissector plugins (`mvu`, `aecp-diagnostics`) by running `tshark` against crafted packet captures and asserting dissected field values.

Tests are executed inside Docker to guarantee a deterministic environment regardless of the host machine. The test runner image contains a pinned version of tshark (from the [Wireshark stable PPA](https://launchpad.net/~wireshark-dev/+archive/ubuntu/stable)) and a Python virtual environment with `pytest`.

## Directory layout

```
test/
├── automated/              # Pytest test suite
│   ├── Dockerfile          # Test runner image definition
│   ├── entrypoint.sh       # Container entry point (runs pytest)
│   ├── requirements.txt    # Python test dependencies
│   ├── conftest.py         # Shared fixtures (plugin deployment, tshark env)
│   ├── helpers.py          # Utilities: text2pcap, tshark, packet builders
│   ├── aecp_diagnostics/   # Tests for the aecp-diagnostics plugin
│   │   ├── data/           # Hex dump packet files (.hex)
│   │   └── test_*.py
│   └── mvu/                # Tests for the MVU plugin
│       └── test_*.py
└── samples/                # Real-world pcapng capture files
```

## Prerequisites

- **Docker** (Linux, macOS, or WSL on Windows)
- The convenience script [`scripts/run_tests_docker.sh`](../scripts/run_tests_docker.sh) requires Bash

## Workflow overview

The test runner image is **built once** and pushed to a container registry. When running tests — locally or in CI — the image is **pulled** and the repository is **mounted** into the container at `/workspace`. Only the Python/tshark dependencies affect the image; plugin source files and test files are never baked in.

```
┌─────────────────────────────────────────────────────────────┐
│  Build phase (only when Dockerfile or requirements.txt      │
│  change):                                                    │
│    docker build → push to registry                          │
└─────────────────────────────────────────────────────────────┘
┌─────────────────────────────────────────────────────────────┐
│  Run phase (every test execution):                          │
│    docker pull → mount repo → run tests → write results     │
└─────────────────────────────────────────────────────────────┘
```

## Building the test runner image

```bash
docker build \
    -t wireshark-mvu-tests:latest \
    -f test/automated/Dockerfile \
    test/automated/
```

To push to a registry, tag appropriately first:

```bash
docker tag wireshark-mvu-tests:latest <registry>/<repo>/wireshark-mvu-tests:<tag>
docker push <registry>/<repo>/wireshark-mvu-tests:<tag>
```

The image only needs to be rebuilt when `test/automated/Dockerfile` or `test/automated/requirements.txt` change. CI pipelines automatically compute a content hash from those two files and use it as the image tag, skipping the build step if the tagged image already exists in the registry.

## Running tests locally

### Using the convenience script (recommended)

From the repository root, using Bash (Linux / macOS / WSL):

```bash
./scripts/run_tests_docker.sh
```

The script:

1. Checks whether `wireshark-mvu-tests:latest` exists locally; builds it if not.
2. Mounts the repository root read-only at `/workspace`.
3. Mounts `test-results/` (created if absent) read-write at `/workspace/test-results`.
4. Runs all tests and exits with the pytest exit code.

Pass any pytest arguments after the script name:

```bash
# Run only MVU tests
./scripts/run_tests_docker.sh test/automated/mvu/

# Run only aecp-diagnostics tests
./scripts/run_tests_docker.sh test/automated/aecp_diagnostics/

# Filter by test name keyword
./scripts/run_tests_docker.sh -k "milan_info"

# Stop after first failure, show full traceback
./scripts/run_tests_docker.sh -x --tb=long
```

Override the image used via environment variables:

```bash
TEST_IMAGE=ghcr.io/my-org/wireshark-mvu-tests TEST_TAG=abc123 ./scripts/run_tests_docker.sh
```

### Running docker manually

```bash
docker run --rm \
    -v "$(pwd):/workspace:ro" \
    -v "$(pwd)/test-results:/workspace/test-results:rw" \
    -e TEST_OUTPUT_DIR=/workspace/test-results \
    wireshark-mvu-tests:latest
```

Mounts:

| Host path       | Container path            | Mode | Purpose                            |
| --------------- | ------------------------- | ---- | ---------------------------------- |
| Repository root | `/workspace`              | `ro` | Plugin source files and test files |
| `test-results/` | `/workspace/test-results` | `rw` | JUnit XML report output            |

The `TEST_OUTPUT_DIR` environment variable tells the entrypoint where to write `results.xml`. It defaults to `/workspace/test-results`.

### Running tests without Docker (host machine)

Requires tshark and text2pcap installed on the host.

```bash
cd <repo-root>
python -m venv .venv
source .venv/bin/activate      # Windows: .venv\Scripts\activate
pip install -r test/automated/requirements.txt
pytest test/automated/ -v
```

## Test results

After a test run, `test-results/results.xml` contains a JUnit-compatible XML report readable by most CI systems (GitHub Actions, GitLab CI, Jenkins).
