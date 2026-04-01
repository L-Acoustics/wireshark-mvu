FROM ubuntu:24.04

ARG DEBIAN_FRONTEND=noninteractive

# Install Wireshark tools (tshark, text2pcap) from stable PPA and Python
RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        software-properties-common \
        gpg-agent \
    && add-apt-repository -y ppa:wireshark-dev/stable \
    && apt-get update \
    && apt-get install -y --no-install-recommends \
        tshark \
        python3 \
        python3-pip \
        python3-venv \
    && rm -rf /var/lib/apt/lists/*

# Install Python test dependencies in a virtual environment
COPY requirements.txt /opt/test-runner/requirements.txt
RUN python3 -m venv /opt/test-runner/venv \
    && /opt/test-runner/venv/bin/pip install --no-cache-dir -r /opt/test-runner/requirements.txt

# Copy the entrypoint script
COPY entrypoint.sh /opt/test-runner/entrypoint.sh
RUN chmod +x /opt/test-runner/entrypoint.sh

# Create a non-root user for running tshark.
# tshark on Linux refuses to load personal Lua plugins when running as root.
RUN useradd -m -s /bin/bash testrunner
USER testrunner

# Workspace mount point (src/ and test/ will be mounted here)
WORKDIR /workspace

ENTRYPOINT ["/opt/test-runner/entrypoint.sh"]
