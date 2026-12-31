# ==================================================================================================
# Dockerfile - FlightSchool ephemeral HonkSec test sandbox image (flightschool:latest)
# --------------------------------------------------------------------------------------------------
# What / why:
#   FlightSchool is a disposable Docker test sandbox for the HonkSec toolkit. It exists only for the
#   lifetime of a single test run ("docker run --rm"), uses no RAM when idle, and leaves nothing
#   behind when the test ends. It gives GooseWatch and the HonkSec sensors a clean room in which to
#   boot against synthetic fixtures, so tests never touch a live GooseWatch database.
# Base / contents:
#   python:3.12-slim + sqlite3 (fixture inspection), curl + jq (HTTP/JSON checks), nodejs
#   ("node --check" syntax validation of the inline dashboard JavaScript), ca-certificates.
#   Kept lean (roughly 180-250 MB installed).
# Build (done by flightschool.sh build):
#   docker build -t flightschool:latest flightschool/
# Safety:
#   No ENTRYPOINT service, no exposed ports, no volumes baked in. Containers are always started
#   with --rm --network none by flightschool.sh, with the repository mounted read-only.
# ==================================================================================================
# Pinned by the multi-architecture index digest of python:3.12-slim,
# so rebuilds always start from the same reviewed base image. Update deliberately.
FROM python:3.12-slim@sha256:d348349087e79cfc52b4a3eda389c62ff9cee8f71f01cafb9e0f4e3e7eb70c14

# Non-interactive apt, no recommends/suggests -> smallest possible layer.
ENV DEBIAN_FRONTEND=noninteractive \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

RUN apt-get update \
 && apt-get install -y --no-install-recommends \
      sqlite3 \
      curl \
      jq \
      nodejs \
      ca-certificates \
 && rm -rf /var/lib/apt/lists/*

# The HonkSec checkout is mounted read-only here by flightschool.sh.
WORKDIR /honksec

# Image metadata only (no host-specific paths).
# The icon URL is public and downloadable by Unraid, including for ad-hoc test containers.
LABEL net.unraid.docker.icon="https://raw.githubusercontent.com/blairbbell/HonkSec/main/flightschool/icon/flightschool.png" \
      org.opencontainers.image.title="FlightSchool" \
      org.opencontainers.image.description="Ephemeral HonkSec test sandbox (runs only for tests)" \
      org.opencontainers.image.licenses="MIT"

# Default command just reports tool versions; real work is driven by flightschool.sh.
CMD ["sh", "-c", "python3 --version && node --version && sqlite3 --version && jq --version"]

# Run tests as an unprivileged user. Fixed UID/GID 10001 so the
# runner can hand it private, user-owned copies of the read-only test inputs.
# Scratch space lives under /tmp/flightschool inside the disposable container.
RUN groupadd --gid 10001 flightschool \
 && useradd --uid 10001 --gid 10001 --no-create-home --home-dir /home/flightschool --shell /usr/sbin/nologin flightschool \
 && mkdir -p /home/flightschool /tmp/flightschool \
 && chown -R 10001:10001 /home/flightschool /tmp/flightschool
ENV HOME=/home/flightschool
USER flightschool
