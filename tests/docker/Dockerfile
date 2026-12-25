# Image for the Docker setups of tests/run-linux-setups.sh: the programs the
# network tests start (curl, git, python3, node, npm, ssh, openssl, getent). Bun and the
# repository are mounted at run time. Locally the script can use any image
# that has them instead (AGENT_JAIL_TEST_IMAGE), so nothing is downloaded.
FROM debian:bookworm-slim
RUN apt-get update \
 && apt-get install -y --no-install-recommends curl git python3 nodejs npm openssh-client openssl ca-certificates \
 && rm -rf /var/lib/apt/lists/* \
 && useradd -m -u 1000 agent
