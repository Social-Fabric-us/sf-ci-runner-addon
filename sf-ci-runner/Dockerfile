# The SF CI runner add-on (ADR 0098, Accepted; #1238). The Supervisor builds
# this on the box. The base image and every download are pinned by hash (the
# base's index digest read from the registry and from Docker Hub's API, which
# agreed, 2026-12-29). Debian's packages are signed by Debian. The runner's libraries are named, since its own
# installdependencies.sh isn't run.
FROM debian:bookworm-slim@sha256:8fc23199a66929a35c183c2592c022cd5a99f07fd512fc0e1b9cee4b7329fe2c

ARG RUNNER_VERSION=2.339.1
ARG RUNNER_SHA256=54f810059f43463d2caf9d57fec2fc04fab8f57fd207c6d77be57ff7f07ba11f
ARG DENO_VERSION=2.9.8
ARG DENO_SHA256=e890975bc2549807bbcc0b584ffafda72cc7c93349dd99c80483dd784f6c4609

RUN apt-get update \
 && apt-get install -y --no-install-recommends \
      bash ca-certificates curl git gzip jq nftables procps tar unzip util-linux \
      libicu72 libkrb5-3 liblttng-ust1 zlib1g \
 && rm -rf /var/lib/apt/lists/*

RUN curl -fsSL -o /tmp/runner.tgz \
      "https://github.com/actions/runner/releases/download/v${RUNNER_VERSION}/actions-runner-linux-x64-${RUNNER_VERSION}.tar.gz" \
 && echo "${RUNNER_SHA256}  /tmp/runner.tgz" | sha256sum -c - \
 && mkdir -p /opt/actions-runner \
 && tar -xzf /tmp/runner.tgz --no-same-owner -C /opt/actions-runner \
 && chown -R root:root /opt/actions-runner \
 && chmod -R go-w /opt/actions-runner \
 && rm /tmp/runner.tgz

RUN curl -fsSL -o /tmp/deno.zip \
      "https://github.com/denoland/deno/releases/download/v${DENO_VERSION}/deno-x86_64-unknown-linux-gnu.zip" \
 && echo "${DENO_SHA256}  /tmp/deno.zip" | sha256sum -c - \
 && unzip -q /tmp/deno.zip -d /usr/local/bin \
 && rm /tmp/deno.zip

RUN useradd --no-create-home --home-dir /data/home --shell /bin/bash runner

COPY run.ts /opt/sf-ci/run.ts

# No call to dl.deno.land at each start (build-env's n1, 1573#8197123297).
ENV DENO_NO_UPDATE_CHECK=1

# Deno asks for --allow-all to open anything in /proc, even when the path is
# named, so /proc is read with cat and the OOM score is set with choom
# (util-linux). Nothing in the CMD may write a file.
CMD ["/usr/local/bin/deno", "run", "--no-prompt", "--no-config", "--no-lock", \
     "--allow-read=/etc/resolv.conf,/data,/opt/actions-runner", \
     "--allow-run=nft,setpriv,cp,chown,chmod,mkdir,rm,cat,choom", \
     "--allow-net=172.30.32.1,172.30.32.2", \
     "/opt/sf-ci/run.ts"]
