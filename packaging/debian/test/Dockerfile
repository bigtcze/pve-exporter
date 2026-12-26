# Disposable target for scripts/check-deb.sh: Debian trixie with systemd as PID 1.
# Pinned by the multi-architecture index digest so Renovate can update it.
FROM debian:trixie-slim@sha256:faa19aad47c2bab02ff384beff2e98af8a452d6a089015a639b502e123d48979

RUN apt-get update \
 && apt-get install -y --no-install-recommends systemd systemd-sysv adduser curl \
 && apt-get clean \
 && rm -rf /var/lib/apt/lists/*

# The base image denies service actions (policy-rc.d exits 101) to keep services
# from starting during docker build. This image runs systemd, and the restart on
# upgrade must actually be tested, so remove the policy.
RUN rm -f /usr/sbin/policy-rc.d
