# Copyright 2026 Jean-Michel Esnault.
# All rights reserved.
# See LICENSE.txt for permissions.
#
# This file is part of PIM4R.
# SPDX-License-Identifier: BSD-2-Clause

# pim4r in a container: pim4rd, pim4r-cli, pim4r-sim and pim4r-flow,
# and Ruby for the one-line API clients routescope runs here.
#
#   docker build -t pim4r:latest .
#   docker run --rm --network container:NODE --cap-add NET_ADMIN --cap-add NET_RAW \
#     -v $PWD/pim4rd.yml:/etc/pim4r/pim4rd.yml pim4r
#   docker run --rm --entrypoint pim4r-sim --network container:NODE --cap-add NET_RAW \
#     -v $PWD/sim.yml:/etc/pim4r/sim.yml pim4r -f /etc/pim4r/sim.yml
#
# pim4rd runs in the network namespace of the router it routes for
# (routescope docs/design/pim-sm.md, "The labs"). It sends and reads PIM
# on a raw socket, IP protocol 103, so it needs CAP_NET_RAW; it is the
# kernel's multicast routing controller (MRT_INIT) and adds its VIFs and
# forwarding entries, so it needs CAP_NET_ADMIN (docs/kernel.md). Both
# are granted at run time.
#
# The capture helper, pim4r-capture, is the capture target:
#
#   docker build --target capture -t pim4r-capture:latest .
#   docker run --rm --network container:NODE --cap-add NET_RAW pim4r-capture \
#     capture -i eth1 --protocol pim

ARG RUBY_VERSION=4.0
FROM ruby:${RUBY_VERSION}-slim AS base

LABEL org.opencontainers.image.title="pim4r" \
      org.opencontainers.image.description="PIM-SM in Ruby: a router and an injector, for routing labs and protocol tests" \
      org.opencontainers.image.source="https://github.com/jeanmichel-gh/pim4r" \
      org.opencontainers.image.licenses="BSD-2-Clause"

WORKDIR /app
COPY pim4r.rb igmp.rb pim4r.gemspec LICENSE.txt README.md ./
COPY pim/ pim/
COPY igmp/ igmp/
COPY exe/ exe/
COPY docs/ docs/
ENV PATH=/app/exe:$PATH \
    RUBYLIB=/app \
    RUBYOPT=--disable-did_you_mean

# ---- tests: docker build --target test .
# The unit tier, as CI runs it, so an image that builds is one whose
# library passes.
FROM base AS test
RUN gem install --no-document test-unit
COPY test/ test/
RUN ruby test/run_unit.rb && ruby --enable-frozen-string-literal test/run_unit.rb

# ---- capture
# routescope's packet pane runs it as IMAGE capture -i IFACE, in the
# router's network namespace, with the entry's --protocol from its own
# table (pim/capture.rb, docs/capture.md). Before runtime, so a build
# with no --target still ends at pim4rd.
FROM base AS capture
RUN apt-get update -qq && apt-get install -y -qq --no-install-recommends tcpdump \
 && rm -rf /var/lib/apt/lists/*
ENTRYPOINT ["pim4r"]
CMD ["capture", "-i", "eth0", "--protocol", "pim"]

# ---- runtime
# iproute2 to look at the kernel's forwarding (ip mroute show) and
# tcpdump at the wire; ping for a lab's scenarios.
FROM base AS runtime
RUN apt-get update -qq && apt-get install -y -qq --no-install-recommends iproute2 tcpdump iputils-ping \
 && rm -rf /var/lib/apt/lists/* \
 && mkdir -p /etc/pim4r
ENTRYPOINT ["pim4rd"]
CMD ["-f", "/etc/pim4r/pim4rd.yml"]
