# syntax=docker/dockerfile:1
#
# Multi-stage build: `docker compose up -d --build` (or `docker build .`) produces
# the complete image from source. No prebuilt binary in the build context is needed,
# so a fresh `git clone` builds — dist/ is git-ignored and is no longer required.
#
#   frontend (web) -> Go binary with embedded UI (build) -> runtime image
#
# The Go binary is produced by build.sh with the same flags the release workflow's
# binaries job uses, so the image binary and the published release binary come from
# one source.

# ---------------------------------------------------------------- frontend ---
# Pinned to the Node 22 line the CI/release workflows use. On the build platform
# only; the frontend static export is architecture-independent.
FROM --platform=$BUILDPLATFORM node:22-bookworm-slim@sha256:e9f565d32859f0cbfb52125eafe8be39390f24dac302dc3cdf566e8ba3ab21ee AS web
ENV NEXT_TELEMETRY_DISABLED=1
WORKDIR /src/web
COPY web/package.json web/package-lock.json ./
RUN npm ci --ignore-scripts
COPY web/ ./
RUN npm run build:static

# ------------------------------------------------------------- Go binary ---
# Pinned to the exact Go release go.mod requires. The official image sets
# GOTOOLCHAIN=local, so a floating 1.26 tag that lags go.mod fails the build;
# bump this together with the go line in go.mod. The binary is CGO-free, so this
# stage runs on the build platform and cross-compiles to $TARGETARCH without QEMU.
FROM --platform=$BUILDPLATFORM golang:1.26.11-bookworm@sha256:dc40a13b61304647ed7e5d581d246b86413dfc29d63c6d018310feb93cd98fc0 AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
# Reuse the frontend built above; build.sh skips its own frontend step.
COPY --from=web /src/web/out ./server/webui/dist
ARG ARTEX_VERSION=dev
ARG TARGETOS
ARG TARGETARCH
# Same flags as the release binaries job (ARTEX_COMPRESS=0, -trimpath,
# -X main.version), driven through build.sh so there is one build path.
RUN ARTEX_SKIP_FRONTEND=1 \
    ARTEX_SKIP_NPM_CI=1 \
    ARTEX_COMPRESS=0 \
    ARTEX_OUTPUT=/out/artex \
    ARTEX_BUILD_VERSION="${ARTEX_VERSION}" \
    bash ./build.sh --target "${TARGETOS:-linux}/${TARGETARCH:-amd64}"

# ------------------------------------------------------- third-party tools ---
# Web-recon toolbox (drost-community take 1, #100): pinned release binaries, staged
# on the build platform and copied into /usr/local/bin of the runtime image so hunt
# workers can run them directly through their Bash tool. Versions pinned per tool;
# upgrade deliberately.
#
# Every archive is verified against a SHA-256 written down here, per asset and per
# architecture, not against the *_checksums.txt of its own GitHub release. Checking
# against that file catches a corrupted or swapped download and a moved tag, but the
# digest and the artifact it describes come from the same publisher and the same
# release: a replacement asset and a replacement checksums file agree with each
# other and the build passes. Pinning the digest here moves that decision out of the
# build, so a swapped asset fails unless the diff that swaps it also changes the
# digest a reviewer reads.
#
# Cost: a version bump is now three edits (the version ARG and the two digests), and
# a publisher re-uploading an asset under the same tag breaks the build until the
# digest is bumped on purpose. That is the trade: the build stops trusting the
# channel it downloads from.
#
# sqlmap has no release binaries: it is a shallow clone of a pinned tag, checked
# against the expected commit, which is the same idea.
FROM --platform=$BUILDPLATFORM debian:bookworm-slim@sha256:734a72b3d6142a71993b4bc580ca01d8ca687f77a2c422d96a961d3376b179bc AS tools
ARG TARGETARCH
ARG NUCLEI_VERSION=v3.11.1
ARG NUCLEI_SHA256_AMD64=ea63d4ae232808cd7c6bc00d0142428e231fab59dae01042246097d195835ab6
ARG NUCLEI_SHA256_ARM64=8044e3d9768ba0a744b2872c1a87e813006f013da97ca9f50f7661a4203bec07
ARG HTTPX_VERSION=v1.12.0
ARG HTTPX_SHA256_AMD64=9d8439e8b6c9aa7d1e2314817a392e00d5178da3af5652f7475f88868f418f76
ARG HTTPX_SHA256_ARM64=fd7b123c1dfbc3d69f19f524e4eebcd6ec06b9a6cbd56813c76f11645197331e
ARG SUBFINDER_VERSION=v2.17.0
ARG SUBFINDER_SHA256_AMD64=a39c3e5c7a26ef3c430915c4d6cbf7716a00f26769a75e9405aba796142eba37
ARG SUBFINDER_SHA256_ARM64=24913d49dddc1d3a5e99a4a7580da5be980959b9415b96f52c4f7f4124392190
ARG KATANA_VERSION=v1.8.0
ARG KATANA_SHA256_AMD64=cb027ae99d0757061b70c07a15c7a80f62c5a535ab52c4a329f80c4b0a7309d2
ARG KATANA_SHA256_ARM64=80e269210727a855511ffac8dfb01297b2344742acec71a35e8ba4a67a90f0f2
ARG FFUF_VERSION=v2.3.0
ARG FFUF_SHA256_AMD64=b2a3c725fcb9da175159682f54d6e9149f2905b00d84d155e7efc5d599975ceb
ARG FFUF_SHA256_ARM64=e2d712615d53da797ee929006e41f2df5a7960a5353133db9c150ddaa22ae4e8
ARG DALFOX_VERSION=v3.2.4
ARG DALFOX_SHA256_AMD64=c11cfd2f8261973f0a2a2a1eba5a147ce77712a29acfa6343f9847fb8bb7eca2
ARG DALFOX_SHA256_ARM64=fd56b0b7da2d06868cd73b504f41d21314629feffcd5bdc97718db1c9dd2fa70
ARG SQLMAP_VERSION=1.9.9
ARG SQLMAP_COMMIT=cceda39208b5aad478de2c3f731df4239d9881f6
RUN apt-get update && apt-get install -y --no-install-recommends \
      ca-certificates curl git unzip \
    && rm -rf /var/lib/apt/lists/*
RUN set -eux; \
    case "${TARGETARCH:-amd64}" in \
      amd64) PD_ARCH=amd64; FFUF_ARCH=amd64; DALFOX_ARCH=x86_64; \
             NUCLEI_SUM="$NUCLEI_SHA256_AMD64"; HTTPX_SUM="$HTTPX_SHA256_AMD64"; \
             SUBFINDER_SUM="$SUBFINDER_SHA256_AMD64"; KATANA_SUM="$KATANA_SHA256_AMD64"; \
             FFUF_SUM="$FFUF_SHA256_AMD64"; DALFOX_SUM="$DALFOX_SHA256_AMD64" ;; \
      arm64) PD_ARCH=arm64; FFUF_ARCH=arm64; DALFOX_ARCH=aarch64; \
             NUCLEI_SUM="$NUCLEI_SHA256_ARM64"; HTTPX_SUM="$HTTPX_SHA256_ARM64"; \
             SUBFINDER_SUM="$SUBFINDER_SHA256_ARM64"; KATANA_SUM="$KATANA_SHA256_ARM64"; \
             FFUF_SUM="$FFUF_SHA256_ARM64"; DALFOX_SUM="$DALFOX_SHA256_ARM64" ;; \
      *) echo "unsupported architecture: ${TARGETARCH}" >&2; exit 1 ;; \
    esac; \
    mkdir -p /out; \
    fetch() { base="$1"; asset="$2"; want="$3"; name="$4"; \
      rm -rf /tmp/t; mkdir -p /tmp/t/x; \
      curl -fsSL "$base/$asset" -o "/tmp/t/$asset"; \
      if [ -z "$want" ]; then echo "no pinned digest for $asset" >&2; exit 1; fi; \
      got="$(sha256sum "/tmp/t/$asset" | cut -d' ' -f1)"; \
      if [ "$want" != "$got" ]; then echo "checksum mismatch for $asset: want $want got $got" >&2; exit 1; fi; \
      case "$asset" in *.zip) unzip -q "/tmp/t/$asset" -d /tmp/t/x ;; *) tar -xzf "/tmp/t/$asset" -C /tmp/t/x ;; esac; \
      find /tmp/t/x -type f -name "$name" -exec install -m 0755 {} /out/ \; ; \
      [ -x "/out/$name" ] || { echo "$name not found in $asset" >&2; exit 1; }; \
      rm -rf /tmp/t; }; \
    gh="https://github.com"; \
    fetch "$gh/projectdiscovery/nuclei/releases/download/$NUCLEI_VERSION" \
      "nuclei_${NUCLEI_VERSION#v}_linux_${PD_ARCH}.zip" "$NUCLEI_SUM" nuclei; \
    fetch "$gh/projectdiscovery/httpx/releases/download/$HTTPX_VERSION" \
      "httpx_${HTTPX_VERSION#v}_linux_${PD_ARCH}.zip" "$HTTPX_SUM" httpx; \
    fetch "$gh/projectdiscovery/subfinder/releases/download/$SUBFINDER_VERSION" \
      "subfinder_${SUBFINDER_VERSION#v}_linux_${PD_ARCH}.zip" "$SUBFINDER_SUM" subfinder; \
    fetch "$gh/projectdiscovery/katana/releases/download/$KATANA_VERSION" \
      "katana_${KATANA_VERSION#v}_linux_${PD_ARCH}.zip" "$KATANA_SUM" katana; \
    fetch "$gh/ffuf/ffuf/releases/download/$FFUF_VERSION" \
      "ffuf_${FFUF_VERSION#v}_linux_${FFUF_ARCH}.tar.gz" "$FFUF_SUM" ffuf; \
    fetch "$gh/hahwul/dalfox/releases/download/$DALFOX_VERSION" \
      "dalfox-${DALFOX_VERSION}-linux-${DALFOX_ARCH}-musl.tar.gz" "$DALFOX_SUM" dalfox; \
    git clone --quiet --depth 1 --branch "$SQLMAP_VERSION" https://github.com/sqlmapproject/sqlmap /opt/sqlmap; \
    commit="$(git -C /opt/sqlmap rev-parse HEAD)"; \
    if [ "$commit" != "$SQLMAP_COMMIT" ]; then echo "sqlmap commit mismatch: want $SQLMAP_COMMIT got $commit" >&2; exit 1; fi; \
    rm -rf /opt/sqlmap/.git

# ------------------------------------------------------ blue-team toolbox ---
# Defensive audit tools, pinned and verified exactly like the recon toolbox above:
# a SHA-256 per asset and per architecture, written here. Releases are pinned at
# least two weeks after publication. trivy, syft, grype, gitleaks and trufflehog
# were also checked against their publishers' checksum files when pinned;
# chainsaw and hayabusa publish none.
#   trivy     vulnerabilities and misconfig in Dockerfiles, images, lockfiles, CI
#   syft      SBOM generation;  grype  vulnerabilities from an SBOM or a tree
#   gitleaks  secrets in repositories and files;  trufflehog  verified secrets
#   chainsaw  Windows event log hunting with Sigma rules (+ its field mappings)
#   hayabusa  Windows event log timelines (ships its own rule set; the static
#             musl build: the gnu build needs glibc 2.39, bookworm has 2.36)
# The SigmaHQ core rule set is baked at a pinned release for chainsaw and
# sigma-cli; nikto is a clone of a pinned tag, checked against its commit.
ARG TRIVY_VERSION=v0.76.2
ARG TRIVY_SHA256_AMD64=bc0fc726e017b8927a62b2d3531d7a84ee01769daf5c99ed866dced54089fdbf
ARG TRIVY_SHA256_ARM64=ab9d51f86e6a5fb936f605faff6b593ac51bc378fff4d3e8b9d58358b9c367c3
ARG SYFT_VERSION=v1.57.2
ARG SYFT_SHA256_AMD64=ad92bd3ec1b94a3df01d4d0aec199afa9c42b72e86da436ff5f837914d32706b
ARG SYFT_SHA256_ARM64=8efe605309c98798e1ee0cffdcf8c05ca26819b4cd44c0b03650f1e963e9bdb6
ARG GRYPE_VERSION=v0.122.0
ARG GRYPE_SHA256_AMD64=e697e6f7224637df87e267e4318cc027feae99a8e1b80280241d32b9ee5d4920
ARG GRYPE_SHA256_ARM64=7ebb44a7e69f8ca2491040e140a802117b2bf3ca8360d3856b3e0b9fe79962c4
ARG GITLEAKS_VERSION=v8.30.1
ARG GITLEAKS_SHA256_AMD64=551f6fc83ea457d62a0d98237cbad105af8d557003051f41f3e7ca7b3f2470eb
ARG GITLEAKS_SHA256_ARM64=e4a487ee7ccd7d3a7f7ec08657610aa3606637dab924210b3aee62570fb4b080
ARG TRUFFLEHOG_VERSION=v3.99.9
ARG TRUFFLEHOG_SHA256_AMD64=12050095c8063bf4d34f9f6cbce6ba9fa8d0deea9d503d0570364feba093658e
ARG TRUFFLEHOG_SHA256_ARM64=778b1913196dc9b9234e8fd366f64387efeb08c01930a1d2110dcb2ffd07e68b
ARG CHAINSAW_VERSION=v2.18.0
ARG CHAINSAW_SHA256_AMD64=66dcbe261fac77d342f51a97a33f718e6bb485232c29248e590d88f2db0718e6
ARG CHAINSAW_SHA256_ARM64=3ef99e8665fef505277e5a385b9ccab1bca56a4e7f392f60874d57b861a2a25b
ARG HAYABUSA_VERSION=v4.4.0
ARG HAYABUSA_SHA256_AMD64=8aacd70c1596700884ac020e9cca3225e437f4318c2a67693eb8c9c10bbdb507
ARG HAYABUSA_SHA256_ARM64=54eece920237cca9181328d5e67a4990068213d98eaca771a6118d575e0fe38e
ARG SIGMA_RULES_VERSION=r2026-07-01
ARG SIGMA_RULES_SHA256=45ccbd62cbf0d7ccca6f44eaa010f86bb24f082b5411c5e22c71907e7770ee46
ARG NIKTO_VERSION=2.6.1
ARG NIKTO_COMMIT=d201dac320fc5187eac75e723dd07a716196ec5a
RUN set -eux; \
    case "${TARGETARCH:-amd64}" in \
      amd64) TRIVY_ARCH=64bit; GO_ARCH=amd64; GL_ARCH=x64; CS_ARCH=x86_64; HB_ARCH=x64; \
             TRIVY_SUM="$TRIVY_SHA256_AMD64"; SYFT_SUM="$SYFT_SHA256_AMD64"; GRYPE_SUM="$GRYPE_SHA256_AMD64"; \
             GITLEAKS_SUM="$GITLEAKS_SHA256_AMD64"; TRUFFLEHOG_SUM="$TRUFFLEHOG_SHA256_AMD64"; \
             CHAINSAW_SUM="$CHAINSAW_SHA256_AMD64"; HAYABUSA_SUM="$HAYABUSA_SHA256_AMD64" ;; \
      arm64) TRIVY_ARCH=ARM64; GO_ARCH=arm64; GL_ARCH=arm64; CS_ARCH=aarch64; HB_ARCH=aarch64; \
             TRIVY_SUM="$TRIVY_SHA256_ARM64"; SYFT_SUM="$SYFT_SHA256_ARM64"; GRYPE_SUM="$GRYPE_SHA256_ARM64"; \
             GITLEAKS_SUM="$GITLEAKS_SHA256_ARM64"; TRUFFLEHOG_SUM="$TRUFFLEHOG_SHA256_ARM64"; \
             CHAINSAW_SUM="$CHAINSAW_SHA256_ARM64"; HAYABUSA_SUM="$HAYABUSA_SHA256_ARM64" ;; \
      *) echo "unsupported architecture: ${TARGETARCH}" >&2; exit 1 ;; \
    esac; \
    mkdir -p /out-blue /opt/chainsaw /opt/hayabusa /opt/sigma; \
    download() { url="$1"; file="$2"; want="$3"; \
      curl -fsSL "$url" -o "$file"; \
      if [ -z "$want" ]; then echo "no pinned digest for $url" >&2; exit 1; fi; \
      got="$(sha256sum "$file" | cut -d' ' -f1)"; \
      if [ "$want" != "$got" ]; then echo "checksum mismatch for $url: want $want got $got" >&2; exit 1; fi; }; \
    bin() { base="$1"; asset="$2"; want="$3"; name="$4"; \
      rm -rf /tmp/b; mkdir -p /tmp/b/x; \
      download "$base/$asset" "/tmp/b/$asset" "$want"; \
      tar -xzf "/tmp/b/$asset" -C /tmp/b/x; \
      find /tmp/b/x -type f -name "$name" -exec install -m 0755 {} /out-blue/ \; ; \
      [ -x "/out-blue/$name" ] || { echo "$name not found in $asset" >&2; exit 1; }; \
      rm -rf /tmp/b; }; \
    gh="https://github.com"; \
    bin "$gh/aquasecurity/trivy/releases/download/$TRIVY_VERSION" \
      "trivy_${TRIVY_VERSION#v}_Linux-${TRIVY_ARCH}.tar.gz" "$TRIVY_SUM" trivy; \
    bin "$gh/anchore/syft/releases/download/$SYFT_VERSION" \
      "syft_${SYFT_VERSION#v}_linux_${GO_ARCH}.tar.gz" "$SYFT_SUM" syft; \
    bin "$gh/anchore/grype/releases/download/$GRYPE_VERSION" \
      "grype_${GRYPE_VERSION#v}_linux_${GO_ARCH}.tar.gz" "$GRYPE_SUM" grype; \
    bin "$gh/gitleaks/gitleaks/releases/download/$GITLEAKS_VERSION" \
      "gitleaks_${GITLEAKS_VERSION#v}_linux_${GL_ARCH}.tar.gz" "$GITLEAKS_SUM" gitleaks; \
    bin "$gh/trufflesecurity/trufflehog/releases/download/$TRUFFLEHOG_VERSION" \
      "trufflehog_${TRUFFLEHOG_VERSION#v}_linux_${GO_ARCH}.tar.gz" "$TRUFFLEHOG_SUM" trufflehog; \
    download "$gh/WithSecureLabs/chainsaw/releases/download/$CHAINSAW_VERSION/chainsaw_${CS_ARCH}-unknown-linux-gnu.tar.gz" \
      /tmp/chainsaw.tgz "$CHAINSAW_SUM"; \
    tar -xzf /tmp/chainsaw.tgz -C /opt/chainsaw --strip-components=1; rm -f /tmp/chainsaw.tgz; \
    test -x /opt/chainsaw/chainsaw && test -d /opt/chainsaw/mappings; \
    download "$gh/Yamato-Security/hayabusa/releases/download/$HAYABUSA_VERSION/hayabusa-${HAYABUSA_VERSION#v}-lin-${HB_ARCH}-musl.zip" \
      /tmp/hayabusa.zip "$HAYABUSA_SUM"; \
    unzip -q /tmp/hayabusa.zip -d /opt/hayabusa; rm -f /tmp/hayabusa.zip; \
    mv "/opt/hayabusa/hayabusa-${HAYABUSA_VERSION#v}-lin-${HB_ARCH}-musl" /opt/hayabusa/hayabusa; \
    chmod 0755 /opt/hayabusa/hayabusa; test -d /opt/hayabusa/rules; \
    download "$gh/SigmaHQ/sigma/releases/download/$SIGMA_RULES_VERSION/sigma_core.zip" /tmp/sigma.zip "$SIGMA_RULES_SHA256"; \
    unzip -q /tmp/sigma.zip -d /opt/sigma; rm -f /tmp/sigma.zip; \
    test "$(find /opt/sigma -name '*.yml' | wc -l)" -gt 1000; \
    git clone --quiet --depth 1 --branch "$NIKTO_VERSION" https://github.com/sullo/nikto /opt/nikto; \
    commit="$(git -C /opt/nikto rev-parse HEAD)"; \
    if [ "$commit" != "$NIKTO_COMMIT" ]; then echo "nikto commit mismatch: want $NIKTO_COMMIT got $commit" >&2; exit 1; fi; \
    rm -rf /opt/nikto/.git

# -------------------------------------------------------- nuclei templates ---
# nuclei ships no templates in the binary: on first run it clones
# projectdiscovery/nuclei-templates into $HOME/nuclei-templates. Where the process
# cannot reach github.com that install fails softly — it logs "nuclei-templates are
# not installed, installing...", then "no templates found in path", and exits 0, so a
# scan starts with an empty template set and looks like a broken tool. That is the
# normal case behind an egress allowlist, and the case for every agent-run scan: the
# executor's HOME is /app/data/exec-home, not the root-owned home the image is
# built with. Bake the set at a fixed path instead, and point nuclei at it with
# NUCLEI_TEMPLATES_DIR in the runtime stage, so the lookup does not depend on HOME or
# on which user the process runs as. Tag and commit are both pinned and asserted: a
# moved tag fails the build rather than silently changing the template set.
ARG NUCLEI_TEMPLATES_VERSION=v10.5.1
ARG NUCLEI_TEMPLATES_COMMIT=79fb682760ab3d5b0e22afbb44709353cbebf023
RUN set -eux; \
    git clone --quiet --depth 1 --branch "$NUCLEI_TEMPLATES_VERSION" \
      https://github.com/projectdiscovery/nuclei-templates /opt/nuclei-templates; \
    commit="$(git -C /opt/nuclei-templates rev-parse HEAD)"; \
    if [ "$commit" != "$NUCLEI_TEMPLATES_COMMIT" ]; then echo "nuclei-templates commit mismatch: want $NUCLEI_TEMPLATES_COMMIT got $commit" >&2; exit 1; fi; \
    rm -rf /opt/nuclei-templates/.git; \
    count="$(find /opt/nuclei-templates -name '*.yaml' | wc -l)"; \
    echo "baked nuclei templates: $count"; \
    test "$count" -gt 10000

# ---------------------------------------------------------------- runtime ---
FROM python:3.12-slim-bookworm@sha256:935c3c5b12357a7e10caa9c1e6ca5692344d97cf229832ef584be2cec9fc03df
ARG TARGETARCH
# Common tools: ripgrep / curl / vim, plus a set of recon staples (add/remove as needed).
RUN apt-get update && apt-get install -y --no-install-recommends \
      ca-certificates ripgrep curl wget vim git jq unzip xz-utils \
      dnsutils iputils-ping netcat-openbsd inetutils-telnet whois nmap \
      arp-scan arping fping iproute2 netdiscover net-tools nfs-common \
      python3-impacket python3-paramiko python3-scapy rpcbind sqlite3 xxd \
      hashcat hydra john ncrack openssh-client ssh-audit sshpass nftables \
      testssl.sh gobuster perl libnet-ssleay-perl libxml-writer-perl tcpdump \
    && rm -rf /var/lib/apt/lists/*
# Python packages needed by agent-generated scripts
RUN pip install --no-cache-dir --break-system-packages \
      requests==2.32.3 \
      beautifulsoup4==4.12.3 \
      lxml==5.3.0 \
      urllib3==2.2.3 \
      pyyaml==6.0.2 \
      jinja2==3.1.4 \
      colorama==0.4.6 \
      tqdm==4.67.1
# Node 22 from the official nodejs.org tarball: bookworm's apt nodejs is 18,
# Playwright requires >=20, and 20 is end-of-life. 22 matches the CI and release
# workflows. Verified against a digest pinned here rather than against the fetched
# SHASUMS256.txt, for the reason given at the tools stage.
ARG NODE_VERSION=22.23.4
ARG NODE_SHA256_AMD64=1805bcd35e6815559bd2eb97db438d3fdb0eb3a5e6a977b7c1badca76337e9ce
ARG NODE_SHA256_ARM64=6287aa46b6c375d816e63ae66d024fbbfd70404825aabdfdf898a970871d2f4b
RUN set -eux; \
    case "${TARGETARCH:-amd64}" in \
      amd64) NODE_ARCH=x64; want="$NODE_SHA256_AMD64" ;; \
      arm64) NODE_ARCH=arm64; want="$NODE_SHA256_ARM64" ;; \
      *) echo "unsupported architecture: ${TARGETARCH}" >&2; exit 1 ;; \
    esac; \
    base="https://nodejs.org/dist/v${NODE_VERSION}"; \
    asset="node-v${NODE_VERSION}-linux-${NODE_ARCH}.tar.xz"; \
    curl -fsSL "$base/$asset" -o "/tmp/$asset"; \
    [ -n "$want" ] || { echo "no pinned digest for $asset" >&2; exit 1; }; \
    got="$(sha256sum "/tmp/$asset" | cut -d' ' -f1)"; \
    if [ "$want" != "$got" ]; then echo "checksum mismatch for $asset: want $want got $got" >&2; exit 1; fi; \
    tar -xJf "/tmp/$asset" -C /usr/local --strip-components=1 --no-same-owner; \
    rm -f "/tmp/$asset"; \
    node --version; npm --version
# Pinned, checksum-verified recon binaries and the sqlmap checkout from the tools stage,
# plus the baked nuclei template set (see the tools stage for why it is baked).
COPY --from=tools /out/ /usr/local/bin/
COPY --from=tools /opt/sqlmap /opt/sqlmap
COPY --from=tools /opt/nuclei-templates /opt/nuclei-templates
# Read by nuclei in preference to $HOME/nuclei-templates, so root and the executor
# resolve the same set. The directory stays root-owned and world-readable; scans
# never need to write to it. The second variable keeps the set frozen: without it a
# start with network access runs the routine template update against the public
# repository, which rewrites the baked tree (and, on a slow link, adds tens of MB to
# the writable layer for a result the bake already provides).
ENV NUCLEI_TEMPLATES_DIR=/opt/nuclei-templates \
    DISABLE_NUCLEI_TEMPLATES_PUBLIC_DOWNLOAD=true
# -duc is what keeps this a check rather than an update: `nuclei -tl` runs the
# automatic nuclei/templates update check first, so it could replace the pinned set
# with the latest release inside the layer we are about to inspect.
RUN set -eux; \
    ln -s /opt/sqlmap/sqlmap.py /usr/local/bin/sqlmap; \
    nuclei -version >/dev/null; httpx -version; subfinder -version; katana -version; \
    ffuf -V >/dev/null; dalfox --version >/dev/null; sqlmap --version >/dev/null; \
    templates="$(nuclei -tl -silent -duc | wc -l)"; \
    echo "nuclei templates visible at build time: $templates"; \
    test "$templates" -gt 10000

# bbot recursive recon orchestrator (#117): blacklanternsecurity/bbot, AGPL-3.0
# (same license as ARTEX; standalone CLI dependency, not linked code). Pinned
# version, own venv to isolate from the image python. Module dependencies are
# preinstalled (--install-all-deps) so scans never need pip at runtime, which
# would fail under a program's egress allowlist.
ARG BBOT_VERSION=3.0.2
# arm64: bbot's Chrome and retirejs's Node are x86-64; use native builds.
RUN set -eux; \
    python -m venv /opt/bbot; \
    /opt/bbot/bin/pip install --no-cache-dir "bbot==${BBOT_VERSION}"; \
    ln -s /opt/bbot/bin/bbot /usr/local/bin/bbot; \
    if [ "${TARGETARCH:-amd64}" = "arm64" ]; then \
      apt-get update; \
      apt-get install -y --no-install-recommends chromium; \
      rm -rf /var/lib/apt/lists/*; \
      bbot_dir="$(/opt/bbot/bin/python -c 'import bbot, os; print(os.path.dirname(bbot.__file__))')"; \
      sed -i 's/linux-x64/linux-arm64/g' "$bbot_dir/modules/retirejs.py"; \
    fi; \
    bbot -y --install-all-deps; \
    if [ "${TARGETARCH:-amd64}" = "arm64" ]; then \
      printf '\nmodules:\n  gowitness:\n    chrome_path: /usr/bin/chromium\n' >> /root/.config/bbot/bbot.yml; \
    fi; \
    bbot --version >/dev/null; \
    bbot --dry-run -t example.com -m wafw00f,paramminer_getparams,lightfuzz,sslcert,gowitness,retirejs >/dev/null 2>&1 || true; \
    bbot --dry-run -t example.com -m wafw00f,paramminer_getparams,lightfuzz,sslcert,gowitness,retirejs --no-color >/tmp/bbot-dry.log 2>&1 || true; \
    ! grep -qE "Installing|ERRR|CRITICAL" /tmp/bbot-dry.log || { cat /tmp/bbot-dry.log; exit 1; }

# Blue-team toolbox from the tools stage (pinned, checksum-verified).
COPY --from=tools /out-blue/ /usr/local/bin/
COPY --from=tools /opt/chainsaw /opt/chainsaw
COPY --from=tools /opt/hayabusa /opt/hayabusa
COPY --from=tools /opt/sigma /opt/sigma
COPY --from=tools /opt/nikto /opt/nikto
# Python audit tools, pinned, each in its own venv so their dependency trees
# cannot clash with each other or with the image python (same approach as bbot):
#   prowler   AWS posture (S3, SES, IAM, ...)
#   checkov   misconfig in Dockerfiles, GitHub Actions and other IaC
#   sslyze, checkdmarc, sigma-cli   TLS audit, SPF/DMARC/DNSSEC, Sigma rules
#   (one venv each: sslyze and checkdmarc pin conflicting dependencies)
ARG PROWLER_VERSION=5.49.0
ARG CHECKOV_VERSION=3.4.5
ARG SSLYZE_VERSION=6.3.1
ARG CHECKDMARC_VERSION=6.0.4
ARG SIGMA_CLI_VERSION=4.0.1
RUN set -eux; \
    python -m venv /opt/prowler; \
    /opt/prowler/bin/pip install --no-cache-dir "prowler==${PROWLER_VERSION}"; \
    python -m venv /opt/checkov; \
    /opt/checkov/bin/pip install --no-cache-dir "checkov==${CHECKOV_VERSION}"; \
    python -m venv /opt/sslyze; \
    /opt/sslyze/bin/pip install --no-cache-dir "sslyze==${SSLYZE_VERSION}"; \
    python -m venv /opt/checkdmarc; \
    /opt/checkdmarc/bin/pip install --no-cache-dir "checkdmarc==${CHECKDMARC_VERSION}"; \
    python -m venv /opt/sigma-cli; \
    /opt/sigma-cli/bin/pip install --no-cache-dir "sigma-cli==${SIGMA_CLI_VERSION}"; \
    ln -s /opt/prowler/bin/prowler /usr/local/bin/prowler; \
    ln -s /opt/checkov/bin/checkov /usr/local/bin/checkov; \
    ln -s /opt/sslyze/bin/sslyze /usr/local/bin/sslyze; \
    ln -s /opt/checkdmarc/bin/checkdmarc /usr/local/bin/checkdmarc; \
    ln -s /opt/sigma-cli/bin/sigma /usr/local/bin/sigma; \
    ln -s /opt/chainsaw/chainsaw /usr/local/bin/chainsaw; \
    ln -s /opt/hayabusa/hayabusa /usr/local/bin/hayabusa; \
    printf '#!/bin/sh\nexec perl /opt/nikto/program/nikto.pl "$@"\n' > /usr/local/bin/nikto; \
    chmod 0755 /usr/local/bin/nikto; \
    ln -s /usr/bin/testssl /usr/local/bin/testssl.sh; \
    trivy --version; syft version >/dev/null; grype version >/dev/null; gitleaks version; \
    trufflehog --version; chainsaw --version; hayabusa help >/dev/null; \
    prowler --version; checkov --version; sslyze --help >/dev/null; checkdmarc --help >/dev/null; \
    sigma version; nikto -Version; testssl.sh --version >/dev/null; gobuster version
# Vulnerability databases of trivy and grype, baked so a scan works with no
# network at all. The server seeds <data>/scanner-db from here on first start
# and refreshes it every 24 h (server/scanner_db.go); agent processes read only
# that copy and never download (the firewall would refuse them anyway).
RUN set -eux; \
    mkdir -p /opt/scanner-db; \
    trivy image --download-db-only --cache-dir /opt/scanner-db/trivy --no-progress; \
    GRYPE_DB_CACHE_DIR=/opt/scanner-db/grype grype db update; \
    GRYPE_DB_CACHE_DIR=/opt/scanner-db/grype grype db status; \
    test -s /opt/scanner-db/trivy/db/trivy.db; \
    chmod -R a+rX /opt/scanner-db


# Preinstall Playwright MCP and CLI (globally) so no network download is needed at runtime.
# @playwright/mcp: the seeded browser MCP runs the playwright-mcp binary directly.
# `npx @playwright/mcp` is not used: it queries the npm registry on every start even
# with the package installed globally.
# @playwright/cli: provides playwright-cli, verified with --help right after install.
# Then install playwright (browser management) and preinstall chromium plus its system
# dependencies via --with-deps. @playwright/mcp and @playwright/cli bundle their own
# playwright-core, which expects a different Chromium build than
# playwright@PLAYWRIGHT_VERSION installs, so that build is installed as well (second
# install line); without it neither can launch a browser. All three packages are
# pinned; upgrade deliberately.
ARG PLAYWRIGHT_MCP_VERSION=0.0.83
ARG PLAYWRIGHT_CLI_VERSION=0.1.22
ARG PLAYWRIGHT_VERSION=1.64.1
# playwright-core's exports map hides cli.js from require.resolve, so run the
# binary npm links for @playwright/mcp instead: it is the copy MCP actually
# loads, and it installs the Chromium revision that copy expects.
RUN npm install -g "@playwright/mcp@${PLAYWRIGHT_MCP_VERSION}" "@playwright/cli@${PLAYWRIGHT_CLI_VERSION}" "playwright@${PLAYWRIGHT_VERSION}" \
    && playwright-cli --help \
    && playwright install --with-deps chromium \
    && "$(npm root -g)/@playwright/mcp/node_modules/.bin/playwright-core" install chromium \
    && rm -rf /var/lib/apt/lists/*
# Agent processes run as the executor with HOME and XDG_CACHE_HOME in the data
# directory (server/execpriv_unix.go); the browsers installed above stay in root's
# cache, which /root's 0711 lets the executor reach.
ENV PLAYWRIGHT_BROWSERS_PATH=/root/.cache/ms-playwright
WORKDIR /app
# Binary compiled from source in the build stage above.
COPY --from=build /out/artex /app/artex
# Daemon startup script: relaunches the process after a crash and forwards SIGTERM
# to artex — docker stop only signals PID 1; without forwarding, artex never receives it,
# cannot shut down gracefully, and is hard-killed by SIGKILL after 10 seconds.
COPY start.sh /app/start.sh
RUN chmod +x /app/artex /app/start.sh && mkdir -p -m 0700 /app/keys \
    && chmod 0711 /root
# No setuid or setgid programs (su, passwd, mount, bbot's chrome_sandbox, ...): an
# agent process runs as the executor and must not regain root through one, even
# when the container runs without docker-compose.yml's no-new-privileges.
RUN find / -xdev -perm /6000 -type f -exec chmod a-s {} +
COPY skills/ /app/skills/
# persistence points: data/ (traffic index, task files, transcripts) and keys/ (jwt.key, secret.key, via ARTEX_JWT_KEY_DIR)
VOLUME ["/app/data", "/app/keys"]
EXPOSE 8787 8788
ENTRYPOINT ["/app/start.sh"]
CMD ["-addr", ":8787", "-proxy", ":8788"]
