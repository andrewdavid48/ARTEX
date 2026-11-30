---
name: supply-chain
description: "Invoke this skill to audit a codebase, container image or deployment config for supply-chain risk: known-vulnerable dependencies (trivy, grype from a syft SBOM), insecure Dockerfiles, GitHub Actions workflows and other IaC (trivy config, checkov), and committed secrets (trivy secret). Vulnerability databases are preloaded and refreshed by the platform every 24 h; scans run fully offline."
---

# supply-chain: dependencies, images and build config

## Hard gates

1. **Offline only.** trivy and grype read the platform's database copy
   (refreshed every 24 h). Never pass `--download-db-only`, `--reset`, `db
   update` or override `TRIVY_CACHE_DIR` / `GRYPE_DB_CACHE_DIR`: downloads are
   blocked by the egress firewall and the directory is read-only.
2. Scan only code, images and files the task provides, or approved targets.
   Pulling a remote image is a connection to a registry: it needs that
   registry approved like any other target. Prefer a saved tarball
   (`docker save`) or a filesystem path.
3. Java archives: the Java index database is not preloaded; report JAR
   findings as "not covered" instead of trying to download it.

## Recipes

Repository or directory (lockfiles, Dockerfiles, CI workflows, secrets):

    trivy fs --scanners vuln,misconfig,secret --format json -o /tmp/trivy.json /path/to/repo
    checkov -d /path/to/repo --framework dockerfile,github_actions,secrets -o json > /tmp/checkov.json

Railway and Docker deployment files: checkov `--framework dockerfile`, and
trivy `config /path` for Dockerfiles and compose files.

Image from a tarball:

    trivy image --input /path/image.tar --format json -o /tmp/trivy-image.json

SBOM, then vulnerabilities (second opinion, different database):

    syft dir:/path/to/repo -o cyclonedx-json=/tmp/sbom.json
    grype sbom:/tmp/sbom.json -o json > /tmp/grype.json

If grype says the database is too old, report it: the platform's refresh
has been failing.

## Triage and output

- Lead with Critical/High that have a fixed version; give the exact upgrade
  (package, from, to) and whether it is a direct or transitive dependency.
- Mark findings the two scanners disagree on; check the advisory.
- Misconfig: quote the file and line, and the fixed line.
- State the database date (`trivy --version` shows it) in the report.
