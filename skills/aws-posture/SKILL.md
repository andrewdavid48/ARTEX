---
name: aws-posture
description: "Invoke this skill to assess an AWS account's security posture with prowler: S3 buckets (public access, encryption, logging, versioning), SES (identities, DKIM, sending authorization), IAM (root use, MFA, key age, wildcard policies) and other services in scope. Read-only credentials only."
---

# aws-posture: prowler against an AWS account

## Hard gates

1. **Read-only credentials only.** Use the task vault's AWS credentials,
   scoped to the `SecurityAudit` (and optionally `ViewOnlyAccess`) managed
   policy. If the credentials can write (any `*:Put*`, `*:Create*`,
   `*:Delete*`, or `AdministratorAccess`), stop and report it instead of
   running. Never print the secret key.
2. **Endpoints must be approved.** prowler talks to AWS APIs
   (`sts.amazonaws.com`, `<service>.<region>.amazonaws.com`). Agent
   processes are behind the egress firewall: request approval for the
   endpoints of the regions and services in scope before the first run. A
   "No route to host" / connection error means an endpoint is not approved,
   not that the service is down.
3. Limit scope to what the task names: `--region`, `--service`, or
   `--checks`. Do not scan every region by default.
4. Never change anything in the account, even to "verify" a finding.

## Recipes

    export AWS_ACCESS_KEY_ID=... AWS_SECRET_ACCESS_KEY=... AWS_DEFAULT_REGION=us-east-1
    prowler aws --region us-east-1 --service s3 ses iam -M json-ocsf -o /tmp/prowler --no-banner
    prowler aws --list-checks --service s3

Useful focused runs:

    prowler aws --region us-east-1 --service s3 --no-banner          # buckets
    prowler aws --region us-east-1 --service ses --no-banner         # sending identities
    prowler aws --service iam --no-banner                            # IAM is global

## Output

Group by severity. For each failed check: resource ARN, what is wrong, the
risk in one sentence, and the fix (console path or CLI command for the
customer to run). Pair SES findings with an exposure-audit `checkdmarc` run
on the sending domain.
