# Changelog

All notable changes to this project are documented in this file.
The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the
project uses [Semantic Versioning](https://semver.org/).

## [Unreleased]

### Added

- New check `s3-public-acl` (CRITICAL): a bucket whose ACL gives access to
  everyone or to every AWS account. Such a bucket used to be reported only as
  `s3-public-access-block` (MEDIUM), so `--fail-on-severity` may now fail where
  it did not. New read-only call: `s3:GetBucketAcl` (in `SecurityAudit`). If it
  is denied, the gap is reported and the other S3 findings do not change.
- `s3-public-policy` and `s3-public-acl` now say so when the account's Block
  Public Access could not be read, since it might cancel the exposure.
- New checks `ebs-snapshot-public` and `rds-snapshot-public` (CRITICAL): an
  EBS, RDS or Aurora snapshot that any AWS account can restore, in every
  enabled region. Snapshots shared with specific accounts are not reported.
- New check `rds-public`: a publicly accessible RDS instance is CRITICAL when
  one of its security groups opens its port to the internet, HIGH otherwise.
- New read-only calls, all in `SecurityAudit`: `ec2:DescribeSnapshots`,
  `rds:DescribeDBInstances`, `rds:DescribeDBSnapshots`,
  `rds:DescribeDBClusterSnapshots` and their `...Attributes` calls.
- New Azure checks `nsg-open-ssh` and `nsg-open-rdp` (CRITICAL): a network
  security group lets the internet (`*`, `Internet`, `0.0.0.0/0`) reach port 22
  or 3389. Rules are evaluated by priority, so a higher-priority Deny
  cancels the exposure, but only if it covers every source, destination and
  source port that the Allow opens. Uses `Microsoft.Network/networkSecurityGroups/read`
  (in `Reader`). New dependency: `azure-mgmt-network`.
- New check `open-database-port` (CRITICAL): a security group opens MySQL,
  PostgreSQL, SQL Server, MongoDB or Redis to `0.0.0.0/0` or `::/0`. One
  finding per group lists every exposed port. Runs inside the existing
  `open-ports` scan: no new calls or permissions.
- New check `root-access-keys` (CRITICAL): the root account has an active
  access key (CIS AWS 1.4).
- New check `access-key-stale` (MEDIUM): an IAM user's active access key is
  more than 90 days old; the finding says whether to rotate it (in use) or
  delete it (unused). Keys younger than 90 days are never reported.
- Both reuse the IAM credential report: no new permissions, and the IAM checks
  now generate the report only once per audit.

### Changed

- The JSON report has two new `metadata` fields: `grade` (A to F, with an
  asterisk if something could not be audited, such as `A*`, and `null` if nothing
  could) and `hidden_findings`, the number of findings left out by `--min-severity`.
- With `--min-severity`, the CSV report ends with an `INFO` row
  (`cloudtriage-hidden-findings`) when findings were left out. Without that
  option, or if nothing is left out, the CSV does not change.
- Credentials for every selected provider are checked before the audit starts.

### Fixed

- `--provider all` no longer loses the AWS results when Azure fails. If a session
  expires or a provider has to stop halfway, the reports are written with what was
  already audited, list the gap as an error, and the exit code is 2 (or 1 if
  `--fail-on-severity` was reached).
- An AWS SSO, `aws login` or assumed-role session (also with MFA) that expired or
  can't be renewed is now a credential error. It used to show up as a list of partial
  errors, with exit code 0 if any check had finished.
- What was read in a region or subscription before it failed is now reported, next
  to the error. It used to be dropped, and the check could count as failed.
- When every check fails, the reports no longer show a grade or say "No problems
  found": they say that nothing could be audited.
- `--min-severity` no longer improves the grade: it counts every finding, listed
  or not. An account with only HIGH findings used to get an A and "No problems
  found" with `--min-severity CRITICAL`. Every report now says how many findings
  are not listed.
- The PDF report is no longer blank on Windows. It used the emoji font, whose
  letters the PDF library does not draw. It now uses Segoe UI, and an emoji font
  set in `CSPM_PDF_FONT` also works, without color.

## [3.0.0] - 2026-12-10

### ⚠️ Breaking changes

- **Report file names.** Reports are now written as
  `cloudtriage_report_<YYYYMMDD_HHMMSS>.<ext>` (was
  `reporte_seguridad_<YYYYMMDD_HHMMSS>.<ext>`).
  Migration: update any script, artifact upload or `.gitignore` that matches
  `reporte_seguridad_*` to `cloudtriage_report_*`.
- **Root MFA finding id without an account.** In the rare case where the
  credential report row has no account ARN, the id is now
  `aws-root-mfa-unknown` (was `aws-root-mfa-desconocida`). Every other finding
  id is unchanged.

### Added

- **HTML report** (`--format html`, included in `all`): an overall grade from A
  to F (with an asterisk when the audit is incomplete), the top 5 fixes with
  findings grouped by type, and a card per fix with why it matters, the affected
  resources, console steps, CLI commands, the CIS control and the official
  documentation. One file with no JavaScript or external resources; everything
  that comes from the account is escaped. New dependency: Jinja2.
- `check_id` field on every finding (JSON) and a `check_id` column at the end
  of the CSV: the finding type (`open-ssh`, `root-mfa`...). It is additive: ids
  and the other fields do not change.
- Example report with made-up data in `docs/` (`python -m scripts.example_report`).
- Per-check text catalog (`cloudtriage/catalog/checks.json`): title, why it
  matters, console steps, CLI commands, CIS control and official documentation.

### Changed

- **Everything is in English**: CLI help and messages, logs, finding
  descriptions, remediations and resource labels, and the PDF report. Finding
  ids, the JSON schema, the CSV columns and the exit codes do not change. If a
  script matched Spanish text in the output (for example `Reporte generado:`),
  match the English text instead (`Report written:`) or, better, read the JSON
  report. The Spanish `--min-severity` / `--fail-on-severity` values still work,
  with a warning.
- The README is only in English; `README.es.md` is removed. It now includes the
  environment variables and the OIDC role setup for the GitHub Actions audit.
- The example GitHub Actions audit writes to `reports/` (was `reportes/`) and
  also uploads the HTML report.

## [2.0.0] - 2026-12-08

### ⚠️ Breaking changes

- **Python 3.11 or later.** Python 3.10 is no longer supported: it reached end
  of life in October 2026 and new releases of `fpdf2`, `fonttools` and
  `pycparser` no longer accept it. The Docker image moves to
  `python:3.11-slim` and CI tests on 3.11 and 3.12.
  Migration: if you install with `pip` on 3.10, use Python 3.11+; with Docker
  there is nothing to do.
- **JSON report format.** The file is no longer a list of findings but an
  object:

  ```json
  {
    "metadata": {
      "tool_version": "2.0.0",
      "generated_at": "2026-12-02T10:00:00+00:00",
      "providers": ["AWS"],
      "regions": ["eu-west-1", "us-east-1"],
      "azure_subscriptions": []
    },
    "findings": [ { "id": "...", "severity": "CRITICAL", "...": "..." } ],
    "errors": [ { "provider": "AWS", "check": "...", "resource": "...", "message": "..." } ]
  }
  ```

  Migration: code that read `payload[i]` must read `payload["findings"][i]`.
- **EC2 finding ids.** They include the region to avoid collisions:
  `aws-open-ssh-{region}-{sg-id}` (was `aws-open-ssh-{sg-id}`), and the
  `resource` field ends with `[{region}]`.

- **Azure: `AZURE_STORAGE_ACCOUNT_URL` is removed.** The Azure auditor moves
  from the data plane (`azure-storage-blob`, a single account) to the
  management plane (`azure-mgmt-storage`): it audits every storage account in
  the subscription given in `AZURE_SUBSCRIPTION_ID` or `--azure-subscription`,
  or in every accessible subscription if none is given. The public account
  check (`allowBlobPublicAccess`) never fired in the previous version, because
  that property does not exist in the data plane.
  Migration: replace `AZURE_STORAGE_ACCOUNT_URL` with `AZURE_SUBSCRIPTION_ID`
  (optional) and grant the `Reader` role on the subscription.
- **Azure finding ids and service.** `service` changes from `Azure Blob` to
  `Azure Storage`; the ids become
  `azure-account-public-{subscription}-{account}` and
  `azure-container-public-{subscription}-{account}-{container}`.
- **Azure Storage severities.** An account that does not disable anonymous
  access (`allowBlobPublicAccess` true **or unset**, like Microsoft's
  remediation script and Azure Policy) is HIGH. A `Blob`/`Container` container
  is CRITICAL if its account explicitly allows it and HIGH if the value is
  unset. With `allowBlobPublicAccess = false` the container level has no effect
  and it is no longer listed. Containers in `FileStorage` accounts, which have
  no blob service, are not listed either.
- **Dependencies.** `azure-storage-blob` and `azure-mgmt-resource` (which no
  longer includes `SubscriptionClient` since version 24) are removed, and
  `azure-mgmt-resource-subscriptions` is added.

- **S3 findings.** New severity matrix and new ids:
  `aws-s3-public-policy-{bucket}` (CRITICAL, bucket public through its policy)
  and `aws-s3-public-access-block-{bucket}` (MEDIUM, incomplete Block Public
  Access). Previously `aws-public-s3-{bucket}` was emitted as CRITICAL/HIGH
  even if the bucket was not public.

### Added

- **New name: cloudtriage.** The project is packaged as `cloudtriage`
  (`pyproject.toml`): `pip install .` (or `pipx install .`) installs the
  `cloudtriage` command, with the same options as `python main.py`, which still
  works from a clone. `cspm` stays as an alias of the command, and
  `python -m cloudtriage` works too.
- `--version`: shows the installed version.
- Every release is published on PyPI (`pip install cloudtriage`) and as a
  Docker image at `ghcr.io/juaanmgg/cloudtriage`.
- README in English (`README.md`, also the PyPI page) and in Spanish
  (`README.es.md`).

- New check `cloudtrail-disabled` (CIS AWS 3.1): HIGH if the account has no
  active multi-region trail and MEDIUM if it has one that does not log every
  read and write management event. Organization trails count; if one cannot be
  read from a member account, it is recorded as a partial error rather than as
  CloudTrail being disabled. Needs `cloudtrail:DescribeTrails`,
  `GetTrailStatus` and `GetEventSelectors` (included in `SecurityAudit`).

- `--fail-on-errors`: exit code 2 if there were partial errors. The weekly
  GitHub Actions audit uses it so it never fails silently. If
  `--fail-on-severity` is also reached, exit code 1 wins.
- Dependabot for GitHub Actions and pip dependencies.

- New check `root-mfa` (CRITICAL): root account without MFA.
- `CSPM_PDF_FONT` environment variable to choose the PDF's TTF font.
- Multi-region EC2: every region enabled in the account is audited
  (`ec2:DescribeRegions`), in parallel. New `--regions` flag to limit them.
- New check `open-rdp` (CRITICAL): port 3389 open to `0.0.0.0/0` or `::/0`.
- Partial errors (`ScanError`): a failure in a resource, region or check is
  logged as a WARNING, appears in the JSON (`errors`) and in a final section of
  the PDF, and the audit continues. Invalid credentials still abort.
- Summary at the end of the run with the number of findings per severity and
  the number of errors.
- `ConfigurationError` for configuration errors, which end with exit code 2
  and a one-line message (the traceback only appears with `--verbose`).

### Changed

- GitHub Actions pinned by commit SHA, with the version in a comment. CI runs
  on pull requests and on pushes to `main` (previously on pushes to any
  branch, which duplicated runs).
- `.dockerignore` excludes generated reports, caches, tests and development
  configuration: a `docker build` after a local audit no longer puts reports
  with real data into the image.

- `--min-severity` accepts `CRITICAL|HIGH|MEDIUM|LOW|INFO` (default `INFO`),
  like `--fail-on-severity`.
- A security group produces a single finding per port even if several rules
  open it (previously one per rule, with duplicated ids).
- Reports are always written, also when there are no findings, to record the
  scan and its errors.
- The timestamp in report file names is now UTC (previously local time).
- Exit code 2 if **every** check failed.
- `pytest` leaves `requirements.txt`; development tools live in
  `requirements-dev.txt`.

### Deprecated

- The Spanish values of `--min-severity` / `--fail-on-severity` (`Crítico`,
  `Alto`, `Medio`, `Bajo`, `Todos`): they still work, with a warning.

### Fixed

- The PDF failed in Docker (`python:3.10-slim` ships no fonts): the image
  installs `fonts-dejavu-core`. If no font is found, a configuration error
  explains how to fix it instead of a traceback.
- S3 false positives. The account's Block Public Access
  (`s3control:GetPublicAccessBlock`) is combined option by option with the
  bucket's, together with the policy status (`GetBucketPolicyStatus`).
  Per-bucket calls use a client in the bucket's region. An `AccessDenied` on a
  bucket is a partial error; if every bucket fails, the check is marked as
  failed. A public policy with an effective `RestrictPublicBuckets` is no
  longer CRITICAL (it only grants access to the account itself) but MEDIUM, and
  the finding warns that the policy is public.
- IAM MFA false positives. The IAM credential report is used: only users with
  a console password (`password_enabled`) and no MFA are reported; users with
  only programmatic keys are no longer flagged.
