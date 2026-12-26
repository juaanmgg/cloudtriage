<div align="center">

# cloudtriage

Read-only security triage for **AWS** and **Azure**.
The few misconfigurations that matter, what to fix first, and no noise.

</div>

---

Most cloud security scanners run hundreds of checks and hand you hundreds of findings.
cloudtriage does the opposite: a short list of high-impact checks, each one tuned for
**zero false positives**, so that a small team without a security specialist (or the
consultant auditing them) can read the result and act on it in minutes.

- **Read-only.** Every call is a `Describe*`, `Get*` or `List*` covered by the AWS
  managed policy `SecurityAudit` or the Azure built-in role `Reader`.
- **No false alarms.** Account-level settings that cancel a risk are taken into account
  before raising it (for example S3 Block Public Access or Azure `allowBlobPublicAccess`).
- **Never fails silently.** If a bucket, region or subscription can't be read, the audit
  keeps going and the gap is reported, instead of aborting or hiding it.
- **A report people can act on.** A single-file HTML report with an overall grade, the
  top 5 fixes and step-by-step instructions for each one.
- **Built for pipelines.** CSV, JSON and PDF reports, stable finding ids and exit codes
  for CI.

![Example HTML report: grade, finding counts and the top 5 fixes](https://raw.githubusercontent.com/juaanmgg/cloudtriage/main/docs/example-report.png)

## Quick start

```bash
pipx install cloudtriage              # or: pip install cloudtriage
cloudtriage --provider all --dry-run  # check credentials without auditing
cloudtriage --provider all            # audit AWS and Azure and write the reports
```

Requires Python 3.11+. Credentials are picked up the usual way: `aws configure`, SSO,
environment variables or a role for AWS; `az login`, a service principal or a managed
identity for Azure. Prefer Docker? See [Docker](#docker).

## What it checks

| Provider | Check | Severity | What it finds |
| :--- | :--- | :--- | :--- |
| AWS | `root-mfa` | CRITICAL | Root account without MFA. |
| AWS | `iam-mfa` | HIGH | IAM users **with a console password** and no MFA. Programmatic-only users are not flagged. |
| AWS | `root-access-keys` | CRITICAL | Root account with an active access key. CIS AWS 1.4. |
| AWS | `access-key-stale` | MEDIUM | Active IAM user access key older than 90 days (not rotated, or unused). Newer keys are never flagged. CIS AWS 1.12, 1.14. |
| AWS | `open-ssh` | CRITICAL | Security groups with port 22 open to `0.0.0.0/0` or `::/0`, in **every enabled region**. |
| AWS | `open-rdp` | CRITICAL | Same for port 3389 (RDP). |
| AWS | `open-database-port` | CRITICAL | Security groups with a database port (3306, 5432, 1433, 27017, 6379) open to the internet: one finding per group listing every exposed port. |
| AWS | `s3-public-policy` | CRITICAL | Bucket made public by its policy, unless `RestrictPublicBuckets` is on for the account or bucket. |
| AWS | `s3-public-acl` | CRITICAL | Bucket whose ACL gives any permission to everyone or to every AWS account, unless `IgnorePublicAcls` is on for the account or bucket. ACLs of individual objects are not checked. |
| AWS | `s3-public-access-block` | MEDIUM | Bucket without effective Block Public Access (account + bucket), even if it isn't public yet. |
| AWS | `rds-public` | CRITICAL / HIGH | Publicly accessible RDS instance: CRITICAL when a security group opens its port to the internet, HIGH otherwise. CIS AWS 2.3.3. |
| AWS | `ebs-snapshot-public`, `rds-snapshot-public` | CRITICAL | EBS, RDS or Aurora snapshot that any AWS account can restore. Snapshots shared with specific accounts are not flagged. |
| AWS | `cloudtrail-disabled` | HIGH / MEDIUM | No active multi-region trail (HIGH), or one that doesn't log all read and write management events (MEDIUM). CIS AWS 3.1. |
| Azure | `account-public` | HIGH | Storage account that doesn't disable anonymous blob access (`allowBlobPublicAccess` true or unset). |
| Azure | `nsg-open-ssh`, `nsg-open-rdp` | CRITICAL | Network security group that lets the internet reach port 22 or 3389, unless a higher-priority Deny rule covers everything the Allow opens (sources, destinations and source ports). CIS Azure 7.1, 7.2. |
| Azure | `container-public` | CRITICAL / HIGH | Container with `Blob` or `Container` public access: CRITICAL when the account explicitly allows it, HIGH when unset. |

More high-impact checks (access keys, public snapshots, open database ports, NSGs, SQL
firewalls…) are coming in v3.1: see the [roadmap](https://github.com/juaanmgg/cloudtriage/blob/main/docs/roadmap.md).

## Permissions

**AWS:** attach the managed policy **`SecurityAudit`**. It covers every call:

| Check | Actions |
| :--- | :--- |
| IAM | `iam:GenerateCredentialReport`, `iam:GetCredentialReport` |
| EC2 | `ec2:DescribeRegions`, `ec2:DescribeSecurityGroups` |
| S3 | `s3:ListAllMyBuckets`, `s3:GetBucketLocation`, `s3:GetBucketPublicAccessBlock`, `s3:GetBucketPolicyStatus`, `s3:GetBucketAcl`, `s3:GetAccountPublicAccessBlock` |
| CloudTrail | `cloudtrail:DescribeTrails`, `cloudtrail:GetTrailStatus`, `cloudtrail:GetEventSelectors` |
| Snapshots | `ec2:DescribeSnapshots`, `rds:DescribeDBSnapshots`, `rds:DescribeDBSnapshotAttributes`, `rds:DescribeDBClusterSnapshots`, `rds:DescribeDBClusterSnapshotAttributes` |
| RDS | `rds:DescribeDBInstances`, `ec2:DescribeSecurityGroups` |

**Azure:** the built-in **`Reader`** role on the subscription. cloudtriage only uses the
management plane (Azure Resource Manager). Pick the subscription with
`--azure-subscription` or `AZURE_SUBSCRIPTION_ID`; with neither, every active
subscription the identity can see is audited.

| Check | Actions |
| :--- | :--- |
| Storage | `Microsoft.Storage/storageAccounts/read`, `Microsoft.Storage/storageAccounts/blobServices/containers/read` |
| Network | `Microsoft.Network/networkSecurityGroups/read` |
| Subscriptions | `Microsoft.Resources/subscriptions/read` (only when no subscription is given) |

## Usage

```bash
# AWS in two regions; exit code 1 if anything CRITICAL is found
cloudtriage --regions eu-west-1,us-east-1 --fail-on-severity CRITICAL

# One Azure subscription, critical findings only, PDF report
cloudtriage --provider azure --azure-subscription 00000000-0000-0000-0000-000000000000 \
  --min-severity CRITICAL --format pdf

# AWS and Azure, reports in a folder
cloudtriage --provider all --output-dir ./reports
```

| Option | Values | Default | Description |
| :--- | :--- | :--- | :--- |
| `--provider` | `aws`, `azure`, `all` | `aws` | Cloud to audit |
| `--format` | `csv`, `pdf`, `json`, `html`, `all` | `all` | Report format |
| `--min-severity` | `CRITICAL`, `HIGH`, `MEDIUM`, `LOW`, `INFO` | `INFO` | Lowest severity listed in the reports. The grade still counts every finding, and each report says how many are not listed |
| `--fail-on-severity` | `CRITICAL`, `HIGH`, `MEDIUM`, `LOW`, `INFO` | — | Exit 1 if a finding at this severity or above appears |
| `--regions` | Comma-separated AWS regions | All enabled | Regions for the EC2 check |
| `--azure-subscription` | Subscription id (GUID) | `AZURE_SUBSCRIPTION_ID` or all | Azure subscription to audit |
| `--output-dir` | Directory | `.` | Where the reports are written |
| `--fail-on-errors` | Flag | Off | Exit 2 if anything could not be audited |
| `--dry-run` | Flag | Off | Validate credentials without auditing |
| `--verbose`, `-v` | Flag | Off | Detailed logging and full tracebacks |
| `--version` | Flag | — | Print the version and exit |

| Environment variable | Use |
| :--- | :--- |
| `AWS_DEFAULT_REGION` | Region for global services and for listing regions (default `us-east-1`). |
| `AZURE_SUBSCRIPTION_ID` | Azure subscription to audit when `--azure-subscription` is not given. |
| `AZURE_CLIENT_ID`, `AZURE_TENANT_ID`, `AZURE_CLIENT_SECRET` | Service principal credentials (optional, through `DefaultAzureCredential`). |
| `CSPM_PDF_FONT` | Path to a TrueType (`.ttf`) font for the PDF report. |

Credentials for every selected provider are checked before auditing: if one is not valid,
nothing is audited. If a session expires halfway, the reports keep what was already audited
and list the gap as an error.

**Exit codes:** `0` success · `1` the `--fail-on-severity` threshold was reached ·
`2` configuration or credential error (also halfway), every check failed, or partial errors with
`--fail-on-errors`. If both `1` and `2` apply, `1` wins, so a real exposure is never
hidden behind a permissions error.

## Reports

Files are named `cloudtriage_report_<YYYYMMDD_HHMMSS>.<ext>` (UTC) and are always written,
even with no findings.

- **HTML:** for people. An overall grade (A to F, with an asterisk if something could not be
  audited), the top 5 fixes with findings grouped by type, and a card per fix with why it
  matters, the affected resources, console steps, CLI commands and the CIS reference. One
  file with no scripts or external resources: it opens offline and can be emailed. See the
  [example](https://github.com/juaanmgg/cloudtriage/blob/main/docs/example-report.html) (download it and open it in a browser).
- **CSV:** one row per finding (`id`, `provider`, `service`, `resource`, `severity`,
  `description`, `remediation`, `timestamp`, `check_id`). If `--min-severity` left findings
  out, a last `INFO` row with id `cloudtriage-hidden-findings` says how many.
- **PDF:** findings coloured by severity, then a section with anything that couldn't be audited.
- **JSON:** an object with `metadata`, `findings` and `errors`. `metadata.grade` is the overall
  grade, with the same asterisk as in HTML if something could not be audited (`A*`) and `null` if nothing could, and
  `metadata.hidden_findings` how many findings `--min-severity` left out. Finding ids are stable
  across runs (for example `aws-open-ssh-eu-west-1-sg-0123456789abcdef0`), so you can diff two audits.

Reports contain real account data: don't commit them.

## Docker

```bash
mkdir -p reports && sudo chown 10001:10001 reports

docker run --rm \
  -e AWS_ACCESS_KEY_ID -e AWS_SECRET_ACCESS_KEY -e AWS_SESSION_TOKEN \
  -e AWS_DEFAULT_REGION=eu-west-1 \
  -v "$PWD/reports:/reports" \
  ghcr.io/juaanmgg/cloudtriage:latest --provider aws --output-dir /reports
```

The image runs as an unprivileged user (UID 10001) and ships the font used by the PDF
report. Outside Docker, if your system has no known Unicode font, install DejaVu
(`apt-get install fonts-dejavu-core`) or point `CSPM_PDF_FONT` at a `.ttf` file.

## In CI

The repository includes a weekly GitHub Actions audit (`.github/workflows/aws-audit.yml`,
Mondays at 06:17 UTC or by hand with *Run workflow*). It assumes a read-only role through
OIDC, with no static keys, uploads the reports as an artifact even when the audit fails,
and fails the job on CRITICAL findings or on anything that could not be audited.

To set up the role:

1. Create the GitHub OIDC provider in IAM (once per account): URL
   `https://token.actions.githubusercontent.com`, audience `sts.amazonaws.com`.
2. Create a role with this trust policy (replace `ACCOUNT_ID`, `OWNER` and `REPO`):

   ```json
   {
     "Version": "2012-10-17",
     "Statement": [
       {
         "Effect": "Allow",
         "Principal": {
           "Federated": "arn:aws:iam::ACCOUNT_ID:oidc-provider/token.actions.githubusercontent.com"
         },
         "Action": "sts:AssumeRoleWithWebIdentity",
         "Condition": {
           "StringEquals": {
             "token.actions.githubusercontent.com:aud": "sts.amazonaws.com",
             "token.actions.githubusercontent.com:sub": "repo:OWNER/REPO:ref:refs/heads/main"
           }
         }
       }
     ]
   }
   ```

   The `sub` condition limits the role to the `main` branch of your repository: don't
   use wildcards such as `repo:OWNER/*`.
3. Attach the AWS managed policy **`SecurityAudit`**
   (`arn:aws:iam::aws:policy/SecurityAudit`) to the role.
4. In the repository, store the role ARN in the **`AWS_ROLE_ARN`** secret. Optionally set
   the `AWS_REGION` variable (default `us-east-1`).

## Development

```bash
pip install -r requirements-dev.txt
python -m scripts.verify   # every check CI runs; needs gitleaks on the PATH
```

Tests never reach a real cloud (mocks, `Stubber` and `moto`). Before a release, the
[Terraform lab](https://github.com/juaanmgg/cloudtriage/blob/main/lab/README.md) checks every finding against a real sandbox account. Changes are listed in the
[CHANGELOG](https://github.com/juaanmgg/cloudtriage/blob/main/CHANGELOG.md) and the reasoning behind decisions in
[docs/decisions.md](https://github.com/juaanmgg/cloudtriage/blob/main/docs/decisions.md).

## License

[MIT](https://github.com/juaanmgg/cloudtriage/blob/main/LICENSE)
