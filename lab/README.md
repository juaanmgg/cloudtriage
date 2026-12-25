# cloudtriage lab

Terraform that creates, in a **sandbox** AWS account and Azure subscription, one
misconfiguration per check next to a resource that is configured correctly. It proves
two things before a release: every misconfiguration is detected, and nothing else is
flagged.

> **Use an empty sandbox account and subscription, never one with real data.**
> Terraform needs write permissions; cloudtriage itself still runs read-only.
> The "public" resources hold nothing: the open security groups have no instances and
> the public buckets and container are empty.

## What you need

- Terraform 1.9 or later.
- AWS: a normal account (AWS Academy / Educate sandboxes don't allow creating IAM users)
  with **account-level S3 Block Public Access turned off**, otherwise the public buckets
  cannot be created. Credentials with write access for Terraform, and a read-only
  `SecurityAudit` identity for cloudtriage.
- Azure: any subscription, Azure for Students included. Pass a `location` your
  subscription allows (`-var location=...`).

## One run (about 15 minutes)

```bash
# 1. Create the lab
terraform -chdir=lab/aws init && terraform -chdir=lab/aws apply -var region=eu-west-1
terraform -chdir=lab/azure init && terraform -chdir=lab/azure apply -var location=westeurope
terraform -chdir=lab/aws output -json > lab/aws/outputs.json
terraform -chdir=lab/azure output -json > lab/azure/outputs.json

# 2. Audit it, read-only
cloudtriage --provider all --regions eu-west-1 --format json --output-dir reports

# 3. Compare
python -m scripts.lab_check reports/cloudtriage_report_*.json lab/aws/outputs.json lab/azure/outputs.json

# 4. Destroy it the same day
terraform -chdir=lab/aws destroy -var region=eu-west-1
terraform -chdir=lab/azure destroy -var location=westeurope
```

`lab_check` prints `PASS` when every expected finding is reported, no other finding names
a lab resource and nothing failed to be audited. Findings about resources outside the lab
(for example the root account's MFA) are ignored.

AWS refreshes the IAM credential report at most every 4 hours. If the IAM user created by
the lab is reported missing, run the audit again later.

## Cost

Almost everything is free (security groups, buckets, IAM users, storage accounts with no
data). The paid parts are the smallest RDS instance (`db.t4g.micro`, about 0.02 € per hour)
and its two small snapshots. Destroyed the same day, a run costs well under 1 €. Creating
and deleting the RDS instance takes about 10 minutes each way.

## Adding a check

Add the misconfigured resource and a correctly configured one, put the expected finding id
in `expected_findings` and every resource identifier in `lab_resources`. CI runs
`terraform fmt -check` and `terraform validate` on every pull request; it never applies.
