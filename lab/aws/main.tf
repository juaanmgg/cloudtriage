# cloudtriage lab for AWS: one misconfiguration per check, next to a resource
# that is configured correctly. Run it ONLY in an empty sandbox account.
# Nothing here holds data: the open security groups have no instances and the
# public buckets are empty.

terraform {
  required_version = ">= 1.9"
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 6.0"
    }
    random = {
      source  = "hashicorp/random"
      version = "~> 3.0"
    }
  }
}

provider "aws" {
  region = var.region
  default_tags {
    tags = {
      Project = "cloudtriage-lab"
    }
  }
}

variable "region" {
  description = "Region where the lab resources are created."
  type        = string
  default     = "eu-west-1"
}

data "aws_vpc" "default" {
  default = true
}

# --- open-ssh / open-rdp -----------------------------------------------------

resource "aws_security_group" "open_admin" {
  name        = "cloudtriage-lab-open-admin"
  description = "cloudtriage lab: SSH and RDP open to the Internet"
  vpc_id      = data.aws_vpc.default.id
}

resource "aws_vpc_security_group_ingress_rule" "ssh_world" {
  security_group_id = aws_security_group.open_admin.id
  ip_protocol       = "tcp"
  from_port         = 22
  to_port           = 22
  cidr_ipv4         = "0.0.0.0/0"
}

resource "aws_vpc_security_group_ingress_rule" "rdp_world_ipv6" {
  security_group_id = aws_security_group.open_admin.id
  ip_protocol       = "tcp"
  from_port         = 3389
  to_port           = 3389
  cidr_ipv6         = "::/0"
}

resource "aws_security_group" "private_admin" {
  name        = "cloudtriage-lab-private-admin"
  description = "cloudtriage lab: SSH only from a private network (must not be flagged)"
  vpc_id      = data.aws_vpc.default.id
}

resource "aws_vpc_security_group_ingress_rule" "ssh_private" {
  security_group_id = aws_security_group.private_admin.id
  ip_protocol       = "tcp"
  from_port         = 22
  to_port           = 22
  cidr_ipv4         = "10.0.0.0/8"
}

# --- open-database-port ----------------------------------------------------------

resource "aws_security_group" "open_database" {
  name        = "cloudtriage-lab-open-database"
  description = "cloudtriage lab: PostgreSQL and Redis open to the Internet"
  vpc_id      = data.aws_vpc.default.id
}

resource "aws_vpc_security_group_ingress_rule" "postgres_world" {
  security_group_id = aws_security_group.open_database.id
  ip_protocol       = "tcp"
  from_port         = 5432
  to_port           = 5432
  cidr_ipv4         = "0.0.0.0/0"
}

resource "aws_vpc_security_group_ingress_rule" "redis_world" {
  security_group_id = aws_security_group.open_database.id
  ip_protocol       = "tcp"
  from_port         = 6379
  to_port           = 6379
  cidr_ipv4         = "0.0.0.0/0"
}

resource "aws_security_group" "private_database" {
  name        = "cloudtriage-lab-private-database"
  description = "cloudtriage lab: MySQL only from the app security group (must not be flagged)"
  vpc_id      = data.aws_vpc.default.id
}

resource "aws_vpc_security_group_ingress_rule" "mysql_from_app" {
  security_group_id            = aws_security_group.private_database.id
  ip_protocol                  = "tcp"
  from_port                    = 3306
  to_port                      = 3306
  referenced_security_group_id = aws_security_group.private_admin.id
}

# --- rds-public / rds-snapshot-public ------------------------------------------------
# The smallest PostgreSQL instance, empty, publicly accessible behind the open
# database security group above: rds-public must be CRITICAL. Its manual
# snapshot is shared with "all" (public); a second one stays private.
# ebs-snapshot-public is not in the lab: Terraform cannot make an EBS snapshot
# public (only share it with account ids); unit tests cover it.

resource "random_password" "db" {
  length  = 24
  special = false
}

resource "aws_db_instance" "public" {
  identifier             = "cloudtriage-lab-public-db"
  engine                 = "postgres"
  instance_class         = "db.t4g.micro"
  allocated_storage      = 20
  username               = "labadmin"
  password               = random_password.db.result
  publicly_accessible    = true
  vpc_security_group_ids = [aws_security_group.open_database.id]
  skip_final_snapshot    = true
  apply_immediately      = true
}

resource "aws_db_snapshot" "public" {
  db_instance_identifier = aws_db_instance.public.identifier
  db_snapshot_identifier = "cloudtriage-lab-public-snapshot"
  shared_accounts        = ["all"]
}

resource "aws_db_snapshot" "private" {
  db_instance_identifier = aws_db_instance.public.identifier
  db_snapshot_identifier = "cloudtriage-lab-private-snapshot"
  depends_on             = [aws_db_snapshot.public]
}

# --- s3-public-policy / s3-public-acl / s3-public-access-block -----------------
# Needs the account-level Block Public Access to be off; see lab/README.md.

resource "aws_s3_bucket" "public_policy" {
  bucket_prefix = "cloudtriage-lab-public-"
  force_destroy = true
}

resource "aws_s3_bucket_public_access_block" "public_policy" {
  bucket                  = aws_s3_bucket.public_policy.id
  block_public_acls       = true
  ignore_public_acls      = true
  block_public_policy     = false
  restrict_public_buckets = false
}

resource "aws_s3_bucket_policy" "public_policy" {
  bucket     = aws_s3_bucket.public_policy.id
  depends_on = [aws_s3_bucket_public_access_block.public_policy]
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Sid       = "CloudtriageLabPublicRead"
      Effect    = "Allow"
      Principal = "*"
      Action    = "s3:GetObject"
      Resource  = "${aws_s3_bucket.public_policy.arn}/*"
    }]
  })
}

# Public ACL: s3-public-acl must be CRITICAL. The second bucket has the same ACL
# but ignores it (IgnorePublicAcls), so it only gets s3-public-access-block.
resource "aws_s3_bucket" "acl" {
  for_each      = { public = false, ignored = true }
  bucket_prefix = "cloudtriage-lab-acl-${each.key}-"
  force_destroy = true
}

resource "aws_s3_bucket_ownership_controls" "acl" {
  for_each = aws_s3_bucket.acl
  bucket   = each.value.id
  rule {
    object_ownership = "BucketOwnerPreferred"
  }
}

resource "aws_s3_bucket_public_access_block" "acl" {
  for_each                = { public = false, ignored = true }
  bucket                  = aws_s3_bucket.acl[each.key].id
  block_public_acls       = false
  ignore_public_acls      = each.value
  block_public_policy     = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_acl" "acl" {
  for_each   = aws_s3_bucket.acl
  bucket     = each.value.id
  acl        = "public-read"
  depends_on = [aws_s3_bucket_ownership_controls.acl, aws_s3_bucket_public_access_block.acl]
}

resource "aws_s3_bucket" "unblocked" {
  bucket_prefix = "cloudtriage-lab-unblocked-"
  force_destroy = true
}

resource "aws_s3_bucket_public_access_block" "unblocked" {
  bucket                  = aws_s3_bucket.unblocked.id
  block_public_acls       = false
  ignore_public_acls      = false
  block_public_policy     = false
  restrict_public_buckets = false
}

resource "aws_s3_bucket" "blocked" {
  bucket_prefix = "cloudtriage-lab-blocked-"
  force_destroy = true
}

resource "aws_s3_bucket_public_access_block" "blocked" {
  bucket                  = aws_s3_bucket.blocked.id
  block_public_acls       = true
  ignore_public_acls      = true
  block_public_policy     = true
  restrict_public_buckets = true
}

# --- iam-mfa -------------------------------------------------------------------

resource "aws_iam_user" "console_no_mfa" {
  name          = "cloudtriage-lab-console-no-mfa"
  force_destroy = true
}

resource "aws_iam_user_login_profile" "console_no_mfa" {
  user                    = aws_iam_user.console_no_mfa.name
  password_reset_required = true
}

resource "aws_iam_user" "api_only" {
  name          = "cloudtriage-lab-api-only"
  force_destroy = true
}

# A brand-new key: access-key-stale must NOT report it (it only flags keys
# older than 90 days, which a lab cannot create). root-access-keys depends on
# the account and is not part of the lab.
resource "aws_iam_access_key" "api_only" {
  user = aws_iam_user.api_only.name
}

# --- What cloudtriage must report ----------------------------------------------

output "expected_findings" {
  description = "Finding ids that cloudtriage must report for this lab."
  value = [
    "aws-open-ssh-${var.region}-${aws_security_group.open_admin.id}",
    "aws-open-rdp-${var.region}-${aws_security_group.open_admin.id}",
    "aws-open-database-port-${var.region}-${aws_security_group.open_database.id}",
    "aws-rds-public-${var.region}-${aws_db_instance.public.identifier}",
    "aws-rds-snapshot-public-${var.region}-${aws_db_snapshot.public.db_snapshot_identifier}",
    "aws-s3-public-policy-${aws_s3_bucket.public_policy.id}",
    "aws-s3-public-acl-${aws_s3_bucket.acl["public"].id}",
    "aws-s3-public-access-block-${aws_s3_bucket.acl["ignored"].id}",
    "aws-s3-public-access-block-${aws_s3_bucket.unblocked.id}",
    "aws-iam-mfa-${aws_iam_user.console_no_mfa.name}",
  ]
}

output "lab_resources" {
  description = "Every lab resource: a finding that names one and is not expected is a false positive."
  value = [
    aws_security_group.open_admin.id,
    aws_security_group.private_admin.id,
    aws_security_group.open_database.id,
    aws_security_group.private_database.id,
    aws_db_instance.public.identifier,
    aws_db_snapshot.public.db_snapshot_identifier,
    aws_db_snapshot.private.db_snapshot_identifier,
    aws_s3_bucket.public_policy.id,
    aws_s3_bucket.acl["public"].id,
    aws_s3_bucket.acl["ignored"].id,
    aws_s3_bucket.unblocked.id,
    aws_s3_bucket.blocked.id,
    aws_iam_user.console_no_mfa.name,
    aws_iam_user.api_only.name,
  ]
}
