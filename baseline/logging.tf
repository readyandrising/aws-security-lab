locals {
  account_id = data.aws_caller_identity.current.account_id
  trail_name = "lab-trail"

  trail_arn = "arn:aws:cloudtrail:${var.aws_region}:${local.account_id}:trail/${local.trail_name}"
}

resource "aws_s3_bucket" "logs" {
  #checkov:skip=CKV2_AWS_62:POAM-008 No consumer for S3 event notifications.
  #checkov:skip=CKV_AWS_144:POAM-009 Single-region lab; versioning provides recovery.
  #checkov:skip=CKV_AWS_145:POAM-011 AWS limitation: S3 access logs can't be delivered to a KMS-encrypted bucket.
  bucket        = "lab-logs-${local.account_id}-${var.aws_region}"
  force_destroy = true # allow deletion of non-empty bucket for lab purposes, however in an auditable production environment, this should be set to false and the bucket should be emptied before deletion

}
#If an attacker compromise the log file to hide their tacks, the original log file can be recovered from the versioned bucket. This is a requirement for DISA STIGs.
resource "aws_s3_bucket_versioning" "logs" {
  bucket = aws_s3_bucket.logs.id
  versioning_configuration {
    status = "Enabled"
  }
}

resource "aws_s3_bucket_server_side_encryption_configuration" "logs" {
  bucket = aws_s3_bucket.logs.id
  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm = "AES256" # AES256 is used instead of KMS because it is FIPS 140-2 validated and meets DISA STIG requirements. KMS is also FIPS 140-2 validated, but it is more complex to manage and cannot deliver s3 access logs to a bucket encrypted with KMS. AES256 is sufficient for this lab.
    }
  }
}

resource "aws_s3_bucket_public_access_block" "logs" {
  bucket                  = aws_s3_bucket.logs.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_ownership_controls" "logs" {
  bucket = aws_s3_bucket.logs.id

  rule {
    object_ownership = "BucketOwnerEnforced"
  }

}

# -----------------------------------------------------------------------------
# Log retention: keep audit logs for one year, then delete them.
# NIST 800-53 AU-11 (audit record retention). One year is a common DoD minimum.

resource "aws_s3_bucket_lifecycle_configuration" "logs" {
  bucket = aws_s3_bucket.logs.id

  rule {
    id     = "retain-one-year"
    status = "Enabled"
    filter {}

    expiration {
      days = 365
    }

    noncurrent_version_expiration {
      noncurrent_days = 30
    }

    abort_incomplete_multipart_upload {
      days_after_initiation = 7
    }
  }
  depends_on = [aws_s3_bucket_versioning.logs]
}

# -----------------------------------------------------------------------------
# Logs bucket policy: HTTPS only, plus the exact write access each AWS log
# service needs, limited to its own folder and to this account only.
# -----------------------------------------------------------------------------
resource "aws_s3_bucket_policy" "logs" {
  bucket = aws_s3_bucket.logs.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      # 1. Refuse any request that isn't encrypted in transit (NIST SC-8).
      {
        Sid       = "DenyInsecureTransport"
        Effect    = "Deny"
        Principal = "*"
        Action    = "s3:*"
        Resource  = [aws_s3_bucket.logs.arn, "${aws_s3_bucket.logs.arn}/*"]
        Condition = { Bool = { "aws:SecureTransport" = "false" } }
      },

      # 2. CloudTrail checks it's allowed to write before it starts.
      #    Only when acting for YOUR trail (aws:SourceArn).
      {
        Sid       = "CloudTrailAclCheck"
        Effect    = "Allow"
        Principal = { Service = "cloudtrail.amazonaws.com" }
        Action    = "s3:GetBucketAcl"
        Resource  = aws_s3_bucket.logs.arn
        Condition = { StringEquals = { "aws:SourceArn" = local.trail_arn } }
      },

      # 3. CloudTrail writes log files, only into the cloudtrail/ folder,
      #    only for your account and your trail.
      {
        Sid       = "CloudTrailWrite"
        Effect    = "Allow"
        Principal = { Service = "cloudtrail.amazonaws.com" }
        Action    = "s3:PutObject"
        Resource  = "${aws_s3_bucket.logs.arn}/cloudtrail/AWSLogs/${local.account_id}/*"
        Condition = {
          StringEquals = {
            "s3:x-amz-acl"  = "bucket-owner-full-control"
            "aws:SourceArn" = local.trail_arn
          }
        }
      },

      # 4. VPC Flow Logs checks it's allowed to write. Only for your account.
      {
        Sid       = "FlowLogsAclCheck"
        Effect    = "Allow"
        Principal = { Service = "delivery.logs.amazonaws.com" }
        Action    = "s3:GetBucketAcl"
        Resource  = aws_s3_bucket.logs.arn
        Condition = { StringEquals = { "aws:SourceAccount" = local.account_id } }
      },

      # 5. VPC Flow Logs writes, only into the vpc-flow-logs/ folder.
      {
        Sid       = "FlowLogsWrite"
        Effect    = "Allow"
        Principal = { Service = "delivery.logs.amazonaws.com" }
        Action    = "s3:PutObject"
        Resource  = "${aws_s3_bucket.logs.arn}/vpc-flow-logs/AWSLogs/${local.account_id}/*"
        Condition = {
          StringEquals = {
            "s3:x-amz-acl"      = "bucket-owner-full-control"
            "aws:SourceAccount" = local.account_id
          }
        }
      },

      # 6. S3 server access logging writes, only into the s3-access/ folder.
      {
        Sid       = "S3ServerAccessLogs"
        Effect    = "Allow"
        Principal = { Service = "logging.s3.amazonaws.com" }
        Action    = "s3:PutObject"
        Resource  = "${aws_s3_bucket.logs.arn}/s3-access/*"
        Condition = { StringEquals = { "aws:SourceAccount" = local.account_id } }
      },

      # 7. AWS Config checks it's allowed to write. Only for your account.
      {
        Sid       = "ConfigAclCheck"
        Effect    = "Allow"
        Principal = { Service = "config.amazonaws.com" }
        Action    = "s3:GetBucketAcl"
        Resource  = aws_s3_bucket.logs.arn
        Condition = { StringEquals = { "aws:SourceAccount" = local.account_id } }
      },

      # 8. AWS Config checks the bucket exists. Only for your account.
      {
        Sid       = "ConfigBucketExistenceCheck"
        Effect    = "Allow"
        Principal = { Service = "config.amazonaws.com" }
        Action    = "s3:ListBucket"
        Resource  = aws_s3_bucket.logs.arn
        Condition = { StringEquals = { "aws:SourceAccount" = local.account_id } }
      },

      # 9. AWS Config writes snapshots, only into the config/ folder.
      {
        Sid       = "ConfigWrite"
        Effect    = "Allow"
        Principal = { Service = "config.amazonaws.com" }
        Action    = "s3:PutObject"
        Resource  = "${aws_s3_bucket.logs.arn}/config/AWSLogs/${local.account_id}/Config/*"
        Condition = {
          StringEquals = {
            "s3:x-amz-acl"      = "bucket-owner-full-control"
            "aws:SourceAccount" = local.account_id
          }
        }
      },

    ]
  })

  # AWS can reject a new bucket policy while the public access block is
  # still being set up, so wait for it.
  depends_on = [aws_s3_bucket_public_access_block.logs]
}

# -----------------------------------------------------------------------------
# VPC Flow Logs: one record per network connection in the VPC, accepted or
# rejected, written to the vpc-flow-logs/ folder of the logs bucket.
# NIST 800-53 SC-7 (boundary protection), AU-12 (audit record generation).
# -----------------------------------------------------------------------------
resource "aws_flow_log" "vpc" {
  # Watch the whole lab VPC (every subnet and server in it).
  vpc_id = aws_vpc.lab.id

  # Record ACCEPTED and REJECTED traffic. Rejected traffic is how you see
  # someone trying to get in and being stopped.
  traffic_type = "ALL"

  # Send the logs to S3 (instead of CloudWatch Logs), into their own folder.
  log_destination_type = "s3"
  log_destination      = "${aws_s3_bucket.logs.arn}/vpc-flow-logs/"

  # The guest list must allow Flow Logs in before it tries to deliver.
  depends_on = [aws_s3_bucket_policy.logs]
}