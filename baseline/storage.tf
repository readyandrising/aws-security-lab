# -----------------------------------------------------------------------------
# Evidence bucket: holds the STIG scan reports the server uploads in phase 6.
# Same protections as the state bucket, plus access logging to the logs bucket.
# -----------------------------------------------------------------------------

# The bucket itself. The name includes the account number so it's unique worldwide.
resource "aws_s3_bucket" "data" {
  #checkov:skip=CKV2_AWS_62:POAM-008 No consumer for S3 event notifications.
  #checkov:skip=CKV_AWS_144:POAM-009 Reports can be regenerated; versioning provides recovery.
  bucket = "lab-data-${local.account_id}-${var.aws_region}"

  # Lets "terraform destroy" delete it even when it holds reports.
  # Lab only: reports can be regenerated. Never use on real data.
  force_destroy = true
}

# Keep old copies of every file, so evidence can't be silently overwritten.
resource "aws_s3_bucket_versioning" "data" {
  bucket = aws_s3_bucket.data.id

  versioning_configuration {
    status = "Enabled"
  }
}

# Encrypt everything at rest with KMS (NIST SC-28).
resource "aws_s3_bucket_server_side_encryption_configuration" "data" {
  bucket = aws_s3_bucket.data.id

  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm = "aws:kms"
    }
    bucket_key_enabled = true #Reduces KMS costs by using a bucket key instead of a separate key for each object. It is FIPS 140-2 validated and meets DISA STIG requirements.
  }
}

# Make it impossible to expose this bucket publicly (NIST AC-3).
resource "aws_s3_bucket_public_access_block" "data" {
  bucket = aws_s3_bucket.data.id

  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

# Disable ACLs: you own every file, and only the policy and IAM decide access.
resource "aws_s3_bucket_ownership_controls" "data" {
  bucket = aws_s3_bucket.data.id

  rule {
    object_ownership = "BucketOwnerEnforced"
  }
}

# The camera at the vault's door (S3 server access logging, NIST AU-2).
#   bucket        = where the camera is mounted (the evidence vault)
#   target_bucket = where the footage is sent (the records office)
#   target_prefix = which shelf it goes on
# Don't switch it on until the camera company is on the records office's
# guest list (the logs bucket policy).
resource "aws_s3_bucket_logging" "data_access_logs" {
  bucket        = aws_s3_bucket.data.id
  target_bucket = aws_s3_bucket.logs.id
  target_prefix = "s3-access/lab-data/"

  depends_on = [aws_s3_bucket_policy.logs]
}

# Clean up old versions after 90 days and failed uploads after 7.
resource "aws_s3_bucket_lifecycle_configuration" "data" {
  bucket = aws_s3_bucket.data.id

  rule {
    id     = "expire-old-versions"
    status = "Enabled"
    filter {}

    noncurrent_version_expiration {
      noncurrent_days = 90
    }

    abort_incomplete_multipart_upload {
      days_after_initiation = 7
    }
  }

  depends_on = [aws_s3_bucket_versioning.data]
}

# House rule for the vault: HTTPS only (NIST SC-8).
resource "aws_s3_bucket_policy" "data" {
  bucket = aws_s3_bucket.data.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Sid       = "DenyInsecureTransport"
      Effect    = "Deny"
      Principal = "*"
      Action    = "s3:*"
      Resource = [
        aws_s3_bucket.data.arn,
        "${aws_s3_bucket.data.arn}/*",
      ]
      Condition = { Bool = { "aws:SecureTransport" = "false" } }
    }]
  })

  depends_on = [aws_s3_bucket_public_access_block.data]
}