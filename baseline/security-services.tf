# -----------------------------------------------------------------------------
# CloudTrail: records every API call in the account (who, what, when, where)
# into the cloudtrail/ room of the logs bucket.
# NIST 800-53 AU-2, AU-3, AU-12.
# -----------------------------------------------------------------------------
resource "aws_cloudtrail" "lab" {
  # The trail's name. It comes from the locals block in logging.tf, so it
  # always matches the trail ARN the logs bucket's guest list allows.
  name = local.trail_name

  # Deliver to the cloudtrail/ folder.
  s3_bucket_name = aws_s3_bucket.logs.id
  s3_key_prefix  = "cloudtrail"

  # Record activity in EVERY region, not just us-east-1. Attackers like to
  # work in regions nobody watches.
  is_multi_region_trail = true

  # Include "global" services like IAM and STS. Without this, you'd miss
  # who created users, changed roles or assumed roles.
  include_global_service_events = true

  # Every hour, CloudTrail writes a signed "digest" of the log files.
  # If anyone edits or deletes a log, the digest no longer matches,
  # so tampering can be detected (NIST AU-9).
  enable_log_file_validation = true

  # CloudTrail must be able to write into the logs bucket. The bucket policy
  depends_on = [aws_s3_bucket_policy.logs]
}

# -----------------------------------------------------------------------------
# AWS Config, part 1: the role Config wears to read resource settings and
# deliver snapshots to the logs bucket.
# -----------------------------------------------------------------------------

# The role. Trust policy: only the AWS Config service may wear this CAC.
resource "aws_iam_role" "config" {
  name = "lab-config-role"

  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Service = "config.amazonaws.com" }
      Action    = "sts:AssumeRole"
    }]
  })
}

# Permission #1 (AWS-managed): read the configuration of every resource type.
resource "aws_iam_role_policy_attachment" "config" {
  role       = aws_iam_role.config.name
  policy_arn = "arn:aws:iam::aws:policy/service-role/AWS_ConfigRole"
}

# Permission #2 (inline): deliver snapshots to the logs bucket,
# only into Config's own folder.
resource "aws_iam_role_policy" "config_s3" {
  name = "config-delivery"
  role = aws_iam_role.config.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        # Drop off snapshots, only in the config/ folder for this account.
        Effect   = "Allow"
        Action   = "s3:PutObject"
        Resource = "${aws_s3_bucket.logs.arn}/config/AWSLogs/${local.account_id}/*"
        Condition = {
          StringLike = { "s3:x-amz-acl" = "bucket-owner-full-control" }
        }
      },
      {
        # Config's own wellness check before delivering.
        Effect   = "Allow"
        Action   = "s3:GetBucketAcl"
        Resource = aws_s3_bucket.logs.arn
      },
    ]
  })
}

# -----------------------------------------------------------------------------
# AWS Config, part 2: the recorder, where it delivers, and the on switch.
# NIST 800-53 CM-8 (component inventory).
# -----------------------------------------------------------------------------

# The recorder: watches every supported resource and records each change.
resource "aws_config_configuration_recorder" "lab" {
  name     = "lab-recorder"
  role_arn = aws_iam_role.config.arn # Config uses this role to read resource settings and deliver snapshots to the logs bucket.

  recording_group {
    all_supported                 = true # record every resource type Config supports
    include_global_resource_types = true # include IAM users, roles and policies
  }
}

# The delivery channel: send snapshots to the records office, config/ folder.
resource "aws_config_delivery_channel" "lab" {
  name           = "lab-delivery"
  s3_bucket_name = aws_s3_bucket.logs.id
  s3_key_prefix  = "config"

  # A delivery channel can only be created once a recorder exists.
  depends_on = [aws_config_configuration_recorder.lab]
}

# The on switch. The recorder starts stopped; this turns it on.
resource "aws_config_configuration_recorder_status" "lab" {
  name       = aws_config_configuration_recorder.lab.name
  is_enabled = true

  # Only start recording once there's somewhere to deliver to.
  depends_on = [aws_config_delivery_channel.lab]
}