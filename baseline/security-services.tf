# -----------------------------------------------------------------------------
# CloudTrail: records every API call in the account (who, what, when, where)
# into the cloudtrail/ room of the logs bucket.
# NIST 800-53 AU-2, AU-3, AU-12.
# -----------------------------------------------------------------------------
resource "aws_cloudtrail" "lab" {
  #checkov:skip=CKV_AWS_35:POAM-004 Open. SSE-S3 today; customer-managed KMS key planned.
  #checkov:skip=CKV2_AWS_10:POAM-005 Open. CloudWatch Logs integration planned; GuardDuty alerts today.
  #checkov:skip=CKV_AWS_252:POAM-006 No one to notify via SNS in a lab.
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

# -----------------------------------------------------------------------------
# GuardDuty: threat detection from CloudTrail, VPC flow and DNS activity.
# NIST 800-53 SI-4 (system monitoring).
# -----------------------------------------------------------------------------
resource "aws_guardduty_detector" "lab" {
  #checkov:skip=CKV2_AWS_3:POAM-007 Standalone account, not part of an AWS Organization. 
  enable = true

  # How often new findings are sent on to Security Hub and EventBridge.
  # The default is every 6 hours; 15 minutes is better for a lab.
  finding_publishing_frequency = "FIFTEEN_MINUTES"
}

# -----------------------------------------------------------------------------
# Security Hub: one place for all findings, plus compliance scoring.
# NIST 800-53 CA-7 (continuous monitoring).
# -----------------------------------------------------------------------------
resource "aws_securityhub_account" "lab" {
  # Don't auto-enable AWS's default standards. We choose exactly which
  # standards apply below, so the choice is visible and auditable in code.
  enable_default_standards = false

  # One finding per control, even when several standards check the same thing.
  control_finding_generator = "SECURITY_CONTROL"

  # When AWS adds new controls to a standard we use, turn them on automatically.
  auto_enable_controls = true

  # Security Hub's compliance checks run as AWS Config rules,
  # so Config must be recording first.
  depends_on = [aws_config_configuration_recorder_status.lab]
}

# Standard 1: AWS Foundational Security Best Practices, AWS's own baseline.
resource "aws_securityhub_standards_subscription" "fsbp" {
  standards_arn = "arn:aws:securityhub:${var.aws_region}::standards/aws-foundational-security-best-practices/v/1.0.0"
  depends_on    = [aws_securityhub_account.lab]
  timeouts {
    create = "15m"
    delete = "15m"
  }
}

# Standard 2: NIST SP 800-53 Rev. 5, the control catalog behind RMF,
# FedRAMP and DoD ATOs. Every finding is tagged with the 800-53 controls it
# supports, which phase 7 turns into POA&M rows.
resource "aws_securityhub_standards_subscription" "nist_800_53" {
  standards_arn = "arn:aws:securityhub:${var.aws_region}::standards/nist-800-53/v/5.0.0"
  depends_on    = [aws_securityhub_account.lab]

  # Security Hub can take several minutes to enable a standard,
  # longer if it was recently disabled. Default wait is 3m.
  timeouts {
    create = "15m"
    delete = "15m"
  }

}

# -----------------------------------------------------------------------------
# Inspector: continuous vulnerability scanning of EC2 (NIST RA-5).
# Uses the SSM agent's package inventory; rescans when new CVEs are published.
# -----------------------------------------------------------------------------
resource "aws_inspector2_enabler" "lab" {
  account_ids    = [local.account_id] # turn it on for this account
  resource_types = ["EC2"]            # scan servers (not containers or Lambda)

  # Enabling or disabling Inspector can take longer than Terraform's
  # default 5-minute wait, so allow up to 15 minutes.
  timeouts {
    create = "15m"
    delete = "15m"
  }
}
# -----------------------------------------------------------------------------
# Detective: investigation graph built from GuardDuty and CloudTrail (NIST IR-4).
# AWS requires GuardDuty to run for 48 hours first, so it's off by default.
# Turn it on with:  terraform apply -var="enable_detective=true"
# -----------------------------------------------------------------------------
resource "aws_detective_graph" "lab" {
  count      = var.enable_detective ? 1 : 0
  depends_on = [aws_guardduty_detector.lab]
}