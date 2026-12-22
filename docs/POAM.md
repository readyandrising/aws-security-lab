# Plan of Action and Milestones (POA&M)

Every known weakness in the lab: what it is, which NIST SP 800-53 control it
affects, and whether it will be fixed or is an accepted risk.

**Status values:** Open · Risk accepted · Completed

## Checkov findings (infrastructure as code scan)

| ID | Check | Checkov finding | Resource | NIST 800-53 | Status | Justification / plan |
|---|---|---|---|---|---|---|
| POAM-001 | CKV_AWS_88 | EC2 instance should not have public IP | aws_instance.lab | SC-7 | Risk accepted | Needed for outbound patching without a NAT gateway. Zero inbound rules, SSM-only access, flow logs record rejected attempts. |
| POAM-002 | CKV_AWS_126 | Ensure that detailed monitoring is enabled for EC2 instances | aws_instance.lab | SI-4 | Risk accepted | 5-minute basic metrics are enough for a lab; detailed monitoring adds cost. |
| POAM-003 | CKV_AWS_394 | Ensure aws_availability_zones data source pins zone identity | aws_availability_zones.available | CM-2 | Risk accepted | Single-zone lab; a new zone appearing has no effect. |
| POAM-004 | CKV_AWS_35 | Ensure CloudTrail logs are encrypted at rest using KMS CMKs | aws_cloudtrail.lab | AU-9, SC-28 | Open | Logs encrypted with SSE-S3, bucket private and TLS-only, log file validation on. Plan: add a customer-managed KMS key. |
| POAM-005 | CKV2_AWS_10 | Ensure CloudTrail trails are integrated with CloudWatch Logs | aws_cloudtrail.lab | AU-6, SI-4 | Open | GuardDuty provides threat alerting today. Plan: send CloudTrail to CloudWatch Logs with metric filters. |
| POAM-006 | CKV_AWS_252 | Ensure CloudTrail defines an SNS Topic | aws_cloudtrail.lab | SI-4 | Risk accepted | No one to notify in a lab. |
| POAM-007 | CKV2_AWS_3 | Ensure GuardDuty is enabled to specific org/region | aws_guardduty_detector.lab | SI-4 | Risk accepted | Standalone account, not part of an AWS Organization. |
| POAM-008 | CKV2_AWS_62 | Ensure S3 buckets should have event notifications enabled | logs, data, tfstate buckets | SI-4 | Risk accepted | No consumer for object events. |
| POAM-009 | CKV_AWS_144 | Ensure that S3 bucket has cross-region replication enabled | logs, data, tfstate buckets | CP-9 | Risk accepted | Single-region lab; versioning provides recovery; data can be regenerated. |
| POAM-010 | CKV_AWS_18 | Ensure the S3 bucket has access logging enabled | aws_s3_bucket.tfstate | AU-2 | Open | Logs bucket is created in baseline, after bootstrap. Plan: enable once both exist without a circular dependency. |
| POAM-011 | CKV_AWS_145 | Ensure that S3 buckets are encrypted with KMS by default | aws_s3_bucket.logs | SC-28 | Risk accepted | AWS limitation: S3 server access logs can't be delivered to a KMS-encrypted bucket. Encrypted with SSE-S3. |