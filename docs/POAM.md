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


## STIG findings (OpenSCAP scan)

Scan of `lab-rhel9-stig` after automated remediation and a reboot, against the
DISA STIG profile (`xccdf_org.ssgproject.content_profile_stig`) for RHEL 9.

**Before hardening:** 46.5% (168 pass / 255 fail) · **After reboot:** 94.5% (410 pass / 19 fail)

Evidence: `s3://lab-data-<account>-us-east-1/stig-reports/<instance-id>/<timestamp>/`

| ID | Rule | Finding | CAT | NIST 800-53 | Status | Justification / plan |
|---|---|---|---|---|---|---|
| POAM-012 | sysctl_crypto_fips_enabled | FIPS mode not enabled | I | SC-13 | Open | RHEL 9 requires FIPS to be enabled at install time; enabling it later is not compliant. Instance uses Red Hat's standard AMI. Plan: build a FIPS-enabled golden image with EC2 Image Builder. |
| POAM-013 | grub2_password, grub2_admin_username | No boot loader password or superuser | I | AC-3, CM-6 | Open | Requires a secret, which must not be placed in user data (readable from instance metadata). Risk lowered: EC2 has no physical console and serial console access is disabled. Plan: generate the password in AWS Secrets Manager and set it in the golden image. |
| POAM-014 | partition_for_home, _tmp, _var, _var_log, _var_log_audit, _var_tmp | Required directories not on separate partitions | II / III | CM-6, SC-5 | Open | A running disk can't be repartitioned. Plan: define the STIG partition layout in the golden image. |
| POAM-015 | sudo_remove_nopasswd | Passwordless sudo allowed | II | IA-11, CM-6 | Open | Session Manager's `ssm-user` sudoers entry. Access already requires IAM authentication and every session is logged in CloudTrail. Plan: configure Session Manager "Run As" a named user without NOPASSWD. |
| POAM-016 | accounts_authorized_local_users | Local accounts not limited to an approved list | II | AC-2 | Open | Approved account list is site-defined; `ssm-user` is not in the default list. Plan: define the authorized users list and add it to the boot script. |
| POAM-017 | file_permission_user_init_files_root | User startup files have permissive modes | II | CM-6, AC-6 | Open | Created by Session Manager when `ssm-user` first logged in, after remediation ran. Plan: create `ssm-user` and set permissions in the boot script before the final scan. |
| POAM-018 | selinux_context_elevation_for_sudo | sudo users not mapped to SELinux admin roles | II | AC-3, AC-6 | Open | Requires a site-defined mapping of admin users to SELinux roles. Plan: map `ssm-user` to `sysadm_r` once POAM-015 is resolved. |
| POAM-019 | sysctl_user_max_user_namespaces_no_remediation | User namespaces not disabled | II | CM-6, SC-39 | Open | No automated fix by design: disabling user namespaces can break containers and some services. No container workloads here. Plan: test and set to 0 in the golden image. |
| POAM-020 | aide_scan_notification | AIDE results not emailed to staff | II | SI-7 | Risk accepted | AIDE runs, but there is no mail relay or recipient in the lab. Inspector and GuardDuty provide alerting. |
| POAM-021 | network_configure_name_resolution | Fewer than two DNS servers configured | II | SC-20 | Risk accepted | The VPC provides a single, highly available Amazon DNS resolver. |
| POAM-022 | postfix_prevent_unrestricted_relay | Postfix relay restrictions not set | II | SC-7, CM-6 | Risk accepted | Security group allows no inbound traffic, so nothing can reach Postfix. Plan: set `smtpd_client_restrictions` in the boot script. |
| POAM-023 | sssd_enable_certmap | Smart card (CAC/PIV) certificate mapping not configured | II | IA-2(12), IA-5(2) | Risk accepted | No PKI or smart card authentication in the lab; access is through IAM and Session Manager. |
| POAM-024 | configure_usbguard_auditbackend | USBGuard audit backend not set | III | AU-12, CM-8(3) | Risk accepted | EC2 instances have no USB devices. |

## Security Hub findings (NIST SP 800-53 Rev. 5 standard)

From `tools/securityhub_nist_report.py --project aws-security-lab`: 15 failing controls across 22 findings
on the lab's resources. Most were already tracked from the Checkov scan:
EC2.9 = POAM-001, CloudTrail.2 = POAM-004, CloudTrail.5 = POAM-005, S3.11 = POAM-008,
S3.7 = POAM-009, S3.9 on the state bucket = POAM-010, S3.17 = POAM-011. New items:

| ID | Security Hub control | Finding | NIST 800-53 | Status | Justification / plan |
|---|---|---|---|---|---|
| POAM-025 | EC2.10, EC2.55, EC2.56, EC2.57, EC2.58, EC2.60 | No VPC interface endpoints for EC2, Systems Manager or ECR | AC-4, SC-7 | Open | The instance reaches AWS APIs through the internet gateway, HTTPS only, with no inbound rules. Plan: add SSM, EC2 and S3 endpoints, then remove the public IP (also closes POAM-001). ECR endpoints aren't needed: no containers. |
| POAM-026 | S3.15 | Object Lock not enabled on the lab buckets | CP-6(2), AU-9 | Risk accepted | Versioning keeps prior versions of every object. Object Lock would block lab teardown. Production plan: Object Lock in compliance mode on the logs bucket. |
| POAM-027 | EC2.28 | EBS volume not in a backup plan | CP-9, CP-10 | Risk accepted | The server holds no data and is rebuilt from code in about 15 minutes. Its STIG evidence is stored in S3. |
| POAM-028 | S3.9 (logs bucket) | Logs bucket doesn't log access to itself | AU-2, AU-12 | Risk accepted | Writing the logs bucket's access logs into itself creates a loop. CloudTrail records management events on the bucket. Plan: CloudTrail S3 data events for the logs bucket. |

## Closed items

| ID | Source | Finding | NIST 800-53 | Status | Resolution |
|---|---|---|---|---|---|
| POAM-029 | Security Hub Config.1 (Critical) | AWS Config used a custom IAM role instead of the service-linked role | CM-8, CM-6(1) | Completed 2026-12-28 | Recorder moved to `AWSServiceRoleForConfig`, created by Terraform. Config now writes through the logs bucket policy instead of an IAM policy. The check passes. |
| POAM-030 | Inspector + CISA KEV | 658 package vulnerabilities on the stock AMI, including 2 CISA KEV entries past their due dates | RA-5, SI-2 | Completed 2026-12-28 | `dnf upgrade` added to the boot script before hardening, and the instance replaced. Rebuilt instance: 0 findings. Evidence in `docs/evidence/`. |
