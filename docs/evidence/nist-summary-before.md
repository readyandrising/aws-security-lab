# Security Hub: NIST SP 800-53 Rev. 5 failing controls

Generated 2026-12-28 for region `us-east-1`, resources tagged `Project = aws-security-lab`.

**15 failing controls** across **22 findings**. High: 1, Medium: 12, Low: 2

## By control family

| Family | Name | Failing Security Hub controls |
|---|---|---|
| AC | Access Control | CloudTrail.5, EC2.10, EC2.55, EC2.56, EC2.57, EC2.58, EC2.60, EC2.9, S3.9 |
| AU | Audit and Accountability | CloudTrail.2, CloudTrail.5, S3.17, S3.7, S3.9 |
| CA | Assessment, Authorization and Monitoring | CloudTrail.2, CloudTrail.5, S3.11, S3.17, S3.9 |
| CM | Configuration Management | CloudTrail.2, S3.17 |
| CP | Contingency Planning | EC2.28, S3.15, S3.7 |
| SC | System and Communications Protection | CloudTrail.2, CloudTrail.5, EC2.10, EC2.28, EC2.55, EC2.56, EC2.57, EC2.58, EC2.60, EC2.9, S3.17, S3.7, S3.9 |
| SI | System and Information Integrity | CloudTrail.2, CloudTrail.5, EC2.28, S3.11, S3.17, S3.7, S3.9 |

## Failing controls, worst first

| Control | Severity | Findings | NIST 800-53 | Title |
|---|---|---|---|---|
| EC2.9 | HIGH | 1 | AC-21, AC-3, AC-3(7), AC-4, AC-4(21), AC-6, SC-7, SC-7(11), SC-7(16), SC-7(20), SC-7(21), SC-7(3), SC-7(4), SC-7(9) | EC2 instances should not have a public IPv4 address |
| CloudTrail.2 | MEDIUM | 1 | AU-9, CA-9(1), CM-3(6), SC-13, SC-28, SC-28(1), SC-7(10), SI-7(6) | CloudTrail should have encryption at-rest enabled |
| CloudTrail.5 | MEDIUM | 1 | AC-2(4), AC-4(26), AC-6(9), AU-10, AU-12, AU-2, AU-3, AU-6(1), AU-6(3), AU-6(4), AU-6(5), AU-7(1), CA-7, SC-7(9), SI-20, SI-3(8), SI-4(20), SI-4(5), SI-7(8) | CloudTrail trails should be integrated with Amazon CloudWatch Logs |
| EC2.10 | MEDIUM | 1 | AC-21, AC-3, AC-3(7), AC-4, AC-4(21), AC-6, SC-7, SC-7(11), SC-7(16), SC-7(20), SC-7(21), SC-7(3), SC-7(4) | Amazon EC2 should be configured to use VPC endpoints that are created for the Amazon EC2 service |
| EC2.55 | MEDIUM | 1 | AC-21, AC-3, AC-3(7), AC-4, AC-4(21), AC-6, SC-7, SC-7(11), SC-7(16), SC-7(20), SC-7(21), SC-7(3), SC-7(4) | VPCs should be configured with an interface endpoint for ECR API |
| EC2.56 | MEDIUM | 1 | AC-21, AC-3, AC-3(7), AC-4, AC-4(21), AC-6, SC-7, SC-7(11), SC-7(16), SC-7(20), SC-7(21), SC-7(3), SC-7(4) | VPCs should be configured with an interface endpoint for Docker Registry |
| EC2.57 | MEDIUM | 1 | AC-21, AC-3, AC-3(7), AC-4, AC-4(21), AC-6, SC-7, SC-7(11), SC-7(16), SC-7(20), SC-7(21), SC-7(3), SC-7(4) | VPCs should be configured with an interface endpoint for Systems Manager |
| EC2.58 | MEDIUM | 1 | AC-21, AC-3, AC-3(7), AC-4, AC-4(21), AC-6, SC-7, SC-7(11), SC-7(16), SC-7(20), SC-7(21), SC-7(3), SC-7(4) | VPCs should be configured with an interface endpoint for Systems Manager Incident Manager Contacts |
| EC2.60 | MEDIUM | 1 | AC-21, AC-3, AC-3(7), AC-4, AC-4(21), AC-6, SC-7, SC-7(11), SC-7(16), SC-7(20), SC-7(21), SC-7(3), SC-7(4) | VPCs should be configured with an interface endpoint for Systems Manager Incident Manager |
| S3.11 | MEDIUM | 3 | CA-7, SI-3(8), SI-4, SI-4(4) | S3 general purpose buckets should have event notifications enabled |
| S3.15 | MEDIUM | 3 | CP-6(2) | S3 general purpose buckets should have Object Lock enabled |
| S3.17 | MEDIUM | 1 | AU-9, CA-9(1), CM-3(6), SC-12(2), SC-13, SC-28, SC-28(1), SC-7(10), SI-7(6) | S3 general purpose buckets should be encrypted at rest with AWS KMS keys |
| S3.9 | MEDIUM | 2 | AC-2(4), AC-4(26), AC-6(9), AU-10, AU-12, AU-2, AU-3, AU-6(3), AU-6(4), CA-7, SC-7(9), SI-3(8), SI-4(20), SI-7(8) | S3 general purpose buckets should have server access logging enabled |
| EC2.28 | LOW | 1 | CP-10, CP-6, CP-6(1), CP-6(2), CP-9, SC-5(2), SI-12, SI-13(5) | EBS volumes should be in a backup plan |
| S3.7 | LOW | 3 | AU-9(2), CP-10, CP-6, CP-6(1), CP-6(2), CP-9, SC-36(2), SC-5(2), SI-13(5) | S3 general purpose buckets should use cross-Region replication |
