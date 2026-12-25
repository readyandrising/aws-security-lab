# AWS Cloud Security Lab: Security as Code

A hardened AWS environment built entirely with Terraform, where every security control is written as code, scanned before it ships, and backed by evidence. Aligned to **NIST SP 800-53 Rev 5** and the **DISA STIG** for Red Hat Enterprise Linux 9.

| Result | |
|---|---|
| **STIG compliance** | **46.5% → 94.5%**: 236 of 255 failing rules fixed automatically on first boot, no manual steps |
| **Pipeline** | Every push runs Terraform validation, a Checkov IaC scan and a Gitleaks secret scan. An insecure change is blocked. |
| **Drift detection** | A security service switched off in the console is caught by `terraform plan` and restored with one apply |
| **Risk tracking** | Every finding that can't be fixed by code is documented in a [POA&M](docs/POAM.md) with a NIST control, justification and plan |

<p align="center">
  <img src="docs/images/stig-before-score.png" alt="OpenSCAP DISA STIG scan before hardening: 46.48%" width="49%">
  <img src="docs/images/stig-after-score.png" alt="OpenSCAP DISA STIG scan after automated remediation: 94.4%" width="49%">
</p>
<p align="center"><em>OpenSCAP DISA STIG scan of the same server before and after the boot script runs.</em></p>

---

## What it builds

```mermaid
flowchart LR
    subgraph CI["GitHub Actions (every push)"]
        V[terraform fmt + validate] --> C[Checkov IaC scan] --> G[Gitleaks secret scan]
    end

    subgraph AWS["AWS account"]
        subgraph VPC["VPC 10.0.0.0/16"]
            EC2["RHEL 9 EC2<br/>STIG-hardened on boot<br/>IMDSv2 only, no inbound"]
        end
        SSM[Session Manager] -->|no SSH, no keys| EC2
        EC2 -->|STIG reports| DATA[(Data bucket<br/>SSE-KMS)]
        CT[CloudTrail] --> LOGS[(Logs bucket)]
        FL[VPC Flow Logs] --> LOGS
        CFG[AWS Config] --> LOGS
        GD[GuardDuty] --> SH[Security Hub<br/>FSBP + NIST 800-53]
        INS[Inspector] --> SH
        CFG --> SH
    end

    STATE[(Terraform state bucket<br/>versioned, encrypted, HTTPS only)]
    CI -.->|validated code| AWS
```

The project is split into two Terraform root modules:

- **`bootstrap/`** creates the remote state bucket: versioned, KMS-encrypted, public access blocked, HTTPS-only bucket policy, ACLs disabled.
- **`baseline/`** builds everything else and stores its state in that bucket with native S3 state locking.

## Security controls

| Area | Control | NIST 800-53 |
|---|---|---|
| **Identity** | IAM Identity Center with temporary credentials; no long-term access keys. EC2 uses an IAM role with least-privilege permissions (write-only to one S3 prefix). | AC-2, AC-6, IA-2 |
| **Network** | Security group with **zero inbound rules**, HTTPS outbound only. Default security group stripped of all rules. Admin access only through Session Manager. | SC-7, AC-17 |
| **Instance** | IMDSv2 required (blocks SSRF credential theft), encrypted root volume, EBS encryption on by default for the account. | SC-28, AC-3 |
| **OS hardening** | First-boot script scans, remediates and rescans against the DISA STIG with OpenSCAP, then uploads the evidence to S3. | CM-6, CM-7, SI-2 |
| **Data** | All buckets encrypted, versioned, private, TLS-only. Account-wide S3 Block Public Access. | SC-8, SC-28, AC-3 |
| **Logging** | Multi-region CloudTrail with log file validation, VPC Flow Logs, S3 server access logs, AWS Config recorder. One-year retention. | AU-2, AU-9, AU-11, AU-12 |
| **Detection** | GuardDuty, Inspector (EC2 vulnerability scanning), Security Hub with the AWS Foundational Security Best Practices and NIST 800-53 Rev 5 standards. | SI-4, RA-5, CA-7 |
| **Supply chain** | Checkov and Gitleaks on every push, least-privilege workflow permissions, SARIF results in GitHub code scanning. | SA-11, CM-3 |

## STIG hardening

`baseline/scripts/rhel9-stig-hardened.sh.tftpl` runs once as EC2 user data:

1. Installs the SSM agent, OpenSCAP, Red Hat's SCAP Security Guide and the AWS CLI
2. Scans the stock image against the DISA STIG profile (V2R10)
3. Remediates every failing rule it can
4. Scans again and saves before, remediation and after reports
5. Adds the AWS CLI to the **fapolicyd** trust list (STIG application allowlisting), waits for the trust reload, then uploads all reports to `s3://<data-bucket>/stig-reports/<instance-id>/<timestamp>/` using the instance role

| Scan | Score | Pass | Fail |
|---|---|---|---|
| Before (stock RHEL 9 AMI) | 46.5% | 168 | 255 |
| After remediation and reboot | 94.5% | 410 | 19 |

The 19 remaining findings can't be fixed safely on a running server. They need a FIPS-enabled image built at install time, a different disk layout, a secret, or a site-specific decision. Each one is tracked in the [POA&M](docs/POAM.md).

Because `user_data_replace_on_change` is on, any change to the script replaces the server instead of patching it (immutable infrastructure).

## Security as code pipeline

`.github/workflows/security-scan.yml` runs on every push:

- **terraform fmt + validate** on both root modules
- **Checkov** scans Terraform and the workflow itself, uploading results as SARIF
- **Gitleaks** scans the full Git history for secrets

To test it, a branch added an SSH rule open to the internet. Checkov failed the build on `CKV_AWS_24`:

<p align="center">
  <img src="docs/images/pipeline-blocked-ssh.png" alt="GitHub Actions run failing on the Checkov job" width="49%">
  <img src="docs/images/checkov-ssh-finding.png" alt="Checkov CKV_AWS_24 finding for SSH open to 0.0.0.0/0" width="49%">
</p>

Every Checkov finding was either fixed or skipped in code with a written reason (`#checkov:skip=ID:reason`), and each skip is a POA&M entry.

## Repository layout

```
.
├── .github/workflows/security-scan.yml   # CI security pipeline
├── bootstrap/main.tf                     # Remote state bucket
├── baseline/
│   ├── versions.tf                       # Providers and S3 backend
│   ├── variables.tf / outputs.tf
│   ├── account.tf                        # Account-wide EBS encryption, S3 Block Public Access
│   ├── network.tf                        # VPC, subnet, internet gateway, routes
│   ├── security-groups.tf                # Locked-down security groups
│   ├── compute.tf                        # RHEL 9 instance, IAM role, instance profile
│   ├── storage.tf                        # Data bucket
│   ├── logging.tf                        # Logs bucket, VPC Flow Logs
│   ├── security-services.tf              # CloudTrail, Config, GuardDuty, Security Hub, Inspector, Detective
│   └── scripts/
│       ├── rhel9-stig-hardened.sh.tftpl  # STIG hardening boot script (current)
│       └── rhel9-baseline-boot.sh.tftpl  # Original SSM-only boot script (reference)
└── docs/
    ├── POAM.md                           # Plan of Action and Milestones
    └── images/                           # Evidence screenshots
```

## How to run it

**Requirements:** Terraform 1.11+, AWS CLI v2, the Session Manager plugin, and an AWS profile with admin access (this repo uses an IAM Identity Center profile named `lab`).

```bash
# 1. Create the state bucket (one time; its own state stays local)
cd bootstrap
terraform init
terraform apply

# 2. Point the baseline at that bucket
cd ../baseline
cp backend.hcl.example backend.hcl     # put your bucket name in it (gitignored)
terraform init -backend-config=backend.hcl
terraform plan
terraform apply

# 3. Connect to the server (no SSH)
aws ssm start-session --target <instance_id> --profile lab

# 4. Tear it down when finished
terraform destroy
```

The STIG script takes about 8 minutes after the instance launches. Reports land in the data bucket under `stig-reports/`.

**Cost:** a few dollars a day while running, mostly the RHEL instance. Destroy the baseline when you're not using it.

---

## Evidence

<details>
<summary><strong>STIG hardening</strong></summary>

**Profile used: DISA STIG for RHEL 9 V2R10**
![OpenSCAP report header showing the DISA STIG profile](docs/images/stig-profile-v2r10.png)

**Before: 46.48%, 255 rules failed**
![STIG scan before hardening](docs/images/stig-before-score.png)

**After: 94.4%, 19 rules failed**
![STIG scan after hardening](docs/images/stig-after-score.png)

</details>

<details>
<summary><strong>Security as code pipeline</strong></summary>

**Local Checkov scan before adding documented skips: 15 failed**
![Checkov 96 passed, 15 failed](docs/images/checkov-before-15-failed.png)

**After each finding was fixed or skipped with a reason: 0 failed**
![Checkov 96 passed, 0 failed, 15 skipped](docs/images/checkov-after-0-failed.png)

**All three jobs passing on main**
![GitHub Actions run with all jobs passing](docs/images/pipeline-green.png)

**Test change: SSH open to the internet**
![Terraform ingress rule allowing port 22 from 0.0.0.0/0](docs/images/bad-change-ssh-rule.png)

**Pushed on a separate branch**
![Git commit and push of the test branch](docs/images/bad-change-push.png)

**Blocked by the pipeline, while main stays green**
![Workflow runs: failed test branch, passing main](docs/images/pipeline-runs-pass-fail.png)

**Checkov names the exact rule and line**
![Checkov CKV_AWS_24 failure](docs/images/checkov-ssh-finding.png)

</details>

<details>
<summary><strong>Secure Terraform state</strong></summary>

**Versioning enabled**
![State bucket versioning](docs/images/state-bucket-versioning.png)

**SSE-KMS encryption with a bucket key**
![State bucket encryption](docs/images/state-bucket-encryption.png)

**All public access blocked**
![State bucket Block Public Access](docs/images/state-bucket-block-public-access.png)

**Bucket policy denies any request not using HTTPS**
![State bucket policy with DenyInsecureTransport](docs/images/state-bucket-https-only-policy.png)

</details>

<details>
<summary><strong>Network and instance lockdown</strong></summary>

**Security group with zero inbound rules**
![Security group with no inbound rules](docs/images/security-group-no-inbound.png)

**IMDSv2 enforced: a request without a session token gets 401, and no credentials file exists on the server**
![curl to instance metadata returns 401](docs/images/imdsv2-401-no-keys.png)

</details>

<details>
<summary><strong>Logging and detection</strong></summary>

**Central logs bucket receiving CloudTrail, Config, S3 access logs and VPC Flow Logs**
![Logs bucket folders](docs/images/logs-bucket-folders.png)

**CloudTrail recording API activity, including the GuardDuty change from the drift test**
![CloudTrail event history](docs/images/cloudtrail-event-history.png)

**Security Hub: AWS Foundational Security Best Practices enabled** (score captured shortly after first enablement)
![Security Hub FSBP standard](docs/images/securityhub-fsbp.png)

**Security Hub: NIST SP 800-53 Rev 5 enabled**
![Security Hub NIST 800-53 standard](docs/images/securityhub-nist-800-53.png)

**Inspector actively scanning the EC2 instance**
![Inspector resource coverage](docs/images/inspector-ec2-coverage.png)

</details>

<details>
<summary><strong>Drift detection</strong></summary>

**1. GuardDuty suspended by hand in the console**
![Suspend GuardDuty confirmation](docs/images/drift-1-suspend-guardduty.png)

**2. GuardDuty now suspended**
![GuardDuty suspended](docs/images/drift-2-guardduty-suspended.png)

**3. `terraform plan` catches the drift: `enable = false -> true`**
![Terraform plan detecting drift](docs/images/drift-3-terraform-detects.png)

**4. One apply restores it**
![Terraform apply restoring GuardDuty](docs/images/drift-4-terraform-restores.png)

</details>

---

## Roadmap

- [ ] Switch AWS Config to its service-linked role (Security Hub Config.1)
- [ ] Security Hub NIST 800-53 compliance report script
- [ ] Prioritize Inspector CVEs against the CISA Known Exploited Vulnerabilities catalog
- [ ] Enable Amazon Detective
- [ ] FIPS-enabled golden image with EC2 Image Builder (resolves the FIPS and partition findings)
- [ ] Automate the post-reboot STIG scan

## Author

**Daron Ephraim**: Security+, CySA+, AWS Solutions Architect – Associate
