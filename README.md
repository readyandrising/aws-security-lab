# AWS Cloud Security Lab: Security as Code

A hardened AWS environment built entirely with Terraform, where every security control is written as code, scanned before it ships, and backed by evidence. Aligned to **NIST SP 800-53 Rev 5** and the **DISA STIG** for Red Hat Enterprise Linux 9.

| Result | |
|---|---|
| **STIG compliance** | **46.5% → 94.5%**: 236 of 255 failing rules fixed automatically on first boot, no manual steps |
| **Pipeline** | Every push runs Terraform validation, a Checkov IaC scan and a Gitleaks secret scan. An insecure change is blocked. |
| **Drift detection** | A security service switched off in the console is caught by `terraform plan` and restored with one apply |
| **Vulnerability management** | **658 → 0** Inspector findings. A Python script ranked them against CISA's Known Exploited Vulnerabilities catalog, found 2 exploited CVEs past their due dates, and patching was added to the build |
| **Incident response** | Simulated malware beaconing to a C2 domain; GuardDuty detected it in 5 seconds, investigated in Detective, and a real root-usage finding was closed with CloudTrail evidence. [Report](docs/incident-2026-12-28-c2-detection-test.md) |
| **Compliance reporting** | A Python script maps Security Hub findings to NIST 800-53 control families; a Critical finding (Config.1) was fixed in code |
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
        GD --> DET[Detective]
        INS[Inspector] --> SH
        CFG --> SH
    end

    TOOLS["Python reports<br/>NIST 800-53 + CISA KEV"]
    TOOLS -.->|read findings| SH
    TOOLS -.->|read findings| INS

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
| **Logging** | Multi-region CloudTrail with log file validation, VPC Flow Logs, S3 server access logs, AWS Config recorder using AWS's service-linked role. One-year retention. | AU-2, AU-9, AU-11, AU-12, CM-8 |
| **Detection** | GuardDuty, Detective, Inspector (EC2 vulnerability scanning), Security Hub with the AWS Foundational Security Best Practices and NIST 800-53 Rev 5 standards. | SI-4, IR-4, RA-5, CA-7 |
| **Vulnerability management** | Inspector findings ranked against CISA's KEV catalog; every server is patched during the build before it's hardened. | RA-5, SI-2 |
| **Supply chain** | Checkov and Gitleaks on every push, least-privilege workflow permissions, SARIF results in GitHub code scanning. | SA-11, CM-3 |

## STIG hardening

`baseline/scripts/rhel9-stig-hardened.sh.tftpl` runs once as EC2 user data:

1. Installs the SSM agent
2. Applies every available security patch (`dnf upgrade`)
3. Installs OpenSCAP, Red Hat's SCAP Security Guide and the AWS CLI
4. Scans against the DISA STIG profile (V2R10)
5. Remediates every failing rule it can
6. Scans again and saves before, remediation and after reports
7. Adds the AWS CLI to the **fapolicyd** trust list (STIG application allowlisting), waits for the trust reload, then uploads all reports to `s3://<data-bucket>/stig-reports/<instance-id>/<timestamp>/` using the instance role
8. Reboots to load the patched kernel and the STIG settings that need a restart

| Scan | Score | Pass | Fail |
|---|---|---|---|
| Before (stock RHEL 9 AMI) | 46.5% | 168 | 255 |
| After remediation and reboot | 94.5% | 410 | 19 |

These scores come from the build before patching was added (step 2), so the "before" column is the stock AMI.

The 19 remaining findings can't be fixed safely on a running server. They need a FIPS-enabled image built at install time, a different disk layout, a secret, or a site-specific decision. Each one is tracked in the [POA&M](docs/POAM.md).

Because `user_data_replace_on_change` is on, any change to the script replaces the server instead of patching it (immutable infrastructure).

## Vulnerability management: Inspector + CISA KEV

STIG hardening fixes configuration, not software versions. The server above scored 94.5% on the STIG while still missing months of security patches.

`tools/kev_prioritize.py` pulls Inspector's findings, checks every CVE against CISA's [Known Exploited Vulnerabilities](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) catalog, and ranks them in patch order:

| Tier | Meaning |
|---|---|
| 1 | In KEV and used in ransomware campaigns |
| 2 | In KEV: exploited in the wild |
| 3 | Public exploit available, Critical or High |
| 4 | Everything else, by Inspector score |

| | Inspector findings | In CISA KEV | Public exploit available |
|---|---|---|---|
| Stock AMI, hardened only | 658 | 2 (both past their KEV due dates) | 72 |
| After adding `dnf upgrade` to the build | **0** | **0** | **0** |

The fix went into the boot script, and the server was replaced rather than patched in place. Reports: [before](docs/evidence/kev-summary-before-patching.md), [after](docs/evidence/kev-summary-after-patching.md).

<p align="center">
  <img src="docs/images/inspector-dashboard-before-patching.png" alt="Inspector dashboard: 658 findings, 72 with public exploits" width="49%">
  <img src="docs/images/inspector-instance-after-patching.png" alt="Inspector: rebuilt instance with 0 findings" width="49%">
</p>

## Compliance reporting: Security Hub NIST 800-53

`tools/securityhub_nist_report.py` pulls every failing finding from the Security Hub NIST SP 800-53 Rev. 5 standard and writes a CSV plus a summary grouped by NIST control family. A `--project` option limits it to resources tagged by this lab's Terraform.

Run against the lab, it found **15 failing controls across 22 findings**. Most were already in the POA&M from the Checkov scan, so two independent tools agree: Checkov flagged them in code, and Security Hub confirmed them in the running account. The rest were added to the POA&M. [Report](docs/evidence/nist-summary-after.md).

It also surfaced **Config.1 (Critical)**: AWS Config was using a custom role instead of AWS's service-linked role. The fix moved Config to the service-linked role and gave it write access through the logs bucket policy instead of an IAM policy.

## Incident response: GuardDuty and Detective

GuardDuty only raises findings when something suspicious happens, so detection was tested on purpose. From a Session Manager session, the server looked up AWS's GuardDuty test domain 12 times in a one-minute beacon loop, imitating malware checking in with its command-and-control (C2) server. No exploit or malware was used.

| Step | Result |
|---|---|
| **Detect** | GuardDuty saw the first query in 5 seconds and raised `Backdoor:EC2/C&CActivity.B!DNS` (High), count 12, and started a malware scan on its own |
| **Triage** | Confirmed the instance, role, security group, domain, timing and threat list against the test timeline |
| **Investigate** | Detective showed no finding groups, no outbound connection to a C2 address, and constant internet scanning of the public IP, all rejected by the security group |
| **Real finding** | A second finding, root credential usage, was traced in CloudTrail to the account owner: console sign-in with MFA, to enable billing access. Closed as benign. |

Full write-up, with timeline, evidence and what the response would be if it were real: [incident report](docs/incident-2026-12-28-c2-detection-test.md).

<p align="center">
  <img src="docs/images/ir-3-guardduty-findings.png" alt="GuardDuty findings: C2 activity (High, count 12) and root credential usage (Low)" width="90%">
</p>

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
├── tools/
│   ├── securityhub_nist_report.py        # Security Hub findings by NIST 800-53 family
│   └── kev_prioritize.py                 # Inspector findings ranked by CISA KEV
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
    ├── incident-2026-12-28-c2-detection-test.md   # Incident report
    ├── evidence/                         # Report summaries (no account details)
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

# 4. Reports (from the project root; needs Python 3 and boto3)
cd ..
python tools/securityhub_nist_report.py --profile lab --project aws-security-lab
python tools/kev_prioritize.py --profile lab --project aws-security-lab

# 5. Tear it down when finished
cd baseline
terraform destroy
```

Detective needs GuardDuty to run for 48 hours first, so it's off by default. Turn it on later with `terraform apply -var="enable_detective=true"`.

The boot script takes about 12–15 minutes after the instance launches, including patching and a reboot. Reports land in the data bucket under `stig-reports/`.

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
<summary><strong>Vulnerability management</strong></summary>

**Before: KEV report on the stock AMI. 658 findings, 2 known exploited, both past their due dates**
![KEV prioritization report before patching](docs/images/kev-before-patching.png)

**Before: Inspector dashboard. 658 findings, 72 with public exploits, all fixable**
![Inspector dashboard before patching](docs/images/inspector-dashboard-before-patching.png)

**Before: the instance, High 361 and Medium 284**
![Inspector instance view before patching](docs/images/inspector-instance-before-patching.png)

**After: rebuilt instance with patching in the build. 0 findings**
![Inspector instance view after patching](docs/images/inspector-instance-after-patching.png)

**After: no instance has any findings**
![Inspector findings by virtual machine: none](docs/images/inspector-findings-after-patching.png)

</details>

<details>
<summary><strong>Incident response</strong></summary>

**The simulated beacon: one C2 lookup per minute**
![Beacon loop in the Session Manager session](docs/images/ir-1-beacon-loop.png)

**GuardDuty raises a High finding**
![GuardDuty summary](docs/images/ir-2-guardduty-summary.png)

**Both findings: the C2 test (count 12) and a real root-usage finding**
![GuardDuty findings list](docs/images/ir-3-guardduty-findings.png)

**Finding details: type, count, timing and the automatic malware scan**
![C2 finding details](docs/images/ir-4-finding-details.png)

**The affected instance, the DNS action, the domain and the threat list**
![C2 finding instance and action details](docs/images/ir-5-finding-instance-action.png)

**CloudTrail: the root calls were one short burst; the rest are AWS Config**
![CloudTrail ListUserPolicies events](docs/images/ir-6-cloudtrail-root-events.png)

**Detective: instance profile, no finding groups, associated findings**
![Detective instance profile](docs/images/ir-7-detective-instance.png)

**Detective: flow volume, with the patch download at build time and rejected inbound probes**
![Detective VPC flow volume](docs/images/ir-8-detective-flow-volume.png)

</details>

<details>
<summary><strong>Compliance reporting</strong></summary>

**NIST 800-53 report for the lab's resources, grouped by control family**
![NIST 800-53 report](docs/images/nist-report-lab.png)

**Before: Config.1 failing (Critical)**
![Security Hub Config.1 failed](docs/images/config1-failed.png)

**After: switched to the service-linked role, check passed**
![Security Hub Config.1 check passed](docs/images/config1-check-passed.png)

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

**Detective enabled for investigating GuardDuty findings**
![Amazon Detective summary](docs/images/detective-enabled.png)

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

- [x] Switch AWS Config to its service-linked role (Security Hub Config.1)
- [x] Security Hub NIST 800-53 compliance report script
- [x] Prioritize Inspector CVEs against the CISA Known Exploited Vulnerabilities catalog
- [x] Patch during the build; Inspector findings 658 → 0
- [x] Enable Amazon Detective
- [x] Test detection end to end: simulated C2 beaconing, triage, Detective investigation, incident report
- [ ] FIPS-enabled golden image with EC2 Image Builder (resolves the FIPS and partition findings)
- [ ] VPC endpoints for SSM and EC2, then remove the instance's public IP (POAM-001, POAM-025)
- [ ] Customer-managed KMS key for CloudTrail and CloudWatch Logs integration (POAM-004, POAM-005)
- [ ] Automate the post-reboot STIG scan

## Author

**Daron Ephraim**: Security+, CySA+, AWS Solutions Architect – Associate
