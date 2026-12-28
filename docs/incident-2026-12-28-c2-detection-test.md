# Incident report: GuardDuty C2 detection test

| | |
|---|---|
| **Date** | 2026-12-28 |
| **Analyst** | Daron Ephraim |
| **Findings** | `Backdoor:EC2/C&CActivity.B!DNS` (High), `Policy:IAMUser/RootCredentialUsage` (Low) |
| **Affected resource** | `i-0d6e712eba6b41066` (`lab-rhel9-stig`) |
| **Verdict** | Authorized detection test. No compromise. Second finding: benign, account-owner activity. |

## Summary

To test detection and response, the lab server was made to look like it had been infected with malware that "phones home" to a command-and-control (C2) server. From a Session Manager session, the server looked up AWS's GuardDuty test domain, `guarddutyc2activityb.com`, 12 times over about 13 minutes: once by hand, then in a one-minute beacon loop. No exploit or malware was used.

GuardDuty detected the first query within seconds and raised a High-severity finding. Triage in GuardDuty and investigation in Amazon Detective confirmed the activity was limited to one instance, with no outbound connection to a C2 address. Triage also turned up a second, real finding (root credential usage), which CloudTrail showed to be the account owner.

## Timeline (UTC)

| Time | Event |
|---|---|
| 17:33 | Instance launched by Terraform (SSO AdministratorAccess role) |
| 17:43 | Inspector's first scan reports the stock AMI's package CVEs (closed after the build's patching and reboot) |
| 19:04:03 | First DNS query for the test domain, by hand |
| 19:04:08 | GuardDuty first observes the query (5 seconds later) |
| 19:06:52 | Second query |
| 19:07:20 | GuardDuty finding created; malware scan of the instance's volume starts automatically |
| 19:07:56–19:16:56 | Beacon loop: 10 queries, one per minute |
| 19:14:56 | Last query GuardDuty records in this finding (count 12) |
| ~19:25 | Analyst begins triage |

## Finding 1: `Backdoor:EC2/C&CActivity.B!DNS` (High)

**Triage (GuardDuty)**

| Question | Evidence |
|---|---|
| What | An EC2 instance queried a domain on a known C2 list. Data source: DNS logs. |
| Which resource | `i-0d6e712eba6b41066`, tags `Project = aws-security-lab`, `ManagedBy = terraform`; role `lab-instance-role`; security group `lab-instance-sg` |
| Action | `DNS_REQUEST` over UDP for `guarddutyc2activityb.com`. Not blocked: GuardDuty detects, it doesn't block. |
| Volume | Count 12, matching the 2 manual queries plus the 10-query loop |
| Timing | First seen 19:04:08, last seen 19:14:56, matching the test timeline |
| Threat intelligence | Threat list: Amazon |
| Automatic response | GuardDuty started a malware scan of the instance's EBS volume |

**Investigation (Detective)**

- **Scope:** no finding groups. The activity was not linked to any other instance or account.
- **Network:** no outbound connection to a C2 address. The test domain doesn't resolve, so the server had nothing to connect to. In a real compromise, an outbound connection to the C2's IP would follow the DNS lookup.
- **Traffic baseline:** a large inbound spike at build time is the server downloading its patches (`dnf upgrade`), not data being sent to it by an attacker.
- **Inbound activity:** throughout the window, internet hosts probed the instance's public IP on ports such as 22 (SSH). Every connection was **rejected** by the security group, which has no inbound rules.

**Verdict:** true positive for the test activity. No compromise.

**If this had been real**, the response would be:
1. **Contain:** replace the instance's security group with one that allows no traffic, keeping the instance running for forensics.
2. **Preserve evidence:** snapshot the EBS volume and keep the GuardDuty, Detective and CloudTrail records.
3. **Investigate:** check the role's CloudTrail activity for credential misuse, and review the malware scan result.
4. **Recover:** replace the instance from Terraform, which rebuilds it patched and hardened, then rotate anything it could reach.
5. **Improve:** remove the public IP (POAM-001, POAM-025) so the server can't be reached from the internet at all.

## Finding 2: `Policy:IAMUser/RootCredentialUsage` (Low)

GuardDuty reported 333 calls to `ListUserPolicies` using the account's root credentials.

**Investigation (CloudTrail, Event history)**

- Of the `ListUserPolicies` events, most came from AWS Config's own service sessions (`ConfigResourceCompositionSession`, `AWSConfig-Describe`) recording IAM resources. That's expected.
- The root calls were one short burst: 2026-12-26, 17:46–17:53 UTC, six events.

| Field | Value | Meaning |
|---|---|---|
| `userIdentity.type` | `Root` | Root account |
| `sessionCredentialFromConsole` | `true` | Console sign-in, not access keys used from a script |
| `mfaAuthenticated` | `true` | MFA used at sign-in |
| `creationDate` | 17:43:06 UTC | Session started just before the calls |
| `userAgent` | Opera on Windows | The owner's browser |
| `sourceIPAddress` | Owner's mobile carrier range | Consistent with the owner's internet connection, which uses dynamic IPs |
| `requestParameters` | `userName: admin` | Reading the admin user's policies |

**Verdict:** benign. The account owner signed in as root, with MFA, to turn on IAM access to billing data, a task only the root user can do. No further action.

## Lessons learned

- **Detection works end to end:** GuardDuty saw the first query in 5 seconds and raised the finding within about 3 minutes.
- **Detection isn't prevention:** GuardDuty reported the queries but did not block them. Blocking known-bad domains would need Route 53 Resolver DNS Firewall.
- **Real alerts come first:** a genuine finding surfaced during an exercise and was triaged before the planned test.
- **A public IP draws constant scanning:** the security group stopped all of it, but removing the public IP would remove the exposure (POAM-001, POAM-025).

## Evidence

Screenshots, with the account number blacked out, are in `docs/images/`:

| File | Shows |
|---|---|
| `ir-1-beacon-loop.png` | The 10-query beacon loop, one per minute |
| `ir-2-guardduty-summary.png` | GuardDuty summary with one High finding |
| `ir-3-guardduty-findings.png` | Both findings, with counts 12 and 333 |
| `ir-4-finding-details.png` | C2 finding overview and the automatic malware scan |
| `ir-5-finding-instance-action.png` | Instance details, DNS action, domain and threat list |
| `ir-6-cloudtrail-root-events.png` | CloudTrail `ListUserPolicies` events, showing the root burst on 2026-12-26 |
| `ir-7-detective-instance.png` | Detective instance profile and associated findings |
| `ir-8-detective-flow-volume.png` | Detective flow volume: patch-download spike and rejected inbound probes |
