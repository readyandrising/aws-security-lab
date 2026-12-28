"""
securityhub_nist_report.py

Asks Security Hub: "Which of my NIST SP 800-53 Rev. 5 checks are failing?"
and writes the answer to two files in the reports/ folder:

  nist-findings-<date>.csv   one row per failing finding (opens in Excel)
  nist-summary-<date>.md     failures grouped by NIST control family

NIST 800-53 CA-7 (continuous monitoring): one command produces the evidence
an assessor or ISSE would ask for, instead of clicking through the console.

Usage, from the project root:
  python tools/securityhub_nist_report.py --profile lab --region us-east-1
"""

import argparse
import collections
import csv
import datetime
import pathlib

import boto3

# The NIST 800-53 Rev. 5 standard, as Security Hub names it.
NIST_STANDARD = "standards/nist-800-53/v/5.0.0"

# Security Hub tags each finding with the NIST controls it supports,
# written like "NIST.800-53.r5 AC-2(1)". This is the part before the control.
NIST_PREFIX = "NIST.800-53.r5 "

# Sort order for severities: worst first.
SEVERITY_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFORMATIONAL": 4}

# NIST 800-53 control families, so the summary shows names, not just letters.
FAMILIES = {
    "AC": "Access Control", "AT": "Awareness and Training", "AU": "Audit and Accountability",
    "CA": "Assessment, Authorization and Monitoring", "CM": "Configuration Management",
    "CP": "Contingency Planning", "IA": "Identification and Authentication",
    "IR": "Incident Response", "MA": "Maintenance", "MP": "Media Protection",
    "PE": "Physical and Environmental Protection", "PL": "Planning", "PM": "Program Management",
    "PS": "Personnel Security", "PT": "PII Processing and Transparency", "RA": "Risk Assessment",
    "SA": "System and Services Acquisition", "SC": "System and Communications Protection",
    "SI": "System and Information Integrity", "SR": "Supply Chain Risk Management",
}


def get_failed_findings(securityhub, project=None):
    """Return every active, failing finding from the NIST 800-53 standard."""
    filters = {
        # Only findings from the NIST 800-53 standard.
        "ComplianceAssociatedStandardsId": [{"Value": NIST_STANDARD, "Comparison": "EQUALS"}],
        # Only checks that failed.
        "ComplianceStatus": [{"Value": "FAILED", "Comparison": "EQUALS"}],
        # Only current findings, not ones for resources that no longer exist.
        "RecordState": [{"Value": "ACTIVE", "Comparison": "EQUALS"}],
        # Skip findings someone has deliberately suppressed.
        "WorkflowStatus": [{"Value": "SUPPRESSED", "Comparison": "NOT_EQUALS"}],
    }

    # Security Hub returns at most 100 findings per request. The paginator
    # keeps asking for the next page until there are none left.
    findings = []
    paginator = securityhub.get_paginator("get_findings")
    
    # Optional: only resources Terraform built for one project. Every lab
    # resource carries the tag Project = <name> from the provider's default_tags.
    if project:
        filters["ResourceTags"] = [{"Key": "Project", "Value": project, "Comparison": "EQUALS"}]

    for page in paginator.paginate(Filters=filters, PaginationConfig={"PageSize": 100}):
        findings.extend(page["Findings"])
    return findings


def to_row(finding):
    """Pull the fields we care about out of one finding."""
    compliance = finding.get("Compliance", {})

    # Keep only the NIST tags, and drop the prefix: "NIST.800-53.r5 AC-2" -> "AC-2".
    nist_controls = sorted(
        req[len(NIST_PREFIX):]
        for req in compliance.get("RelatedRequirements", [])
        if req.startswith(NIST_PREFIX)
    )

    return {
        "control_id": compliance.get("SecurityControlId", ""),
        "title": finding.get("Title", ""),
        "severity": finding.get("Severity", {}).get("Label", ""),
        "nist_controls": "; ".join(nist_controls),
        "resource_type": finding["Resources"][0]["Type"],
        "resource_id": finding["Resources"][0]["Id"],
        "remediation_url": finding.get("Remediation", {}).get("Recommendation", {}).get("Url", ""),
        "first_seen": finding.get("FirstObservedAt", ""),
    }


def write_csv(rows, path):
    """One row per finding. Contains resource IDs, so it stays out of Git."""
    with open(path, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=list(rows[0].keys()) if rows else ["control_id"])
        writer.writeheader()
        writer.writerows(rows)

def write_summary(rows, path, region, project=None):
    """A Markdown summary grouped by NIST family. No resource IDs or account numbers."""
    # One entry per Security Hub control, even if it failed on several resources.
    controls = {}
    for row in rows:
        entry = controls.setdefault(row["control_id"], {**row, "count": 0})
        entry["count"] += 1

    # For each NIST family, which Security Hub controls touch it.
    family_controls = collections.defaultdict(set)
    for control_id, entry in controls.items():
        for nist in entry["nist_controls"].split("; "):
            if nist:
                family_controls[nist.split("-")[0]].add(control_id)

    severity_counts = collections.Counter(entry["severity"] for entry in controls.values())

    lines = [
        "# Security Hub: NIST SP 800-53 Rev. 5 failing controls",
        "",
        f"Generated {datetime.date.today().isoformat()} for region `{region}`, "
        + (f"resources tagged `Project = {project}`." if project else "all resources in the account."),
        "",
        f"**{len(controls)} failing controls** across **{len(rows)} findings**. "
        + ", ".join(f"{sev.title()}: {severity_counts[sev]}"
                    for sev in SEVERITY_ORDER if severity_counts[sev]),
        "",
        "## By control family",
        "",
        "| Family | Name | Failing Security Hub controls |",
        "|---|---|---|",
    ]
    for family in sorted(family_controls):
        lines.append(f"| {family} | {FAMILIES.get(family, '')} | "
                     f"{', '.join(sorted(family_controls[family]))} |")

    lines += [
        "",
        "## Failing controls, worst first",
        "",
        "| Control | Severity | Findings | NIST 800-53 | Title |",
        "|---|---|---|---|---|",
    ]
    for entry in sorted(controls.values(),
                        key=lambda e: (SEVERITY_ORDER.get(e["severity"], 9), e["control_id"])):
        lines.append(f"| {entry['control_id']} | {entry['severity']} | {entry['count']} | "
                     f"{entry['nist_controls'].replace('; ', ', ')} | {entry['title']} |")

    path.write_text("\n".join(lines) + "\n", encoding="utf-8")


def main():
    parser = argparse.ArgumentParser(description="Report failing NIST 800-53 controls from Security Hub.")
    parser.add_argument("--profile", default="lab", help="AWS CLI profile to use")
    parser.add_argument("--region", default="us-east-1", help="AWS region Security Hub runs in")
    parser.add_argument("--project", help="Only resources tagged Project=<value>; leave out for the whole account")
    args = parser.parse_args()

    # Use the same SSO profile as the AWS CLI. No access keys in this script.
    session = boto3.Session(profile_name=args.profile, region_name=args.region)
    securityhub = session.client("securityhub")

    rows = [to_row(f) for f in get_failed_findings(securityhub, args.project)]

    out_dir = pathlib.Path("reports")
    out_dir.mkdir(exist_ok=True)
    stamp = datetime.date.today().isoformat()
    if args.project:
        stamp = f"{args.project}-{stamp}"  # keep lab and whole-account reports apart
    csv_path = out_dir / f"nist-findings-{stamp}.csv"
    md_path = out_dir / f"nist-summary-{stamp}.md"

    write_csv(rows, csv_path)
    write_summary(rows, md_path, args.region, project=args.project)

    print(f"{len(rows)} failing findings written to {csv_path}")
    print(f"Summary written to {md_path}")


if __name__ == "__main__":
    main()