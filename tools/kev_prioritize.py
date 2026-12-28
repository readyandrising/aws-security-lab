"""
kev_prioritize.py

Answers: "Of all the vulnerabilities Inspector found, which do I patch FIRST?"

It pulls Amazon Inspector's package vulnerability findings, checks each CVE
against CISA's Known Exploited Vulnerabilities (KEV) catalog, and ranks them:

  Tier 1  In KEV and known to be used in ransomware campaigns
  Tier 2  In KEV: attackers are exploiting it in the wild right now
  Tier 3  Public exploit available, Critical or High severity
  Tier 4  Everything else, by Inspector score

Writes to the reports/ folder:
  kev-priority-<date>.csv   one row per finding, in patch order (opens in Excel)
  kev-summary-<date>.md     the ranking, with KEV matches and due dates first

NIST 800-53 RA-5 (vulnerability scanning) and SI-2 (flaw remediation):
prioritize by real-world exploitation, not just severity scores.

Usage, from the project root:
  python tools/kev_prioritize.py --profile lab --project aws-security-lab
"""

import argparse
import csv
import datetime
import json
import pathlib
import urllib.request

import boto3

# CISA's official KEV feed (also mirrored at github.com/cisagov/kev-data).
KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"

TIER_NAMES = {
    1: "KEV + ransomware",
    2: "KEV",
    3: "Exploit available",
    4: "Standard",
}


def load_kev():
    """Download the KEV catalog and return it as {CVE ID: catalog entry}."""
    request = urllib.request.Request(KEV_URL, headers={"User-Agent": "aws-security-lab"})
    with urllib.request.urlopen(request, timeout=30) as response:
        catalog = json.load(response)
    # Turn the list into a lookup table keyed by CVE, so checking is instant.
    return {entry["cveID"]: entry for entry in catalog["vulnerabilities"]}, catalog.get("catalogVersion", "")


def get_inspector_findings(inspector, project=None):
    """Return every active package vulnerability Inspector has found."""
    criteria = {
        "findingStatus": [{"comparison": "EQUALS", "value": "ACTIVE"}],
        "findingType": [{"comparison": "EQUALS", "value": "PACKAGE_VULNERABILITY"}],
    }
    # Optional: only resources tagged Project = <name> (the lab's default_tags).
    if project:
        criteria["resourceTags"] = [{"comparison": "EQUALS", "key": "Project", "value": project}]

    findings = []
    for page in inspector.get_paginator("list_findings").paginate(filterCriteria=criteria):
        findings.extend(page["findings"])
    return findings


def to_row(finding, kev):
    """Pull out what matters from one finding and decide its tier."""
    details = finding.get("packageVulnerabilityDetails", {})
    cve = details.get("vulnerabilityId", "")
    packages = details.get("vulnerablePackages", [{}])
    package = packages[0] if packages else {}
    severity = finding.get("severity", "")
    exploit = finding.get("exploitAvailable", "")

    kev_entry = kev.get(cve)
    if kev_entry and kev_entry.get("knownRansomwareCampaignUse") == "Known":
        tier = 1
    elif kev_entry:
        tier = 2
    elif exploit == "YES" and severity in ("CRITICAL", "HIGH"):
        tier = 3
    else:
        tier = 4

    return {
        "tier": tier,
        "priority": TIER_NAMES[tier],
        "cve": cve,
        "severity": severity,
        "inspector_score": finding.get("inspectorScore", ""),
        "epss": finding.get("epss", {}).get("score", ""),
        "exploit_available": exploit,
        "in_kev": "YES" if kev_entry else "NO",
        "kev_due_date": kev_entry.get("dueDate", "") if kev_entry else "",
        "kev_ransomware": kev_entry.get("knownRansomwareCampaignUse", "") if kev_entry else "",
        "package": package.get("name", ""),
        "installed_version": package.get("version", ""),
        "fixed_version": package.get("fixedInVersion", ""),
        "fix_available": finding.get("fixAvailable", ""),
        "resource_id": finding["resources"][0]["id"],
        "title": finding.get("title", ""),
    }


def sort_key(row):
    """Lowest tier first; within a tier, highest Inspector score first."""
    score = row["inspector_score"] if isinstance(row["inspector_score"], (int, float)) else 0
    return (row["tier"], -score, row["cve"])


def write_csv(rows, path):
    with open(path, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=list(rows[0].keys()) if rows else ["cve"])
        writer.writeheader()
        writer.writerows(rows)


def write_summary(rows, path, kev_version, project=None):
    """Markdown summary. Lists CVEs and packages only: no account numbers or ARNs."""
    scope = f"resources tagged `Project = {project}`" if project else "all resources in the account"
    tier_counts = {tier: sum(1 for r in rows if r["tier"] == tier) for tier in TIER_NAMES}

    lines = [
        "# Inspector findings prioritized by CISA KEV",
        "",
        f"Generated {datetime.date.today().isoformat()} for {scope}. "
        f"KEV catalog version {kev_version}.",
        "",
        f"**{len(rows)} active package vulnerabilities**, "
        f"**{tier_counts[1] + tier_counts[2]} in CISA's KEV catalog**.",
        "",
        "| Tier | Meaning | Findings |",
        "|---|---|---|",
    ]
    for tier, name in TIER_NAMES.items():
        lines.append(f"| {tier} | {name} | {tier_counts[tier]} |")

    kev_rows = [r for r in rows if r["in_kev"] == "YES"]
    lines += ["", "## Known exploited (patch first)", ""]
    if kev_rows:
        lines += [
            "| CVE | Package | Installed | Fixed in | Severity | KEV due date | Ransomware |",
            "|---|---|---|---|---|---|---|",
        ]
        for r in kev_rows:
            lines.append(f"| {r['cve']} | {r['package']} | {r['installed_version']} | "
                         f"{r['fixed_version']} | {r['severity']} | {r['kev_due_date']} | "
                         f"{r['kev_ransomware']} |")
    else:
        lines.append("None of the findings are in the KEV catalog.")

    lines += [
        "",
        "## Top 15 in patch order",
        "",
        "| # | Priority | CVE | Package | Fixed in | Severity | Inspector score | EPSS |",
        "|---|---|---|---|---|---|---|---|",
    ]
    for i, r in enumerate(rows[:15], start=1):
        lines.append(f"| {i} | {r['priority']} | {r['cve']} | {r['package']} | "
                     f"{r['fixed_version']} | {r['severity']} | {r['inspector_score']} | {r['epss']} |")

    path.write_text("\n".join(lines) + "\n", encoding="utf-8")


def main():
    parser = argparse.ArgumentParser(description="Rank Inspector findings using CISA's KEV catalog.")
    parser.add_argument("--profile", default="lab", help="AWS CLI profile to use")
    parser.add_argument("--region", default="us-east-1", help="AWS region Inspector runs in")
    parser.add_argument("--project", help="Only resources tagged Project=<value>; leave out for the whole account")
    args = parser.parse_args()

    kev, kev_version = load_kev()
    print(f"Loaded {len(kev)} CVEs from CISA KEV (version {kev_version})")

    session = boto3.Session(profile_name=args.profile, region_name=args.region)
    inspector = session.client("inspector2")

    rows = sorted((to_row(f, kev) for f in get_inspector_findings(inspector, args.project)), key=sort_key)

    out_dir = pathlib.Path("reports")
    out_dir.mkdir(exist_ok=True)
    stamp = datetime.date.today().isoformat()
    if args.project:
        stamp = f"{args.project}-{stamp}"
    csv_path = out_dir / f"kev-priority-{stamp}.csv"
    md_path = out_dir / f"kev-summary-{stamp}.md"

    write_csv(rows, csv_path)
    write_summary(rows, md_path, kev_version, args.project)

    in_kev = sum(1 for r in rows if r["in_kev"] == "YES")
    print(f"{len(rows)} findings, {in_kev} in KEV, written to {csv_path}")
    print(f"Summary written to {md_path}")


if __name__ == "__main__":
    main()