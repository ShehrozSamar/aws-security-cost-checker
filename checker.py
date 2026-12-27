#!/usr/bin/env python3
"""AWS security & cost checker.

Scans an AWS account for common security risks and wasted spend:
  - Unencrypted EBS volumes                (security)
  - Unattached EBS volumes                  (cost)
  - Unassociated Elastic IPs                (cost)
  - S3 buckets with public ACL grants       (security)
  - IAM users without MFA                   (security)
  - IAM access keys older than 90 days      (security)
  - Security groups open to the world on
    SSH (22) or RDP (3389)                  (security)

Usage:
  python checker.py --demo                 # sample data, no AWS account needed
  python checker.py --region eu-west-1     # live scan (uses your AWS credentials)
  python checker.py --demo --json          # machine-readable output
  python checker.py --demo --fail-on high  # exit 1 if a HIGH+ finding exists (CI gate)

Live mode only ever calls read-only Describe/List APIs. Credentials are taken
from the standard boto3 chain (env vars, ~/.aws/credentials, IAM role) and are
never printed or stored.
"""

from __future__ import annotations

import argparse
import json
import sys
from dataclasses import asdict, dataclass

SEVERITY_ORDER = {"low": 1, "medium": 2, "high": 3, "critical": 4}
SENSITIVE_PORTS = {22: "SSH", 3389: "RDP"}
MAX_KEY_AGE_DAYS = 90


@dataclass
class Finding:
    severity: str  # low | medium | high | critical
    category: str  # security | cost
    resource: str
    message: str


# --------------------------------------------------------------------------
# Pure checks: each takes plain dicts so they are unit-testable without AWS.
# --------------------------------------------------------------------------

def check_ebs_volumes(volumes: list[dict]) -> list[Finding]:
    findings = []
    for vol in volumes:
        vid = vol.get("VolumeId", "unknown")
        if not vol.get("Encrypted", False):
            findings.append(Finding(
                "high", "security", vid,
                "EBS volume is not encrypted at rest."))
        if vol.get("State") == "available":
            findings.append(Finding(
                "medium", "cost", vid,
                f"EBS volume ({vol.get('Size', '?')} GiB) is unattached "
                "but still billed. Snapshot it if needed, then delete."))
    return findings


def check_elastic_ips(addresses: list[dict]) -> list[Finding]:
    return [
        Finding("low", "cost", addr.get("PublicIp", "unknown"),
                "Elastic IP is not associated with any resource "
                "but is still billed hourly.")
        for addr in addresses
        if not addr.get("AssociationId")
    ]


def check_s3_buckets(buckets: list[dict]) -> list[Finding]:
    findings = []
    for bucket in buckets:
        for grant in bucket.get("Grants", []):
            uri = grant.get("Grantee", {}).get("URI", "")
            if uri.endswith(("AllUsers", "AuthenticatedUsers")):
                findings.append(Finding(
                    "critical", "security", bucket.get("Name", "unknown"),
                    "S3 bucket ACL grants public access "
                    f"({grant.get('Permission', 'READ')}). "
                    "Enable S3 Block Public Access."))
                break
    return findings


def check_iam_users(users: list[dict]) -> list[Finding]:
    findings = []
    for user in users:
        name = user.get("UserName", "unknown")
        if not user.get("MfaDevices"):
            findings.append(Finding(
                "high", "security", name,
                "IAM user has no MFA device enabled."))
        for key in user.get("AccessKeys", []):
            age = key.get("AgeDays", 0)
            if key.get("Status") == "Active" and age > MAX_KEY_AGE_DAYS:
                findings.append(Finding(
                    "medium", "security", name,
                    f"Access key {key.get('AccessKeyId', '')} is {age} days "
                    f"old (limit {MAX_KEY_AGE_DAYS}). Rotate it."))
    return findings


def check_security_groups(groups: list[dict]) -> list[Finding]:
    findings = []
    for group in groups:
        gid = group.get("GroupId", "unknown")
        for rule in group.get("IpPermissions", []):
            from_port, to_port = rule.get("FromPort"), rule.get("ToPort")
            if from_port is None:
                continue
            world_open = any(
                r.get("CidrIp") == "0.0.0.0/0" for r in rule.get("IpRanges", []))
            if not world_open:
                continue
            for port, label in SENSITIVE_PORTS.items():
                if from_port <= port <= (to_port if to_port is not None else from_port):
                    findings.append(Finding(
                        "critical", "security", gid,
                        f"Security group allows {label} (port {port}) "
                        "from 0.0.0.0/0. Restrict it to known IPs."))
    return findings


def run_checks(data: dict) -> list[Finding]:
    findings: list[Finding] = []
    findings += check_ebs_volumes(data.get("volumes", []))
    findings += check_elastic_ips(data.get("addresses", []))
    findings += check_s3_buckets(data.get("buckets", []))
    findings += check_iam_users(data.get("users", []))
    findings += check_security_groups(data.get("security_groups", []))
    return sorted(findings, key=lambda f: -SEVERITY_ORDER[f.severity])


# --------------------------------------------------------------------------
# Data sources
# --------------------------------------------------------------------------

def demo_data() -> dict:
    """Sample account snapshot so anyone can try the tool without AWS."""
    return {
        "volumes": [
            {"VolumeId": "vol-0a1b2c3d", "Encrypted": False,
             "State": "in-use", "Size": 50},
            {"VolumeId": "vol-0e4f5a6b", "Encrypted": True,
             "State": "available", "Size": 200},
            {"VolumeId": "vol-0c7d8e9f", "Encrypted": True,
             "State": "in-use", "Size": 30},
        ],
        "addresses": [
            {"PublicIp": "203.0.113.10"},
            {"PublicIp": "203.0.113.11", "AssociationId": "eipassoc-123"},
        ],
        "buckets": [
            {"Name": "company-public-assets", "Grants": [
                {"Grantee": {"URI": "http://acs.amazonaws.com/groups/global/AllUsers"},
                 "Permission": "READ"}]},
            {"Name": "company-private-backups", "Grants": []},
        ],
        "users": [
            {"UserName": "deploy-bot", "MfaDevices": [],
             "AccessKeys": [{"AccessKeyId": "AKIAEXAMPLE123",
                             "Status": "Active", "AgeDays": 214}]},
            {"UserName": "sara.admin", "MfaDevices": [{"SerialNumber": "mfa-1"}],
             "AccessKeys": []},
        ],
        "security_groups": [
            {"GroupId": "sg-0123abcd", "IpPermissions": [
                {"FromPort": 22, "ToPort": 22,
                 "IpRanges": [{"CidrIp": "0.0.0.0/0"}]},
                {"FromPort": 443, "ToPort": 443,
                 "IpRanges": [{"CidrIp": "0.0.0.0/0"}]},
            ]},
        ],
    }


def live_data(region: str) -> dict:
    """Collect a read-only snapshot with boto3 (imported lazily)."""
    import datetime

    import boto3

    ec2 = boto3.client("ec2", region_name=region)
    s3 = boto3.client("s3", region_name=region)
    iam = boto3.client("iam")

    buckets = []
    for bucket in s3.list_buckets().get("Buckets", []):
        try:
            acl = s3.get_bucket_acl(Bucket=bucket["Name"])
            buckets.append({"Name": bucket["Name"], "Grants": acl.get("Grants", [])})
        except Exception:  # noqa: BLE001 - one bad bucket must not kill the scan
            buckets.append({"Name": bucket["Name"], "Grants": []})

    users = []
    now = datetime.datetime.now(datetime.UTC)
    for user in iam.list_users().get("Users", []):
        keys = []
        for key in iam.list_access_keys(UserName=user["UserName"]).get("AccessKeyMetadata", []):
            keys.append({
                "AccessKeyId": key["AccessKeyId"],
                "Status": key["Status"],
                "AgeDays": (now - key["CreateDate"]).days,
            })
        users.append({
            "UserName": user["UserName"],
            "MfaDevices": iam.list_mfa_devices(UserName=user["UserName"]).get("MFADevices", []),
            "AccessKeys": keys,
        })

    return {
        "volumes": ec2.describe_volumes().get("Volumes", []),
        "addresses": ec2.describe_addresses().get("Addresses", []),
        "buckets": buckets,
        "users": users,
        "security_groups": ec2.describe_security_groups().get("SecurityGroups", []),
    }


# --------------------------------------------------------------------------
# Reporting / CLI
# --------------------------------------------------------------------------

def format_text(findings: list[Finding]) -> str:
    if not findings:
        return "No findings. Account looks clean for the checks performed."
    lines = [f"{len(findings)} finding(s):", ""]
    for f in findings:
        lines.append(f"[{f.severity.upper():8}] [{f.category:8}] "
                     f"{f.resource}: {f.message}")
    counts = {sev: sum(1 for f in findings if f.severity == sev)
              for sev in SEVERITY_ORDER}
    lines += ["", "Summary: " + ", ".join(
        f"{sev}={counts[sev]}" for sev in ("critical", "high", "medium", "low"))]
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--demo", action="store_true",
                        help="run against built-in sample data (no AWS needed)")
    parser.add_argument("--region", default="us-east-1",
                        help="AWS region for live mode (default: us-east-1)")
    parser.add_argument("--json", action="store_true",
                        help="print findings as JSON")
    parser.add_argument("--fail-on", choices=list(SEVERITY_ORDER), default=None,
                        help="exit 1 if any finding is at least this severe")
    args = parser.parse_args(argv)

    data = demo_data() if args.demo else live_data(args.region)
    findings = run_checks(data)

    if args.json:
        print(json.dumps([asdict(f) for f in findings], indent=2))
    else:
        print(format_text(findings))

    if args.fail_on and any(
            SEVERITY_ORDER[f.severity] >= SEVERITY_ORDER[args.fail_on]
            for f in findings):
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
