# AWS Security & Cost Checker

[![CI](https://github.com/ShehrozSamar/aws-security-cost-checker/actions/workflows/ci.yml/badge.svg)](https://github.com/ShehrozSamar/aws-security-cost-checker/actions/workflows/ci.yml)
![Python](https://img.shields.io/badge/python-3.11%20%7C%203.12-blue)
![License](https://img.shields.io/badge/license-MIT-green)

A small, read-only Python tool that scans an AWS account for the security
risks and wasted spend that show up again and again in real accounts —
public S3 buckets, SSH open to the world, IAM users without MFA, unencrypted
volumes, and resources that are billed but attached to nothing.

Built by [Shehroz Samar](https://github.com/ShehrozSamar), Linux System
Administrator working with AWS, DevOps and Kubernetes.

## What it checks

| Check | Category | Severity |
|---|---|---|
| S3 bucket ACL grants public access | security | critical |
| Security group allows SSH (22) / RDP (3389) from `0.0.0.0/0` | security | critical |
| EBS volume not encrypted at rest | security | high |
| IAM user without an MFA device | security | high |
| IAM access key older than 90 days | security | medium |
| Unattached EBS volume (still billed) | cost | medium |
| Unassociated Elastic IP (still billed) | cost | low |

## How it works

```
                ┌─────────────────────────────┐
  --demo ──────▶│  built-in sample snapshot   │──┐
                └─────────────────────────────┘  │
                ┌─────────────────────────────┐  │   ┌──────────────────┐
  live mode ───▶│ boto3 read-only Describe /  │──┼──▶│  pure check      │
                │ List calls (EC2, S3, IAM)   │  │   │  functions       │
                └─────────────────────────────┘  │   └────────┬─────────┘
                                                 │            │
                                                 │   ┌────────▼─────────┐
                                                 └──▶│ sorted findings  │
                                                     │ text / JSON /    │
                                                     │ --fail-on gate   │
                                                     └──────────────────┘
```

The checks are pure functions over plain dicts, so they are fully unit-tested
without an AWS account (16 tests). Live mode only collects the snapshot with
read-only APIs and hands it to the same functions.

## Quick start

No AWS account needed — try the demo first:

```bash
git clone https://github.com/ShehrozSamar/aws-security-cost-checker.git
cd aws-security-cost-checker
python3 checker.py --demo
```

Output:

```
7 finding(s):

[CRITICAL] [security] company-public-assets: S3 bucket ACL grants public access (READ). Enable S3 Block Public Access.
[CRITICAL] [security] sg-0123abcd: Security group allows SSH (port 22) from 0.0.0.0/0. Restrict it to known IPs.
[HIGH    ] [security] vol-0a1b2c3d: EBS volume is not encrypted at rest.
[HIGH    ] [security] deploy-bot: IAM user has no MFA device enabled.
[MEDIUM  ] [cost    ] vol-0e4f5a6b: EBS volume (200 GiB) is unattached but still billed. Snapshot it if needed, then delete.
[MEDIUM  ] [security] deploy-bot: Access key AKIAEXAMPLE123 is 214 days old (limit 90). Rotate it.
[LOW     ] [cost    ] 203.0.113.10: Elastic IP is not associated with any resource but is still billed hourly.

Summary: critical=2, high=2, medium=2, low=1
```

## Live scan

```bash
pip install -r requirements.txt
python3 checker.py --region eu-west-1
```

Credentials come from the standard boto3 chain (environment variables,
`~/.aws/credentials`, or an IAM role). The tool never prints or stores them,
and only calls read-only `Describe*` / `List*` / `GetBucketAcl` APIs.
A read-only IAM policy such as AWS managed `SecurityAudit` is enough.

## Use it as a CI gate

Fail a pipeline when serious findings appear:

```bash
python3 checker.py --region eu-west-1 --fail-on high   # exit 1 on HIGH+
python3 checker.py --demo --json                       # machine-readable
```

## Development

```bash
pip install pytest ruff boto3
pytest -q
ruff check checker.py tests/
```

CI (GitHub Actions) runs lint, the test suite on Python 3.11 and 3.12, and
the demo scan on every push and pull request.

## Roadmap

- CloudTrail / root-account checks
- Unused snapshots and idle load balancers (cost)
- Multi-region scan in one run
- HTML report

## License

MIT
