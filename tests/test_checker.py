"""Unit tests for checker.py — pure functions, no AWS account needed."""

import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import checker


def severities(findings):
    return [f.severity for f in findings]


# --- EBS volumes -----------------------------------------------------------

def test_unencrypted_volume_is_high():
    findings = checker.check_ebs_volumes(
        [{"VolumeId": "vol-1", "Encrypted": False, "State": "in-use", "Size": 10}])
    assert severities(findings) == ["high"]


def test_unattached_volume_is_cost_finding():
    findings = checker.check_ebs_volumes(
        [{"VolumeId": "vol-2", "Encrypted": True, "State": "available", "Size": 10}])
    assert len(findings) == 1
    assert findings[0].category == "cost"


def test_healthy_volume_has_no_findings():
    assert checker.check_ebs_volumes(
        [{"VolumeId": "vol-3", "Encrypted": True, "State": "in-use", "Size": 10}]) == []


# --- Elastic IPs -----------------------------------------------------------

def test_unassociated_eip_flagged_associated_not():
    findings = checker.check_elastic_ips([
        {"PublicIp": "203.0.113.1"},
        {"PublicIp": "203.0.113.2", "AssociationId": "eipassoc-1"},
    ])
    assert [f.resource for f in findings] == ["203.0.113.1"]


# --- S3 --------------------------------------------------------------------

def test_public_bucket_is_critical():
    findings = checker.check_s3_buckets([{"Name": "b", "Grants": [
        {"Grantee": {"URI": "http://acs.amazonaws.com/groups/global/AllUsers"},
         "Permission": "READ"}]}])
    assert severities(findings) == ["critical"]


def test_private_bucket_is_clean():
    assert checker.check_s3_buckets([{"Name": "b", "Grants": []}]) == []


# --- IAM -------------------------------------------------------------------

def test_user_without_mfa_and_old_key():
    findings = checker.check_iam_users([{
        "UserName": "bot", "MfaDevices": [],
        "AccessKeys": [{"AccessKeyId": "AKIA1", "Status": "Active", "AgeDays": 200}],
    }])
    assert sorted(severities(findings)) == ["high", "medium"]


def test_user_with_mfa_and_fresh_key_is_clean():
    assert checker.check_iam_users([{
        "UserName": "sara", "MfaDevices": [{"SerialNumber": "m"}],
        "AccessKeys": [{"AccessKeyId": "AKIA2", "Status": "Active", "AgeDays": 10}],
    }]) == []


def test_inactive_old_key_ignored():
    assert checker.check_iam_users([{
        "UserName": "old", "MfaDevices": [{"SerialNumber": "m"}],
        "AccessKeys": [{"AccessKeyId": "AKIA3", "Status": "Inactive", "AgeDays": 500}],
    }]) == []


# --- Security groups -------------------------------------------------------

def test_world_open_ssh_is_critical():
    findings = checker.check_security_groups([{"GroupId": "sg-1", "IpPermissions": [
        {"FromPort": 22, "ToPort": 22, "IpRanges": [{"CidrIp": "0.0.0.0/0"}]}]}])
    assert severities(findings) == ["critical"]


def test_world_open_https_is_fine():
    assert checker.check_security_groups([{"GroupId": "sg-2", "IpPermissions": [
        {"FromPort": 443, "ToPort": 443, "IpRanges": [{"CidrIp": "0.0.0.0/0"}]}]}]) == []


def test_restricted_ssh_is_fine():
    assert checker.check_security_groups([{"GroupId": "sg-3", "IpPermissions": [
        {"FromPort": 22, "ToPort": 22, "IpRanges": [{"CidrIp": "10.0.0.0/8"}]}]}]) == []


def test_wide_port_range_covering_rdp_flagged():
    findings = checker.check_security_groups([{"GroupId": "sg-4", "IpPermissions": [
        {"FromPort": 3000, "ToPort": 4000, "IpRanges": [{"CidrIp": "0.0.0.0/0"}]}]}])
    assert len(findings) == 1
    assert "RDP" in findings[0].message


# --- Whole run / CLI -------------------------------------------------------

def test_demo_data_produces_sorted_findings():
    findings = checker.run_checks(checker.demo_data())
    assert len(findings) == 7
    ranks = [checker.SEVERITY_ORDER[f.severity] for f in findings]
    assert ranks == sorted(ranks, reverse=True)


def test_empty_account_is_clean():
    assert checker.run_checks({}) == []
    assert "clean" in checker.format_text([])


def test_cli_demo_json_and_fail_on(capsys):
    assert checker.main(["--demo", "--json"]) == 0
    parsed = json.loads(capsys.readouterr().out)
    assert len(parsed) == 7
    assert checker.main(["--demo", "--fail-on", "critical"]) == 1
