from .base_rule import Rule, Severity


def _strip(s: str) -> str:
    return s.strip('"') if isinstance(s, str) else s


def _resources(config: dict, kind: str) -> list[tuple[str, dict]]:
    return [
        (_strip(name), attrs)
        for block in config.get("resource", [])
        for res_type, instances in block.items()
        if _strip(res_type) == kind
        for name, attrs in instances.items()
        if name != "__is_block__"
    ]


def _val(v) -> str:
    return v.strip('"') if isinstance(v, str) else v


def check_s3_public_acl(config: dict) -> str | None:
    hits = []
    for name, attrs in _resources(config, "aws_s3_bucket"):
        acl = _val(attrs.get("acl", ""))
        if acl in ("public-read", "public-read-write", "authenticated-read"):
            hits.append(name)
    return f"Public ACL on S3 buckets: {', '.join(hits)}" if hits else None


def check_s3_versioning(config: dict) -> str | None:
    hits = []
    for name, attrs in _resources(config, "aws_s3_bucket"):
        versioning = attrs.get("versioning", [{}])
        enabled = versioning[0].get("enabled", False) if versioning else False
        if not enabled:
            hits.append(name)
    return f"Versioning disabled on S3 buckets: {', '.join(hits)}" if hits else None


def check_sg_open_ingress(config: dict) -> str | None:
    hits = []
    for name, attrs in _resources(config, "aws_security_group"):
        for rule in attrs.get("ingress", []):
            cidrs = [_val(c) for c in rule.get("cidr_blocks", [])]
            ipv6 = [_val(c) for c in rule.get("ipv6_cidr_blocks", [])]
            if "0.0.0.0/0" in cidrs or "::/0" in ipv6:
                hits.append(name)
                break
    return f"Security groups open to 0.0.0.0/0: {', '.join(hits)}" if hits else None


def check_sg_open_egress(config: dict) -> str | None:
    hits = []
    for name, attrs in _resources(config, "aws_security_group"):
        for rule in attrs.get("egress", []):
            cidrs = [_val(c) for c in rule.get("cidr_blocks", [])]
            if "0.0.0.0/0" in cidrs:
                hits.append(name)
                break
    return f"Security groups with unrestricted egress: {', '.join(hits)}" if hits else None


def check_rds_public(config: dict) -> str | None:
    hits = [name for name, attrs in _resources(config, "aws_db_instance")
            if attrs.get("publicly_accessible", False)]
    return f"RDS instances publicly accessible: {', '.join(hits)}" if hits else None


def check_rds_encryption(config: dict) -> str | None:
    hits = [name for name, attrs in _resources(config, "aws_db_instance")
            if not attrs.get("storage_encrypted", False)]
    return f"RDS instances without storage encryption: {', '.join(hits)}" if hits else None


def check_ec2_imdsv2(config: dict) -> str | None:
    hits = []
    for name, attrs in _resources(config, "aws_instance"):
        meta = attrs.get("metadata_options", [{}])
        token_required = _val(meta[0].get("http_tokens", "optional")) if meta else "optional"
        if token_required != "required":
            hits.append(name)
    return f"EC2 instances without IMDSv2 enforced: {', '.join(hits)}" if hits else None


def check_iam_admin_policy(config: dict) -> str | None:
    hits = [name for name, attrs in _resources(config, "aws_iam_policy")
            if '"*"' in str(attrs.get("policy", "")) and "Action" in str(attrs.get("policy", ""))]
    return f"IAM policies with wildcard admin actions: {', '.join(hits)}" if hits else None


def check_cloudtrail_enabled(config: dict) -> str | None:
    if not _resources(config, "aws_cloudtrail"):
        return "No CloudTrail resource defined — audit logging missing"
    return None


def check_vpc_flow_logs(config: dict) -> str | None:
    flow_logs = _resources(config, "aws_flow_log")
    vpcs = _resources(config, "aws_vpc")
    if vpcs and not flow_logs:
        return f"{len(vpcs)} VPC(s) defined without flow logs"
    return None


CIS_TERRAFORM_RULES = [
    Rule(
        rule_id="CIS-TF-2.1",
        title="S3 bucket not publicly accessible",
        severity=Severity.HIGH,
        framework="cis",
        control_id="CIS AWS 2.1.1",
        description="Public S3 ACLs expose data to the internet.",
        recommendation="Remove public ACL. Use bucket policies with explicit deny for public access.",
        check=check_s3_public_acl,
        nist_csf=["PR.AC-3"],
        iso_27001=["A.9.4.1"],
    ),
    Rule(
        rule_id="CIS-TF-2.2",
        title="S3 bucket versioning enabled",
        severity=Severity.LOW,
        framework="cis",
        control_id="CIS AWS 2.1.3",
        description="Versioning protects against accidental deletion and ransomware.",
        recommendation="Enable versioning on all S3 buckets storing important data.",
        check=check_s3_versioning,
        nist_csf=["PR.IP-4"],
    ),
    Rule(
        rule_id="CIS-TF-4.1",
        title="Security group restricts inbound 0.0.0.0/0",
        severity=Severity.HIGH,
        framework="cis",
        control_id="CIS AWS 4.1",
        description="Open ingress rules expose services to the public internet.",
        recommendation="Restrict ingress rules to specific CIDR ranges. Never open 0.0.0.0/0.",
        check=check_sg_open_ingress,
        nist_csf=["PR.AC-3", "DE.CM-1"],
        iso_27001=["A.13.1.1"],
    ),
    Rule(
        rule_id="CIS-TF-4.2",
        title="Security group restricts outbound traffic",
        severity=Severity.MEDIUM,
        framework="cis",
        control_id="CIS AWS 4.2",
        description="Unrestricted egress enables data exfiltration from compromised instances.",
        recommendation="Restrict egress to known destinations.",
        check=check_sg_open_egress,
        nist_csf=["PR.AC-3"],
    ),
    Rule(
        rule_id="CIS-TF-6.1",
        title="RDS instance not publicly accessible",
        severity=Severity.CRITICAL,
        framework="cis",
        control_id="CIS AWS 6.1",
        description="Publicly accessible RDS exposes database to internet attacks.",
        recommendation="Set publicly_accessible = false on all RDS instances.",
        check=check_rds_public,
        nist_csf=["PR.AC-3"],
        iso_27001=["A.13.1.3"],
    ),
    Rule(
        rule_id="CIS-TF-6.2",
        title="RDS storage encryption enabled",
        severity=Severity.HIGH,
        framework="cis",
        control_id="CIS AWS 6.2",
        description="Unencrypted RDS exposes data at rest if storage media is compromised.",
        recommendation="Set storage_encrypted = true and specify a KMS key.",
        check=check_rds_encryption,
        nist_csf=["PR.DS-1"],
        iso_27001=["A.10.1.1"],
    ),
    Rule(
        rule_id="CIS-TF-3.1",
        title="EC2 IMDSv2 enforced",
        severity=Severity.HIGH,
        framework="cis",
        control_id="CIS AWS 5.6",
        description="IMDSv1 is vulnerable to SSRF attacks that can steal IAM credentials.",
        recommendation="Set metadata_options.http_tokens = required on all EC2 instances.",
        check=check_ec2_imdsv2,
        nist_csf=["PR.AC-4"],
    ),
    Rule(
        rule_id="CIS-TF-1.1",
        title="IAM policy avoids wildcard admin actions",
        severity=Severity.CRITICAL,
        framework="cis",
        control_id="CIS AWS 1.16",
        description="Wildcard IAM actions violate least-privilege and enable privilege escalation.",
        recommendation="Replace wildcard (*) actions with least-privilege specific permissions.",
        check=check_iam_admin_policy,
        nist_csf=["PR.AC-1", "PR.AC-4"],
        iso_27001=["A.9.2.3"],
    ),
    Rule(
        rule_id="CIS-TF-3.5",
        title="CloudTrail enabled for audit logging",
        severity=Severity.HIGH,
        framework="cis",
        control_id="CIS AWS 3.1",
        description="Without CloudTrail, API activity cannot be audited or investigated.",
        recommendation="Add aws_cloudtrail with multi_region_trail = true and log file validation.",
        check=check_cloudtrail_enabled,
        nist_csf=["DE.AE-3", "RS.AN-1"],
        iso_27001=["A.12.4.1"],
    ),
    Rule(
        rule_id="CIS-TF-3.9",
        title="VPC flow logs enabled",
        severity=Severity.MEDIUM,
        framework="cis",
        control_id="CIS AWS 3.9",
        description="Without flow logs, network traffic to/from VPCs cannot be inspected.",
        recommendation="Add aws_flow_log resource targeting each VPC.",
        check=check_vpc_flow_logs,
        nist_csf=["DE.CM-1"],
        iso_27001=["A.12.4.1"],
    ),
]
