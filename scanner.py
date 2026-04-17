from pathlib import Path
from parsers import YAMLParser, JSONParser
from rules import Finding, CIS_DOCKER_RULES, CIS_KUBERNETES_RULES
from rules.base_rule import Rule

K8S_KINDS = {"Pod", "Deployment", "DaemonSet", "StatefulSet", "ReplicaSet", "Job", "CronJob"}


def _get_parser(path: str):
    ext = Path(path).suffix.lower()
    if ext in (".yml", ".yaml"):
        return YAMLParser(path)
    if ext == ".json":
        return JSONParser(path)
    raise ValueError(f"Unsupported file type: {ext}. Supported: .yml, .yaml, .json")


def _detect_type(config: dict) -> str:
    """Return 'kubernetes', 'docker-compose', or 'unknown'."""
    if config.get("kind") in K8S_KINDS and config.get("apiVersion"):
        return "kubernetes"
    if "services" in config:
        return "docker-compose"
    return "unknown"


def _apply_rules(config: dict, rules: list[Rule]) -> list[Finding]:
    findings = []
    for rule in rules:
        evidence = rule.check(config)
        if evidence:
            findings.append(Finding(
                rule_id=rule.rule_id,
                title=rule.title,
                severity=rule.severity,
                framework=rule.framework,
                control_id=rule.control_id,
                description=rule.description,
                evidence=evidence,
                recommendation=rule.recommendation,
            ))
    return findings


def scan(path: str, framework: str = "cis") -> list[Finding]:
    parser = _get_parser(path)
    config = parser.parse()
    config_type = _detect_type(config)

    rules = []
    if framework in ("cis", "all"):
        if config_type == "kubernetes":
            rules.extend(CIS_KUBERNETES_RULES)
        else:
            rules.extend(CIS_DOCKER_RULES)

    return _apply_rules(config, rules)
