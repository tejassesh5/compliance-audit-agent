from pathlib import Path
from parsers import YAMLParser, JSONParser
from rules import Finding, CIS_DOCKER_RULES
from rules.base_rule import Rule


def _get_parser(path: str):
    ext = Path(path).suffix.lower()
    if ext in (".yml", ".yaml"):
        return YAMLParser(path)
    if ext == ".json":
        return JSONParser(path)
    raise ValueError(f"Unsupported file type: {ext}. Supported: .yml, .yaml, .json")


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

    rules = []
    if framework in ("cis", "all"):
        rules.extend(CIS_DOCKER_RULES)

    return _apply_rules(config, rules)
