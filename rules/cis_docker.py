from .base_rule import Rule, Severity


def _services(config: dict) -> list[dict]:
    return list((config.get("services") or {}).values())


def check_privileged(config: dict) -> str | None:
    hits = [
        name for name, svc in (config.get("services") or {}).items()
        if svc.get("privileged") is True
    ]
    return f"Privileged containers: {', '.join(hits)}" if hits else None


def check_host_network(config: dict) -> str | None:
    hits = [
        name for name, svc in (config.get("services") or {}).items()
        if svc.get("network_mode") == "host"
    ]
    return f"Host network mode: {', '.join(hits)}" if hits else None


def check_host_pid(config: dict) -> str | None:
    hits = [
        name for name, svc in (config.get("services") or {}).items()
        if svc.get("pid") == "host"
    ]
    return f"Host PID namespace shared: {', '.join(hits)}" if hits else None


def check_host_ipc(config: dict) -> str | None:
    hits = [
        name for name, svc in (config.get("services") or {}).items()
        if svc.get("ipc") == "host"
    ]
    return f"Host IPC namespace shared: {', '.join(hits)}" if hits else None


def check_sensitive_mounts(config: dict) -> str | None:
    sensitive = {"/", "/etc", "/proc", "/sys", "/dev", "/run"}
    hits = []
    for name, svc in (config.get("services") or {}).items():
        for vol in svc.get("volumes") or []:
            src = str(vol).split(":")[0] if ":" in str(vol) else str(vol)
            if src in sensitive:
                hits.append(f"{name}:{src}")
    return f"Sensitive host mounts: {', '.join(hits)}" if hits else None


def check_no_healthcheck(config: dict) -> str | None:
    hits = [
        name for name, svc in (config.get("services") or {}).items()
        if not svc.get("healthcheck")
    ]
    return f"Missing healthcheck: {', '.join(hits)}" if hits else None


def check_root_user(config: dict) -> str | None:
    hits = [
        name for name, svc in (config.get("services") or {}).items()
        if str(svc.get("user", "")).strip() in ("", "0", "root")
        and svc.get("user") is not None and str(svc.get("user")).strip() in ("0", "root")
    ]
    return f"Running as root: {', '.join(hits)}" if hits else None


def check_no_read_only_root(config: dict) -> str | None:
    hits = [
        name for name, svc in (config.get("services") or {}).items()
        if not svc.get("read_only")
    ]
    return f"Root filesystem not read-only: {', '.join(hits)}" if hits else None


def check_no_security_opt(config: dict) -> str | None:
    hits = [
        name for name, svc in (config.get("services") or {}).items()
        if not svc.get("security_opt")
    ]
    return f"No security_opt set: {', '.join(hits)}" if hits else None


def check_cap_add_all(config: dict) -> str | None:
    hits = [
        name for name, svc in (config.get("services") or {}).items()
        if "ALL" in (svc.get("cap_add") or [])
    ]
    return f"cap_add: ALL (all capabilities granted): {', '.join(hits)}" if hits else None


CIS_DOCKER_RULES: list[Rule] = [
    Rule(
        rule_id="CIS-D-5.4",
        title="Do not use privileged containers",
        severity=Severity.CRITICAL,
        framework="cis",
        control_id="CIS Docker 5.4",
        description="Privileged containers have all Linux capabilities and bypass cgroup restrictions.",
        recommendation="Remove 'privileged: true' from all services.",
        check=check_privileged,
    ),
    Rule(
        rule_id="CIS-D-5.15",
        title="Do not share host network namespace",
        severity=Severity.HIGH,
        framework="cis",
        control_id="CIS Docker 5.15",
        description="network_mode: host removes network isolation between container and host.",
        recommendation="Use bridge networking; avoid network_mode: host.",
        check=check_host_network,
    ),
    Rule(
        rule_id="CIS-D-5.16",
        title="Do not share host PID namespace",
        severity=Severity.HIGH,
        framework="cis",
        control_id="CIS Docker 5.16",
        description="Sharing host PID namespace allows container processes to see all host processes.",
        recommendation="Remove 'pid: host' from all services.",
        check=check_host_pid,
    ),
    Rule(
        rule_id="CIS-D-5.17",
        title="Do not share host IPC namespace",
        severity=Severity.MEDIUM,
        framework="cis",
        control_id="CIS Docker 5.17",
        description="Sharing host IPC allows inter-process communication with host processes.",
        recommendation="Remove 'ipc: host' from all services.",
        check=check_host_ipc,
    ),
    Rule(
        rule_id="CIS-D-5.6",
        title="Do not mount sensitive host directories",
        severity=Severity.CRITICAL,
        framework="cis",
        control_id="CIS Docker 5.6",
        description="Mounting sensitive host paths grants container access to critical system files.",
        recommendation="Avoid mounting /, /etc, /proc, /sys, /dev into containers.",
        check=check_sensitive_mounts,
    ),
    Rule(
        rule_id="CIS-D-5.31",
        title="Add healthcheck to containers",
        severity=Severity.LOW,
        framework="cis",
        control_id="CIS Docker 5.31",
        description="Healthchecks enable orchestrators to detect and restart unhealthy containers.",
        recommendation="Add a 'healthcheck' block to each service.",
        check=check_no_healthcheck,
    ),
    Rule(
        rule_id="CIS-D-5.12",
        title="Mount container root filesystem as read-only",
        severity=Severity.MEDIUM,
        framework="cis",
        control_id="CIS Docker 5.12",
        description="A writable root filesystem allows attackers to persist changes inside the container.",
        recommendation="Set 'read_only: true' on each service.",
        check=check_no_read_only_root,
    ),
    Rule(
        rule_id="CIS-D-5.25",
        title="Set security options (no-new-privileges)",
        severity=Severity.MEDIUM,
        framework="cis",
        control_id="CIS Docker 5.25",
        description="Without security_opt, containers may acquire additional privileges via setuid binaries.",
        recommendation="Add \"security_opt: ['no-new-privileges:true']\" to each service.",
        check=check_no_security_opt,
    ),
    Rule(
        rule_id="CIS-D-5.3",
        title="Do not add dangerous capabilities (cap_add: ALL)",
        severity=Severity.CRITICAL,
        framework="cis",
        control_id="CIS Docker 5.3",
        description="Granting ALL capabilities is equivalent to running a privileged container.",
        recommendation="Remove 'cap_add: ALL'; grant only specific required capabilities.",
        check=check_cap_add_all,
    ),
]
