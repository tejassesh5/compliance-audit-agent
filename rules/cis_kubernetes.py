from .base_rule import Rule, Severity


def _containers(config: dict) -> list[tuple[str, dict]]:
    """Yield (name, container_spec) from any K8s workload manifest."""
    spec = config.get("spec", {})
    template = spec.get("template", spec)  # Pod spec is nested in Deployment/DS/SS
    pod_spec = template.get("spec", {})
    containers = pod_spec.get("containers", []) + pod_spec.get("initContainers", [])
    return [(c.get("name", "unnamed"), c) for c in containers]


def _pod_spec(config: dict) -> dict:
    spec = config.get("spec", {})
    return spec.get("template", spec).get("spec", {})


# ── checks ────────────────────────────────────────────────────────────────────

def check_privileged(config: dict) -> str | None:
    hits = [n for n, c in _containers(config)
            if (c.get("securityContext") or {}).get("privileged") is True]
    return f"Privileged containers: {', '.join(hits)}" if hits else None


def check_host_pid(config: dict) -> str | None:
    if _pod_spec(config).get("hostPID") is True:
        return "hostPID: true — container can see all host processes"
    return None


def check_host_ipc(config: dict) -> str | None:
    if _pod_spec(config).get("hostIPC") is True:
        return "hostIPC: true — container shares host IPC namespace"
    return None


def check_host_network(config: dict) -> str | None:
    if _pod_spec(config).get("hostNetwork") is True:
        return "hostNetwork: true — container bypasses network isolation"
    return None


def check_allow_privilege_escalation(config: dict) -> str | None:
    hits = [n for n, c in _containers(config)
            if (c.get("securityContext") or {}).get("allowPrivilegeEscalation") is True]
    return f"allowPrivilegeEscalation: true on: {', '.join(hits)}" if hits else None


def check_run_as_root(config: dict) -> str | None:
    hits = []
    for n, c in _containers(config):
        sc = c.get("securityContext") or {}
        if sc.get("runAsNonRoot") is False or sc.get("runAsUser") == 0:
            hits.append(n)
    return f"Running as root user: {', '.join(hits)}" if hits else None


def check_no_security_context(config: dict) -> str | None:
    hits = [n for n, c in _containers(config) if not c.get("securityContext")]
    return f"No securityContext defined: {', '.join(hits)}" if hits else None


def check_read_only_root(config: dict) -> str | None:
    hits = [n for n, c in _containers(config)
            if not (c.get("securityContext") or {}).get("readOnlyRootFilesystem")]
    return f"readOnlyRootFilesystem not set: {', '.join(hits)}" if hits else None


def check_no_resource_limits(config: dict) -> str | None:
    hits = [n for n, c in _containers(config)
            if not c.get("resources", {}).get("limits")]
    return f"No resource limits set: {', '.join(hits)}" if hits else None


def check_dangerous_capabilities(config: dict) -> str | None:
    dangerous = {"SYS_ADMIN", "NET_ADMIN", "ALL", "SYS_PTRACE", "DAC_OVERRIDE"}
    hits = []
    for n, c in _containers(config):
        caps = set((c.get("securityContext") or {}).get("capabilities", {}).get("add") or [])
        found = caps & dangerous
        if found:
            hits.append(f"{n}({','.join(found)})")
    return f"Dangerous capabilities added: {', '.join(hits)}" if hits else None


def check_automount_service_account(config: dict) -> str | None:
    if _pod_spec(config).get("automountServiceAccountToken") is True:
        return "automountServiceAccountToken: true — pod can call Kubernetes API"
    return None


def check_host_path_volumes(config: dict) -> str | None:
    vols = _pod_spec(config).get("volumes") or []
    hits = [v.get("name", "?") for v in vols if "hostPath" in v]
    return f"hostPath volumes mounted: {', '.join(hits)}" if hits else None


# ── rule registry ─────────────────────────────────────────────────────────────

CIS_KUBERNETES_RULES: list[Rule] = [
    Rule(
        rule_id="CIS-K8S-5.2.1",
        title="Do not use privileged containers",
        severity=Severity.CRITICAL,
        framework="cis",
        control_id="CIS Kubernetes 5.2.1",
        description="Privileged containers have full host access and bypass all security controls.",
        recommendation="Set securityContext.privileged: false on all containers.",
        check=check_privileged,
    ),
    Rule(
        rule_id="CIS-K8S-5.2.2",
        title="Do not share host process namespace (hostPID)",
        severity=Severity.HIGH,
        framework="cis",
        control_id="CIS Kubernetes 5.2.2",
        description="hostPID exposes all host processes to the pod, enabling process injection.",
        recommendation="Remove hostPID: true from pod spec.",
        check=check_host_pid,
    ),
    Rule(
        rule_id="CIS-K8S-5.2.3",
        title="Do not share host IPC namespace",
        severity=Severity.HIGH,
        framework="cis",
        control_id="CIS Kubernetes 5.2.3",
        description="hostIPC allows shared memory attacks between pod and host.",
        recommendation="Remove hostIPC: true from pod spec.",
        check=check_host_ipc,
    ),
    Rule(
        rule_id="CIS-K8S-5.2.4",
        title="Do not share host network namespace",
        severity=Severity.HIGH,
        framework="cis",
        control_id="CIS Kubernetes 5.2.4",
        description="hostNetwork allows the pod to sniff all host network traffic.",
        recommendation="Remove hostNetwork: true from pod spec.",
        check=check_host_network,
    ),
    Rule(
        rule_id="CIS-K8S-5.2.5",
        title="Do not allow privilege escalation",
        severity=Severity.HIGH,
        framework="cis",
        control_id="CIS Kubernetes 5.2.5",
        description="allowPrivilegeEscalation lets processes gain more privileges than their parent.",
        recommendation="Set securityContext.allowPrivilegeEscalation: false.",
        check=check_allow_privilege_escalation,
    ),
    Rule(
        rule_id="CIS-K8S-5.2.6",
        title="Do not run containers as root",
        severity=Severity.HIGH,
        framework="cis",
        control_id="CIS Kubernetes 5.2.6",
        description="Running as root inside a container maps to root on the host if namespace isolation breaks.",
        recommendation="Set securityContext.runAsNonRoot: true and runAsUser to a non-zero UID.",
        check=check_run_as_root,
    ),
    Rule(
        rule_id="CIS-K8S-5.2.7",
        title="Define a securityContext for each container",
        severity=Severity.MEDIUM,
        framework="cis",
        control_id="CIS Kubernetes 5.2.7",
        description="Without a securityContext, all security defaults are inherited (often insecure).",
        recommendation="Add a securityContext block to every container spec.",
        check=check_no_security_context,
    ),
    Rule(
        rule_id="CIS-K8S-5.2.8",
        title="Use read-only root filesystem",
        severity=Severity.MEDIUM,
        framework="cis",
        control_id="CIS Kubernetes 5.2.8",
        description="A writable root filesystem enables attackers to persist payloads in the container.",
        recommendation="Set securityContext.readOnlyRootFilesystem: true.",
        check=check_read_only_root,
    ),
    Rule(
        rule_id="CIS-K8S-5.2.9",
        title="Set CPU and memory resource limits",
        severity=Severity.MEDIUM,
        framework="cis",
        control_id="CIS Kubernetes 5.2.9",
        description="Without limits, a compromised container can exhaust host resources (DoS).",
        recommendation="Set resources.limits.cpu and resources.limits.memory on all containers.",
        check=check_no_resource_limits,
    ),
    Rule(
        rule_id="CIS-K8S-5.2.10",
        title="Do not add dangerous Linux capabilities",
        severity=Severity.CRITICAL,
        framework="cis",
        control_id="CIS Kubernetes 5.2.10",
        description="Capabilities like SYS_ADMIN, NET_ADMIN allow container escapes and host compromise.",
        recommendation="Remove dangerous capabilities from securityContext.capabilities.add.",
        check=check_dangerous_capabilities,
    ),
    Rule(
        rule_id="CIS-K8S-5.1.6",
        title="Do not automount service account tokens",
        severity=Severity.MEDIUM,
        framework="cis",
        control_id="CIS Kubernetes 5.1.6",
        description="Auto-mounted tokens let compromised pods call the Kubernetes API.",
        recommendation="Set automountServiceAccountToken: false unless the pod explicitly needs API access.",
        check=check_automount_service_account,
    ),
    Rule(
        rule_id="CIS-K8S-5.7.4",
        title="Do not use hostPath volumes",
        severity=Severity.HIGH,
        framework="cis",
        control_id="CIS Kubernetes 5.7.4",
        description="hostPath volumes mount host directories into the pod, enabling host file system access.",
        recommendation="Use PersistentVolumeClaims instead of hostPath volumes.",
        check=check_host_path_volumes,
    ),
]
