"""Offline negative control for the monitoring health Service (requires manifest tools)."""

from pathlib import Path
from tempfile import TemporaryDirectory

from ci.quality.charts import (
    Pins,
    RenderTarget,
    apply_release_namespace,
    authentik_accounts,
    kube_lint,
    provider_registry,
    render,
    targets,
)
from ci.quality.closed_root_backend import entries, plain, view

HEALTH_SERVICE = "monitoring-grafana-mcp-health"
DANGLING_SERVICE = "kube-linter-dangling-service"
DANGLING_INGRESS = "kube-linter-dangling-ingress"
MISSING_ACCOUNT = "kube-linter-non-existent-service-account"
EXPECTED_AUTHENTIK_DEPLOYMENTS = 2
INGRESS_CHECKS = (
    ("litellm-2", "litellm-alias-browser", "litellm-0", "litellm"),
    ("rustfs-0", "rustfs-authentik-browser", "authentik-0", "authentik-server"),
)


def require(condition: object, what: str) -> None:
    """Stop the negative control with a named reason when an expectation breaks."""
    if not condition:
        msg = "Monitoring negative control failed: " + what
        raise ValueError(msg)


def docs(target: RenderTarget, kind: str) -> list[dict[str, object]]:
    """Select the kind documents from one render, or stop if the render is empty."""
    resources = render(target)
    require(resources, "render of " + plain(target["id"]) + " must not be empty")
    return [doc for doc in resources or [] if plain(doc["kind"]) == kind]


def by_name(documents: list[dict[str, object]], kind: str, name: str) -> dict[str, object]:
    """Return the single document of a kind carrying the given metadata name."""
    (chosen,) = [
        doc
        for doc in documents
        if plain(doc["kind"]) == kind and plain(view(doc["metadata"])["name"]) == name
    ]
    return chosen


def dangling(
    target: RenderTarget, checked: list[dict[str, object]], peers: list[dict[str, object]]
) -> bool:
    """Tell whether kube-linter reports the dangling-service rule for these objects."""
    return any(
        plain(item["ruleId"]) == DANGLING_SERVICE for item in kube_lint(target, checked, peers)
    )


def target_stub(identifier: str = "lint-semantics") -> dict[str, str]:
    """Build a synthetic, non-selecting lint target for direct kube_lint controls."""
    return {"id": identifier, "source": "synthetic"}


def probeless(kind: str, name: str) -> dict[str, object]:
    """Build a minimal completion- or serving-shaped workload without any probes."""
    doc = {
        "apiVersion": "batch/v1" if kind in {"Job", "CronJob"} else "apps/v1",
        "kind": kind,
        "metadata": {"name": name},
        "spec": {},
    }
    pod = {
        "containers": [
            {
                "name": "work",
                "image": "example.invalid/app@sha256:" + "0" * 64,
            }
        ]
    }
    if kind in {"Job", "CronJob"}:
        pod["restartPolicy"] = "Never"
    if kind == "Job":
        doc["spec"] = {"template": {"metadata": {}, "spec": pod}}
    elif kind == "CronJob":
        doc["spec"] = {
            "schedule": "*/5 * * * *",
            "jobTemplate": {"spec": {"template": {"metadata": {}, "spec": pod}}},
        }
    else:
        doc["spec"] = {"template": {"metadata": {}, "spec": pod}}
    return doc


def probe_rules(findings: list[dict[str, object]]) -> set[str]:
    """Collect only the probe-presence rules from a kube_lint result."""
    return {
        str(item["ruleId"])
        for item in findings
        if item["ruleId"]
        in {"kube-linter-no-liveness-probe", "kube-linter-no-readiness-probe"}
    }


def release_namespace_semantics() -> None:
    """Check Helm's release-namespace fill enables adjacency, defects included."""
    stub = {"id": "namespace-semantics", "source": "synthetic", "namespace": "release-ns"}
    # Helm-templated objects without an explicit namespace: install assigns the
    # release namespace, so offline lint must respect the same adjacency.
    service = {
        "apiVersion": "v1",
        "kind": "Service",
        "metadata": {"name": "serving"},
        "spec": {
            "selector": {
                "app.kubernetes.io/name": "missing",
            },
        },
    }
    docs = apply_release_namespace(
        stub,
        [
            service,
            {
                "apiVersion": "rbac.authorization.k8s.io/v1",
                "kind": "ClusterRole",
                "metadata": {"name": "cluster-scoped"},
                "rules": [],
            },
        ],
    )
    require(
        docs[0]["metadata"]["namespace"] == "release-ns",
        "namespace-inheriting object failed to inherit the release namespace",
    )
    require(
        "namespace" not in docs[1]["metadata"],
        "cluster-scoped object received a release namespace",
    )
    for api, kind in (
        ("cert-manager.io/v1", "ClusterIssuer"), ("v1", "Node"), ("v1", "PersistentVolume")
    ):
        cluster_object = {"apiVersion": api, "kind": kind, "metadata": {"name": "test"}}
        apply_release_namespace(stub, [cluster_object])
        require("namespace" not in cluster_object["metadata"], f"{kind} received a namespace")
    rules = {item["ruleId"] for item in kube_lint(stub, docs)}
    require(
        "kube-linter-use-namespace" not in rules,
        "object assigned its release namespace still reported use-namespace",
    )
    require(
        "kube-linter-dangling-service" in rules,
        "service with a selector matching no pod stopped being reported as dangling",
    )


def defaults_namespace_policy() -> None:
    """Check synthetic default-only renders never claim the shared default namespace."""
    checked = 0
    for target in targets():
        if target["id"].startswith("defaults-"):
            checked += 1
            require(
                target["namespace"] == "quality-check",
                "synthetic defaults render uses the shared default namespace",
            )
    require(checked >= 8, "defaults targets were not inventoried; control is vacuous")


def registry_semantics() -> None:
    """Check registry pins cover verified providers, never hide real defects."""
    namespace = "registry-semantics"
    docs = []
    for name in ("quality-check-evidence-provider", "quality-check-absent-provider"):
        docs.append(
            {
                "apiVersion": "apps/v1",
                "kind": "Deployment",
                "metadata": {"name": name, "namespace": namespace},
                "spec": {
                    "template": {
                        "metadata": {},
                        "spec": {
                            "containers": [
                                {
                                    "name": "work",
                                    "image": "example.invalid/app@sha256:"
                                    + "0" * 64,
                                    "env": [
                                        {
                                            "name": "TOKEN",
                                            "valueFrom": {
                                                "secretKeyRef": {"name": name, "key": "token"}
                                            },
                                        }
                                    ],
                                }
                            ]
                        },
                    }
                },
            }
        )
    stub = {"id": "registry-semantics", "source": "synthetic", "namespace": namespace}
    identity = (
        "registry-semantics",
        "Deployment",
        namespace,
        "quality-check-evidence-provider",
    )
    registry = {
        identity: {
            "consumer": "registry-semantics",
            "kind": "Deployment",
            "namespace": namespace,
            "name": "quality-check-evidence-provider",
            "checks": ("env-value-from", "read-secret-from-env-var"),
            "evidence": "ci/quality/providers/README.md",
        }
    }
    findings = kube_lint(stub, docs, pins=Pins(registry))
    rules = {str(item["ruleId"]) for item in findings}
    require(
        "kube-linter-env-value-from" in rules,
        "environment reference to a truly absent secret stopped being reported",
    )
    covered = {
        "kube-linter-env-value-from",
        "kube-linter-read-secret-from-env-var",
    }
    require(
        sum(
            item["ruleId"] in covered
            and "quality-check-evidence-provider" in item["message"]
            for item in findings
        )
        == 0,
        "registered provider still produced findings for covered rules",
    )
    # Loader validation: unconvinced evidence must fail the run.
    with TemporaryDirectory() as directory:
        path = Path(directory) / "invalid.yaml"
        path.write_text(
            "version: 1\nentries:\n"
            "- consumer: registry-semantics\n  kind: Secret\n"
            "  namespace: nobody\n  name: never-checked\n"
            "  checks: [env-value-from]\n"
            "  evidence: ci/quality/providers/README.md\n"
        )
        try:
            provider_registry(Path(directory))
        except ValueError:
            pass
        else:
            msg = "registry loader accepted unconvinced evidence"
            raise ValueError(msg)



def one_shot_probe_semantics() -> None:
    """Check one-shot Jobs need no scaffolding probes, while real defects stay."""
    stub = target_stub()
    # The absence of a probe is not a defect for a completion-based workload.
    require(
        probe_rules(
            kube_lint(stub, [probeless("Job", "one-shot"), probeless("CronJob", "per-run")])
        )
        == set(),
        "probeless one-shot Job/CronJob reported a probe-presence finding",
    )
    # A traffic-serving Deployment without probes remains a defect.
    require(
        probe_rules(kube_lint(stub, [probeless("Deployment", "serving")]))
        == {"kube-linter-no-liveness-probe", "kube-linter-no-readiness-probe"},
        "probeless serving Deployment lost its probe-presence findings",
    )
    # A declared one-shot probe with a real mismatched defect is still reported.
    job = probeless("Job", "broken-probe")
    container = job["spec"]["template"]["spec"]["containers"][0]
    container["ports"] = [{"containerPort": 8080}]
    container["livenessProbe"] = {"tcpSocket": {"port": 8123}}
    require(
        any(
            item["ruleId"] == "kube-linter-liveness-port"
            for item in kube_lint(stub, [job])
        ),
        "one-shot Job with a mismatched probe port was not reported",
    )


def host_boundary_semantics() -> None:
    """Check hostNetwork workload semantics stay narrow and defensible."""
    stub = target_stub()

    def hostnet(name: str, contract: bool) -> dict[str, object]:
        doc = probeless("Deployment", name)
        pod = doc["spec"]["template"]["spec"]
        pod["hostNetwork"] = True
        pod["dnsPolicy"] = "Default"
        container = pod["containers"][0]
        container["ports"] = [{"containerPort": 443}]
        container["securityContext"] = {
            "runAsNonRoot": False,
            "capabilities": (
                {"drop": ["ALL"], "add": ["NET_BIND_SERVICE"]}
                if contract
                else {"drop": ["ALL"]}
            ),
        }
        return doc


    # A hostNetwork pod needs no placebo NetworkPolicy: the node owns the boundary.
    require(
        not any(
            item["ruleId"] == "kube-linter-non-isolated-pod"
            for item in kube_lint(stub, [hostnet("node-relay", False)])
        ),
        "hostNetwork workload without a policy got a non-isolated finding",
    )
    cron = probeless("CronJob", "scheduled-relay")
    cron["spec"]["jobTemplate"]["spec"]["template"]["spec"]["hostNetwork"] = True
    require(
        not any(f["ruleId"] == "kube-linter-non-isolated-pod" for f in kube_lint(stub, [cron])),
        "scheduled host-network workload lost its owner identity",
    )
    # Off-hostNetwork workloads keep the isolation requirement in full.
    isolated = probeless("Deployment", "serving")
    require(
        any(
            item["ruleId"] == "kube-linter-non-isolated-pod"
            for item in kube_lint(stub, [isolated])
        ),
        "ordinary workload lost its non-isolated finding",
    )
    # The exact structural bind contract (drop ALL + NET_BIND_SERVICE only,
    # explicit runAsNonRoot false, sub-1024 hostNetwork bind) is exempted.
    require(
        not any(
            item["ruleId"] == "kube-linter-run-as-non-root"
            for item in kube_lint(stub, [hostnet("node-binder", True)])
        ),
        "structural privileged-bind contract still got a run-as-non-root finding",
    )
    expanded = hostnet("extra-capability", True)
    binder = expanded["spec"]["template"]["spec"]["containers"][0]
    binder["securityContext"]["capabilities"]["add"].append("SYS_ADMIN")
    require(
        any(f["ruleId"] == "kube-linter-run-as-non-root" for f in kube_lint(stub, [expanded])),
        "extra capability received the privileged-bind exemption",
    )
    # Anything narrower than the full contract keeps the finding: this pod is
    # the same hostNetwork 443 binder, but without the one-capability narrowing.
    loose = hostnet("lazy-binder", False)
    require(
        any(
            item["ruleId"] == "kube-linter-run-as-non-root"
            for item in kube_lint(stub, [loose])
        ),
        "root workload without the capability contract lost its run-as-non-root finding",
    )
    mixed = hostnet("binder-with-sidecar", True)
    siblings = mixed["spec"]["template"]["spec"]["containers"]
    siblings.append({**siblings[0], "name": "sidecar", "ports": []})
    require(
        any(f["ruleId"] == "kube-linter-run-as-non-root" for f in kube_lint(stub, [mixed])),
        "sibling inherited another container's bind contract",
    )
    # And an ordinary root workload keeps the finding too.
    ordinary = probeless("Deployment", "plain-root")
    ordinary["spec"]["template"]["spec"]["containers"][0]["securityContext"] = {
        "runAsNonRoot": False
    }
    require(
        any(
            item["ruleId"] == "kube-linter-run-as-non-root"
            for item in kube_lint(stub, [ordinary])
        ),
        "ordinary root workload lost its run-as-non-root finding",
    )


def main() -> None:
    """Check that the actual peer satisfies the Service, but not an incorrect selector."""
    require(kube_lint({}, [], []) == [], "empty render should produce no lint findings")
    one_shot_probe_semantics()
    host_boundary_semantics()
    release_namespace_semantics()
    defaults_namespace_policy()
    registry_semantics()
    releases = {plain(t["id"]): t for t in targets()}
    target = releases["monitoring-k3s-0"]
    peer = releases["grafana-mcp-0"]
    services = docs(target, "Service")
    deployments = docs(peer, "Deployment")
    service = by_name(services, "Service", HEALTH_SERVICE)
    (deployment,) = deployments
    require(not dangling(target, [service], [deployment]), "the health Service must not dangle")
    view(view(service["spec"])["selector"])["app.kubernetes.io/instance"] = "wrong-release"
    require(dangling(target, [service], [deployment]), "a wrong selector must dangle")

    # Authentik references an Ansible-owned ServiceAccount, not a chart-owned one.
    auth = releases["authentik-0"]
    workloads = docs(auth, "Deployment")
    require(len(workloads) == EXPECTED_AUTHENTIK_DEPLOYMENTS, "authentik deployment count")
    accounts = authentik_accounts()

    def missing() -> set[str]:
        return {
            plain(item["message"])
            for item in kube_lint(auth, workloads, accounts)
            if plain(item["ruleId"]) == MISSING_ACCOUNT
        }

    require(not missing(), "authentik accounts must all exist")
    for doc in workloads:
        view(view(view(view(doc["spec"])["template"])["spec"]))["serviceAccountName"] = (
            "absent-runtime"
        )
    require(
        len(missing()) == len(workloads),
        "renaming every serviceAccountName must surface the missing-account rule",
    )

    for target_id, ingress_name, provider_id, service_name in INGRESS_CHECKS:
        target = releases[target_id]
        cluster = docs(target, "Ingress")
        (ingress,) = [
            doc for doc in cluster if plain(view(doc["metadata"])["name"]) == ingress_name
        ]
        service = by_name(docs(releases[provider_id], "Service"), "Service", service_name)
        require(
            plain(view(ingress["metadata"])["namespace"])
            == plain(
                view(service["metadata"]).get("namespace", releases[provider_id]["namespace"])
            ),
            "ingress/service namespaces must agree",
        )
        routes = [
            view(view(p)["backend"])["service"]
            for r in entries(view(ingress["spec"])["rules"])
            for p in entries(view(view(r)["http"])["paths"])
        ]
        for route in routes:
            require(
                plain(view(route)["name"]) == service_name,
                "every route must target the named Service",
            )
            require(
                view(view(route)["port"])["number"]
                in {view(p)["port"] for p in entries(view(service["spec"])["ports"])},
                "every route port must exist on the Service",
            )
        require(
            not any(
                plain(f["ruleId"]) == DANGLING_INGRESS
                for f in kube_lint(target, [ingress], [service])
            ),
            "the actual ingress backend must not dangle",
        )
        view(routes[0])["name"] = "absent-backend"
        require(
            any(
                plain(f["ruleId"]) == DANGLING_INGRESS
                for f in kube_lint(target, [ingress], [service])
            ),
            "an absent backend must dangle",
        )


if __name__ == "__main__":
    main()
