"""Explainable, heuristic network detection rules."""
import math
from collections import defaultdict


def detect_horizontal_sweeps(targets_by_source_port, threshold=10):
    findings = []
    for (source, destination_port), destinations in targets_by_source_port.items():
        unique_hosts = sorted(set(destinations))
        if len(unique_hosts) < threshold:
            continue
        findings.append({
            "rule_id": "NET-HOST-SWEEP-001", "severity": "medium",
            "title": "Possible horizontal TCP host sweep",
            "description": f"{source} sent initial TCP SYN packets to {len(unique_hosts)} distinct hosts on destination port {destination_port}.",
            "source_ip": source, "destination_ip": unique_hosts[0],
            "evidence": {"destination_port": int(destination_port), "distinct_destination_hosts": unique_hosts[:100], "destination_host_count": len(unique_hosts)},
            "confidence": 0.75, "mitre_tactic": "Discovery", "mitre_technique": "T1046",
        })
    return findings


def shannon_entropy(value):
    if not value:
        return 0.0
    length = len(value)
    return -sum((count / length) * math.log2(count / length) for count in (value.count(c) for c in set(value)))


def detect_dns_tunneling(dns_queries, min_label_length=20, min_entropy=3.5, min_names=5):
    """Cluster long, high-entropy leading DNS labels by suffix; heuristic only."""
    clusters = defaultdict(dict)
    for name in dns_queries:
        normalized = name.lower().rstrip(".")
        labels = normalized.split(".")
        if len(labels) < 3:
            continue
        label = labels[0]
        entropy = shannon_entropy(label)
        if len(label) >= min_label_length and entropy >= min_entropy:
            clusters[".".join(labels[1:])][normalized] = round(entropy, 3)
    findings = []
    for suffix, matches in sorted(clusters.items()):
        if len(matches) < min_names:
            continue
        findings.append({
            "rule_id": "NET-DNS-TUNNEL-001", "severity": "medium",
            "title": "Possible DNS tunneling pattern",
            "description": f"{len(matches)} distinct DNS names under {suffix} contain long, high-entropy leading labels; legitimate telemetry and tracking can produce similar patterns.",
            "evidence": {"query_suffix": suffix, "matching_name_count": len(matches), "max_label_entropy": max(matches.values()), "sample_queries": list(matches)[:10]},
            "confidence": 0.65, "mitre_tactic": "Command and Control", "mitre_technique": "T1071.004",
        })
    return findings
