"""Additional explainable network detection rules."""

def detect_horizontal_sweeps(targets_by_source_port, threshold=10):
    """Flag a source sending initial SYNs to many hosts on the same TCP port."""
    findings = []
    for (source, destination_port), destinations in targets_by_source_port.items():
        unique_hosts = sorted(set(destinations))
        if len(unique_hosts) < threshold:
            continue
        findings.append({
            "rule_id": "NET-HOST-SWEEP-001",
            "severity": "medium",
            "title": "Possible horizontal TCP host sweep",
            "description": f"{source} sent initial TCP SYN packets to {len(unique_hosts)} distinct hosts on destination port {destination_port}.",
            "source_ip": source,
            "destination_ip": unique_hosts[0],
            "evidence": {"destination_port": int(destination_port), "distinct_destination_hosts": unique_hosts[:100], "destination_host_count": len(unique_hosts)},
            "confidence": 0.75,
            "mitre_tactic": "Discovery",
            "mitre_technique": "T1046",
        })
    return findings
