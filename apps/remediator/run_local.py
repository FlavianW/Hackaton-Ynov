#!/usr/bin/env python3
"""Lance le pipeline de remédiation sans cluster k8s — rapport Trivy synthétique."""

import os
import sys

from env_loader import load_repo_env


load_repo_env()  # doit s'exécuter avant l'import de remediator (variables module-level)

from remediator import (
    ask_ai_for_fix,
    get_manifest_from_github,
    open_pull_request,
    summarize_report,
    validate_yaml,
    _primary_cve,
    GITHUB_REPO,
    MANIFEST_PATH,
)

SYNTHETIC_REPORT = {
    "metadata": {"name": "vulnerabilityreport-vulnerable-web"},
    "report": {
        "artifact": {"repository": "nginx", "tag": "1.14"},
        "vulnerabilities": [
            {
                "vulnerabilityID": "CVE-2019-20372",
                "severity": "HIGH",
                "fixedVersion": "1.17.7",
                "title": "nginx: HTTP request smuggling in configurations with URL redirect",
            },
            {
                "vulnerabilityID": "CVE-2021-23017",
                "severity": "HIGH",
                "fixedVersion": "1.21.0",
                "title": "nginx: Off-by-one in ngx_resolver_copy()",
            },
            {
                "vulnerabilityID": "CVE-2023-44487",
                "severity": "HIGH",
                "fixedVersion": "1.25.3",
                "title": "HTTP/2: Multiple HTTP/2 enabled web servers are vulnerable to a DDoS attack (Rapid Reset Attack)",
            },
            {
                "vulnerabilityID": "CVE-2019-9511",
                "severity": "HIGH",
                "fixedVersion": "1.17.3",
                "title": "HTTP/2: large amount of data requests leads to DoS",
            },
            {
                "vulnerabilityID": "CVE-2018-16843",
                "severity": "MEDIUM",
                "fixedVersion": "1.15.6",
                "title": "nginx: Excessive memory consumption via flaw in HTTP/2 implementation",
            },
        ],
    },
}


def main() -> int:
    print("[1/5] Rapport Trivy synthétique pour nginx:1.14")
    summary = summarize_report(SYNTHETIC_REPORT)
    print(summary)
    print()

    print("[2/5] Récupération du manifeste depuis GitHub...")
    manifest, sha = get_manifest_from_github(GITHUB_REPO, MANIFEST_PATH)
    print(f"  SHA: {sha}")
    print()

    print("[3/5] Appel OVH AI Endpoints pour le correctif...")
    explanation, fixed_yaml = ask_ai_for_fix(summary, manifest)
    print(f"  Explication: {explanation[:120]}...")
    print()

    print("[4/5] Validation YAML...")
    valid = validate_yaml(fixed_yaml)
    print(f"  Valide: {valid}")
    if not valid:
        print("YAML invalide, abandon.", file=sys.stderr)
        return 1
    print()

    print("[5/5] Ouverture de la PR...")
    cve_id = _primary_cve(SYNTHETIC_REPORT)
    pr_url = open_pull_request(GITHUB_REPO, MANIFEST_PATH, fixed_yaml, sha, cve_id, explanation)
    print(f"\n  PR créée: {pr_url}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
