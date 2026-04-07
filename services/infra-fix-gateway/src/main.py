import json
import logging
import os
from datetime import datetime
from typing import Dict, List, Optional

from fastapi import FastAPI, HTTPException, Query, Request
from fastapi.responses import JSONResponse, PlainTextResponse
from prometheus_client import CONTENT_TYPE_LATEST, Counter, Gauge, generate_latest
from pydantic import BaseModel

from shared.telemetry import (
    BUGS_FOUND,
    CI_REVIEW_OPS,
    DIAGNOSE_OPS,
    FIX_OPS,
    SCAN_OPS,
    TOKEN_ESTIMATE,
    VALIDATE_OPS,
    prom_middleware,
)

logging.basicConfig(level=logging.DEBUG, format="%(asctime)s [%(levelname)s] %(message)s")
logger = logging.getLogger("infra-fix-gateway")

SERVICE = "infra-fix-gateway"

OPENAI_MODEL = os.environ.get("OPENAI_MODEL", "gpt-4o-mini")
RCA_MODE = os.environ.get("RCA_MODE", "mock").lower()
SCAN_SEVERITY = os.environ.get("SCAN_SEVERITY", "ALL").upper()
FIX_MODE = os.environ.get("FIX_MODE", "guided").lower()

FILES_TOTAL = Gauge("infra_files_total", "Total infrastructure config files", ["service"])
BUGS_TOTAL_GAUGE = Gauge("infra_bugs_total_gauge", "Total known bugs across all files", ["service"])
SCANS_RUN_GAUGE = Gauge("infra_scans_run_total_gauge", "Total scans executed", ["service"])
DIAGNOSES_RUN_GAUGE = Gauge("infra_diagnoses_run_total_gauge", "Total diagnoses executed", ["service"])
FIXES_RUN_GAUGE = Gauge("infra_fixes_run_total_gauge", "Total fixes generated", ["service"])
VALIDATIONS_RUN_GAUGE = Gauge("infra_validations_run_total_gauge", "Total validations executed", ["service"])
CI_REVIEWS_GAUGE = Gauge("infra_ci_reviews_total_gauge", "Total CI reviews executed", ["service"])
SCAN_SEVERITY_GAUGE = Gauge("infra_scan_severity_info", "Current scan severity filter", ["service", "filter"])

app = FastAPI(title="SmartDine AI Infrastructure Fix Lab", version="1.0")
app.middleware("http")(prom_middleware(SERVICE))

_scans_count = 0
_diagnoses_count = 0
_fixes_count = 0
_validations_count = 0
_ci_reviews_count = 0


INFRA_FILES: Dict[str, Dict] = {
    "s3-bucket.tf": {
        "id": "s3-bucket.tf",
        "type": "terraform",
        "description": "S3 bucket for SmartDine order data (production)",
        "component": "Storage",
        "bugs": [
            {
                "id": "BUG-001",
                "severity": "CRITICAL",
                "title": "S3 bucket has no server-side encryption",
                "description": "The S3 bucket storing production order data has no encryption configured. Customer PII (names, addresses, payment references) is stored in plaintext, violating PCI-DSS and GDPR requirements.",
                "line": "N/A (missing resource)",
                "cwe": "CWE-311: Missing Encryption of Sensitive Data",
                "tfsec_rule": "aws-s3-enable-bucket-encryption",
                "fix_summary": "Add aws_s3_bucket_server_side_encryption_configuration resource with AES-256 or KMS encryption",
            },
            {
                "id": "BUG-002",
                "severity": "HIGH",
                "title": "S3 bucket has public-read ACL",
                "description": "The bucket ACL is set to 'public-read', exposing all order data to the internet. Anyone with the bucket URL can download customer orders, payment records, and PII.",
                "line": "3",
                "cwe": "CWE-732: Incorrect Permission Assignment",
                "tfsec_rule": "aws-s3-no-public-access-with-acl",
                "fix_summary": "Remove public ACL, set to private, and add aws_s3_bucket_public_access_block resource",
            },
        ],
    },
    "security-group.tf": {
        "id": "security-group.tf",
        "type": "terraform",
        "description": "Security group for SmartDine API servers (production)",
        "component": "Networking",
        "bugs": [
            {
                "id": "BUG-003",
                "severity": "CRITICAL",
                "title": "Security group allows unrestricted ingress on all ports",
                "description": "Ingress rule allows all traffic (protocol -1, ports 0-0) from 0.0.0.0/0. This exposes every port on the API servers to the entire internet — SSH, database ports, debug endpoints, everything.",
                "line": "7-13",
                "cwe": "CWE-284: Improper Access Control",
                "tfsec_rule": "aws-ec2-no-public-ingress-sgr",
                "fix_summary": "Restrict ingress to specific ports (80, 443) from VPC CIDR only",
            },
        ],
    },
    "deployment.yaml": {
        "id": "deployment.yaml",
        "type": "kubernetes",
        "description": "Kubernetes deployment for SmartDine order-api (production)",
        "component": "Compute",
        "bugs": [
            {
                "id": "BUG-004",
                "severity": "CRITICAL",
                "title": "Container runs as root with privileged mode",
                "description": "The container securityContext sets runAsUser: 0 (root) and privileged: true. A container escape vulnerability would give an attacker full root access to the host node, compromising the entire cluster.",
                "line": "32-34",
                "cwe": "CWE-250: Execution with Unnecessary Privileges",
                "tfsec_rule": "kubernetes-pod-no-root",
                "fix_summary": "Set runAsNonRoot: true, runAsUser: 1000, readOnlyRootFilesystem: true, allowPrivilegeEscalation: false",
            },
            {
                "id": "BUG-005",
                "severity": "HIGH",
                "title": "No resource limits defined",
                "description": "The container has no CPU or memory resource requests/limits. A memory leak or CPU spike in one pod can starve other workloads on the node, causing cascading failures across the cluster.",
                "line": "N/A (missing field)",
                "cwe": "CWE-770: Allocation of Resources Without Limits",
                "tfsec_rule": "kubernetes-pod-resource-limits",
                "fix_summary": "Add resources.requests (cpu: 250m, memory: 256Mi) and resources.limits (cpu: 1000m, memory: 512Mi)",
            },
            {
                "id": "BUG-006",
                "severity": "HIGH",
                "title": "No readiness or liveness probes",
                "description": "The deployment has no health check probes. Kubernetes cannot detect unhealthy pods, so traffic continues routing to crashed or unresponsive containers. This extends outage duration and defeats self-healing.",
                "line": "N/A (missing field)",
                "cwe": "CWE-693: Protection Mechanism Failure",
                "tfsec_rule": "kubernetes-pod-readiness-probe",
                "fix_summary": "Add readinessProbe and livenessProbe with httpGet on /healthz",
            },
        ],
    },
}


MOCK_DIAGNOSES: Dict[str, Dict] = {
    "s3-bucket.tf": {
        "file": "s3-bucket.tf",
        "ai_analysis": {
            "summary": "This Terraform configuration defines an S3 bucket for production order data with two critical security issues that would fail any compliance audit.",
            "issues_found": [
                {
                    "issue": "Missing Server-Side Encryption",
                    "severity": "CRITICAL",
                    "explanation": "The bucket has no aws_s3_bucket_server_side_encryption_configuration resource. All objects stored in this bucket are unencrypted at rest. For a production bucket storing customer order data, this violates PCI-DSS Requirement 3.4 (render PAN unreadable) and GDPR Article 32 (appropriate technical measures).",
                    "impact": "Customer PII (names, addresses, payment references) stored in plaintext. A single misconfigured IAM policy or leaked access key exposes all data without any encryption barrier.",
                    "recommendation": "Add an aws_s3_bucket_server_side_encryption_configuration resource using aws:kms with bucket_key_enabled for cost efficiency.",
                },
                {
                    "issue": "Public-Read ACL Enabled",
                    "severity": "HIGH",
                    "explanation": "Line 3 sets acl = 'public-read', making every object in the bucket readable by anyone on the internet. Combined with the lack of encryption, this is a data breach waiting to happen.",
                    "impact": "All order data is publicly accessible. Automated scanners (like GrayhatWarfare) index public S3 buckets within hours. SmartDine could face regulatory fines, customer lawsuits, and reputational damage.",
                    "recommendation": "Remove the acl argument (or set to private), add an aws_s3_bucket_public_access_block resource with all four block settings enabled.",
                },
            ],
            "compliance_violations": ["PCI-DSS 3.4", "GDPR Article 32", "SOC2 CC6.1", "AWS CIS Benchmark 2.1.1"],
            "risk_score": 9.2,
        },
    },
    "security-group.tf": {
        "file": "security-group.tf",
        "ai_analysis": {
            "summary": "This Terraform configuration defines a security group with a single critical vulnerability: unrestricted network access from the entire internet.",
            "issues_found": [
                {
                    "issue": "Unrestricted Ingress on All Ports",
                    "severity": "CRITICAL",
                    "explanation": "The ingress rule on lines 7-13 uses protocol '-1' (all protocols), port range 0-0 (all ports), and cidr_blocks '0.0.0.0/0' (entire internet). This is the network equivalent of removing all locks from every door in the building.",
                    "impact": "Every service running on these instances is exposed: SSH (22), database ports (5432/3306), debug endpoints, admin panels. Attackers can directly probe for vulnerabilities, attempt brute-force logins, or exploit any unpatched service.",
                    "recommendation": "Replace the single permissive rule with specific rules for required ports only (80/443 for HTTP/HTTPS), restricted to the VPC CIDR block. Add separate rules for SSH access from a bastion host only.",
                },
            ],
            "compliance_violations": ["AWS CIS Benchmark 4.1", "SOC2 CC6.6", "PCI-DSS 1.3"],
            "risk_score": 9.5,
        },
    },
    "deployment.yaml": {
        "file": "deployment.yaml",
        "ai_analysis": {
            "summary": "This Kubernetes deployment has three significant security and reliability issues that would be flagged by any production-readiness review.",
            "issues_found": [
                {
                    "issue": "Container Runs as Root with Privileged Mode",
                    "severity": "CRITICAL",
                    "explanation": "Lines 32-34 set runAsUser: 0 (root) and privileged: true. This gives the container full access to the host kernel. If an attacker exploits a vulnerability in the application (e.g., remote code execution in a dependency), they immediately have root access to the underlying node.",
                    "impact": "A container escape gives full cluster compromise. The attacker can access secrets, move laterally to other pods, and potentially access the cloud provider's metadata service for further privilege escalation.",
                    "recommendation": "Set runAsNonRoot: true, runAsUser: 1000 (application user), readOnlyRootFilesystem: true, and allowPrivilegeEscalation: false.",
                },
                {
                    "issue": "No Resource Limits Defined",
                    "severity": "HIGH",
                    "explanation": "The container spec has no resources.requests or resources.limits. Without limits, a single pod can consume all CPU and memory on a node.",
                    "impact": "A memory leak in the order-api can trigger OOMKiller on the node, killing pods from other services. During peak hours (Friday dinner rush), this could cascade across the cluster.",
                    "recommendation": "Add resources.requests (cpu: 250m, memory: 256Mi) and resources.limits (cpu: 1000m, memory: 512Mi) based on observed baseline usage.",
                },
                {
                    "issue": "No Readiness or Liveness Probes",
                    "severity": "HIGH",
                    "explanation": "The deployment has no health check probes. Kubernetes relies on probes to determine if a pod is ready to receive traffic (readiness) and if it is still alive (liveness).",
                    "impact": "If a pod crashes or enters a deadlock state, Kubernetes continues routing traffic to it. Users see 502/504 errors for the entire duration until someone manually intervenes. Self-healing is completely disabled.",
                    "recommendation": "Add a readinessProbe (httpGet on /healthz, initialDelaySeconds: 5, periodSeconds: 10) and a livenessProbe (httpGet on /healthz, initialDelaySeconds: 15, periodSeconds: 20).",
                },
            ],
            "compliance_violations": ["CIS Kubernetes Benchmark 5.2.1", "CIS Kubernetes Benchmark 5.2.6", "Pod Security Standards - Restricted"],
            "risk_score": 8.8,
        },
    },
}



MOCK_VALIDATIONS: Dict[str, Dict] = {
    "s3-bucket.tf": {
        "terraform_validate": {"valid": True, "error_count": 0, "warning_count": 0, "errors": []},
        "tfsec_results": {
            "passed": 5,
            "failed": 0,
            "findings": [],
        },
        "overall": "PASS",
    },
    "security-group.tf": {
        "terraform_validate": {"valid": True, "error_count": 0, "warning_count": 0, "errors": []},
        "tfsec_results": {
            "passed": 4,
            "failed": 0,
            "findings": [],
        },
        "overall": "PASS",
    },
    "deployment.yaml": {
        "kubectl_validate": {"valid": True, "error_count": 0, "errors": []},
        "kubesec_results": {
            "passed": 6,
            "failed": 0,
            "score": 9,
            "findings": [],
        },
        "overall": "PASS",
    },
}


INFRA_CONFIGS_DIR = os.environ.get("INFRA_CONFIGS_DIR", "/app/infra-configs")


def _load_file_content(file_id: str, variant: str = "broken") -> str:
    filepath = os.path.join(INFRA_CONFIGS_DIR, variant, file_id)
    try:
        with open(filepath, "r") as f:
            return f.read()
    except FileNotFoundError:
        return f"# File not found: {filepath}"


def estimate_tokens(text: str) -> int:
    return max(1, len(text) // 4)


def _filter_bugs_by_severity(bugs: List[Dict]) -> List[Dict]:
    if SCAN_SEVERITY == "ALL":
        return bugs
    allowed = [s.strip() for s in SCAN_SEVERITY.split(",")]
    return [b for b in bugs if b["severity"] in allowed]


FIX_QUALITY_RUBRIC = {
    "s3-bucket.tf": {
        "completeness": {"score": 1.0, "detail": "All 2 findings addressed: SSE-KMS encryption added, public ACL removed + public access block added"},
        "security_hardening": {"score": 0.95, "detail": "KMS encryption with dedicated key, explicit public access block with all four deny flags"},
        "compliance_coverage": {"score": 1.0, "detail": "Satisfies PCI-DSS 3.4 (encryption at rest), GDPR Art 32 (technical safeguards), SOC2 CC6.1 (access controls), CIS AWS 2.1.1"},
        "best_practices": {"score": 0.9, "detail": "Follows AWS Well-Architected Security pillar; uses dedicated KMS key rather than aws/s3 default; explicit bucket ownership controls"},
        "no_regressions": {"score": 1.0, "detail": "Fix does not remove any existing required functionality; bucket tags and versioning preserved"},
    },
    "security-group.tf": {
        "completeness": {"score": 1.0, "detail": "All 1 finding addressed: unrestricted ingress replaced with specific port/CIDR rules"},
        "security_hardening": {"score": 0.95, "detail": "Ingress restricted to ports 80 and 443 only, sourced from VPC CIDR (10.0.0.0/16) instead of 0.0.0.0/0"},
        "compliance_coverage": {"score": 1.0, "detail": "Satisfies CIS AWS 4.1 (no unrestricted ingress), SOC2 CC6.6 (network boundaries), NIST 800-53 SC-7"},
        "best_practices": {"score": 0.85, "detail": "Follows least-privilege networking; separate rules per port; descriptive rule names; egress allows outbound (standard for application servers)"},
        "no_regressions": {"score": 1.0, "detail": "HTTP/HTTPS traffic still allowed for application function; no service disruption"},
    },
    "deployment.yaml": {
        "completeness": {"score": 1.0, "detail": "All 3 findings addressed: non-root user, resource limits, health probes"},
        "security_hardening": {"score": 0.95, "detail": "runAsNonRoot: true, runAsUser: 1000, readOnlyRootFilesystem: true, allowPrivilegeEscalation: false"},
        "compliance_coverage": {"score": 1.0, "detail": "Satisfies CIS Kubernetes 5.2.6 (non-root), Pod Security Standards (restricted), SOC2 CC6.1"},
        "best_practices": {"score": 0.9, "detail": "Resource requests and limits set, liveness and readiness probes with appropriate thresholds, security context follows defense-in-depth"},
        "no_regressions": {"score": 1.0, "detail": "Application functionality preserved; container image and port unchanged; probes target application health endpoint"},
    },
}


def _compute_quality_score(file_id: str) -> Dict:
    rubric = FIX_QUALITY_RUBRIC.get(file_id, {})
    if not rubric:
        return {"overall_score": 0.0, "dimensions": {}, "grade": "N/A"}

    dimensions = {}
    total = 0.0
    for dimension, data in rubric.items():
        dimensions[dimension] = data
        total += data["score"]

    overall = round(total / len(rubric), 2) if rubric else 0.0

    if overall >= 0.95:
        grade = "A"
    elif overall >= 0.85:
        grade = "A-"
    elif overall >= 0.75:
        grade = "B"
    elif overall >= 0.65:
        grade = "C"
    else:
        grade = "D"

    return {
        "overall_score": overall,
        "grade": grade,
        "dimensions": dimensions,
        "interpretation": {
            "A": "Excellent — fix addresses all findings with strong security hardening and full compliance coverage",
            "A-": "Very good — fix addresses all findings with minor best-practice improvements possible",
            "B": "Good — fix addresses most findings but may miss some hardening or compliance requirements",
            "C": "Adequate — fix addresses core findings but has gaps in hardening or compliance",
            "D": "Insufficient — fix is incomplete or introduces regressions",
        }[grade],
    }


def _build_guided_fix(file_id: str, diagnosis: Dict) -> Dict:
    issues = diagnosis["ai_analysis"]["issues_found"]
    steps = []
    for i, issue in enumerate(issues, 1):
        steps.append({
            "step": i,
            "issue": issue["issue"],
            "severity": issue["severity"],
            "what_to_change": issue["recommendation"],
            "why": issue["explanation"],
        })
    return {
        "mode": "guided",
        "description": "Step-by-step fix instructions — apply each change manually to learn the remediation pattern",
        "steps": steps,
        "fixed_config": _load_file_content(file_id, "fixed"),
        "total_steps": len(steps),
    }


def _build_auto_fix(file_id: str, diagnosis: Dict) -> Dict:
    return {
        "mode": "auto",
        "description": "Complete fixed configuration — ready to apply directly",
        "fixed_config": _load_file_content(file_id, "fixed"),
        "changes_applied": len(diagnosis["ai_analysis"]["issues_found"]),
    }


@app.get("/health")
def health():
    total_bugs = sum(len(f["bugs"]) for f in INFRA_FILES.values())
    return {
        "ok": True,
        "service": SERVICE,
        "mode": RCA_MODE,
        "infra_files": len(INFRA_FILES),
        "total_bugs": total_bugs,
        "scan_severity_filter": SCAN_SEVERITY,
        "fix_mode": FIX_MODE,
        "timestamp": datetime.utcnow().isoformat() + "Z",
    }


@app.get("/config")
def config():
    total_bugs = sum(len(f["bugs"]) for f in INFRA_FILES.values())
    bug_severities = {}
    for f in INFRA_FILES.values():
        for b in f["bugs"]:
            bug_severities[b["severity"]] = bug_severities.get(b["severity"], 0) + 1

    FILES_TOTAL.labels(service=SERVICE).set(len(INFRA_FILES))
    BUGS_TOTAL_GAUGE.labels(service=SERVICE).set(total_bugs)
    SCAN_SEVERITY_GAUGE.labels(service=SERVICE, filter=SCAN_SEVERITY).set(1)

    return {
        "mode": RCA_MODE,
        "openai_model": OPENAI_MODEL,
        "scan_severity_filter": SCAN_SEVERITY,
        "fix_mode": FIX_MODE,
        "infra_files": len(INFRA_FILES),
        "total_bugs": total_bugs,
        "bug_severity_breakdown": bug_severities,
        "files": list(INFRA_FILES.keys()),
    }


@app.get("/infra/files")
def list_infra_files():
    files = []
    for fid, fdata in INFRA_FILES.items():
        filtered_bugs = _filter_bugs_by_severity(fdata["bugs"])
        files.append({
            "id": fid,
            "type": fdata["type"],
            "description": fdata["description"],
            "component": fdata["component"],
            "bug_count": len(filtered_bugs),
            "severities": list(set(b["severity"] for b in filtered_bugs)),
        })

    total_filtered = sum(f["bug_count"] for f in files)
    return {
        "total_files": len(files),
        "total_bugs": total_filtered,
        "severity_filter": SCAN_SEVERITY,
        "files": files,
    }


@app.get("/infra/files/{file_id}")
def get_infra_file(file_id: str):
    if file_id not in INFRA_FILES:
        raise HTTPException(status_code=404, detail=f"File '{file_id}' not found. Use GET /infra/files to see available files.")

    fdata = INFRA_FILES[file_id]
    content = _load_file_content(file_id, "broken")
    lines = content.strip().split("\n")

    return {
        "file": {
            "id": file_id,
            "type": fdata["type"],
            "description": fdata["description"],
            "component": fdata["component"],
            "line_count": len(lines),
            "content": content,
        },
        "note": "This is the BROKEN version with intentional security/reliability bugs. Use POST /infra/scan to find them.",
    }


class ScanRequest(BaseModel):
    file_id: Optional[str] = None


@app.post("/infra/scan")
def scan_infra(req: ScanRequest):
    global _scans_count

    file_id = req.file_id
    if file_id and file_id not in INFRA_FILES:
        raise HTTPException(status_code=404, detail=f"File '{file_id}' not found.")

    files_to_scan = [file_id] if file_id else list(INFRA_FILES.keys())
    all_findings = []

    for fid in files_to_scan:
        fdata = INFRA_FILES[fid]
        filtered_bugs = _filter_bugs_by_severity(fdata["bugs"])

        for bug in filtered_bugs:
            finding = {
                "file": fid,
                "rule_id": bug["tfsec_rule"],
                "severity": bug["severity"],
                "title": bug["title"],
                "description": bug["description"],
                "location": f"{fid}:{bug['line']}",
                "cwe": bug["cwe"],
                "fix_summary": bug["fix_summary"],
            }
            all_findings.append(finding)
            SCAN_OPS.labels(service=SERVICE, file=fid, severity=bug["severity"]).inc()
            BUGS_FOUND.labels(service=SERVICE, severity=bug["severity"]).inc()

    _scans_count += 1
    SCANS_RUN_GAUGE.labels(service=SERVICE).set(_scans_count)

    severity_summary = {}
    for f in all_findings:
        severity_summary[f["severity"]] = severity_summary.get(f["severity"], 0) + 1

    return {
        "scan": {
            "files_scanned": len(files_to_scan),
            "total_findings": len(all_findings),
            "severity_filter": SCAN_SEVERITY,
            "severity_summary": severity_summary,
            "findings": all_findings,
            "scanners_used": list(set(
                "tfsec v1.28 (simulated)" if INFRA_FILES[f]["type"] == "terraform" else "kubesec v2.14 (simulated)"
                for f in files_to_scan
            )),
        },
        "interpretation": {
            "CRITICAL": "Must fix before deployment — active security risk",
            "HIGH": "Fix within current sprint — significant risk",
            "MEDIUM": "Plan for next sprint — moderate risk",
            "LOW": "Address when convenient — minimal risk",
        },
        "next_step": "Use POST /infra/diagnose with a file_id to get AI-powered analysis of the issues",
    }


class DiagnoseRequest(BaseModel):
    file_id: str


@app.post("/infra/diagnose")
def diagnose_infra(req: DiagnoseRequest):
    global _diagnoses_count

    if req.file_id not in INFRA_FILES:
        raise HTTPException(status_code=404, detail=f"File '{req.file_id}' not found.")

    if RCA_MODE != "mock":
        api_key = os.environ.get("OPENAI_API_KEY", "")
        if not api_key:
            raise HTTPException(
                status_code=501,
                detail="Live mode (RCA_MODE=llm) requires OPENAI_API_KEY. Set it in .env and restart, or use RCA_MODE=mock.",
            )
        logger.info("Live LLM mode not yet implemented — falling back to mock for this lab version")

    diagnosis = MOCK_DIAGNOSES[req.file_id]
    content = _load_file_content(req.file_id, "broken")

    prompt_tokens = estimate_tokens(content) + 200
    completion_tokens = estimate_tokens(json.dumps(diagnosis)) + 100
    TOKEN_ESTIMATE.labels(service=SERVICE, direction="prompt").inc(prompt_tokens)
    TOKEN_ESTIMATE.labels(service=SERVICE, direction="completion").inc(completion_tokens)

    DIAGNOSE_OPS.labels(service=SERVICE, file=req.file_id).inc()
    _diagnoses_count += 1
    DIAGNOSES_RUN_GAUGE.labels(service=SERVICE).set(_diagnoses_count)

    return {
        "ok": True,
        "diagnosis": diagnosis,
        "mode": RCA_MODE,
        "model": OPENAI_MODEL,
        "tokens_used": {
            "prompt": prompt_tokens,
            "completion": completion_tokens,
            "total": prompt_tokens + completion_tokens,
        },
        "next_step": f"Use POST /infra/fix with file_id='{req.file_id}' to generate the corrected configuration",
    }


class FixRequest(BaseModel):
    file_id: str


@app.post("/infra/fix")
def fix_infra(req: FixRequest):
    global _fixes_count

    if req.file_id not in INFRA_FILES:
        raise HTTPException(status_code=404, detail=f"File '{req.file_id}' not found.")

    if RCA_MODE != "mock":
        api_key = os.environ.get("OPENAI_API_KEY", "")
        if not api_key:
            raise HTTPException(
                status_code=501,
                detail="Live mode (RCA_MODE=llm) requires OPENAI_API_KEY. Set it in .env and restart, or use RCA_MODE=mock.",
            )
        logger.info("Live LLM mode not yet implemented — falling back to mock for this lab version")

    diagnosis = MOCK_DIAGNOSES[req.file_id]

    if FIX_MODE == "guided":
        fix_result = _build_guided_fix(req.file_id, diagnosis)
    else:
        fix_result = _build_auto_fix(req.file_id, diagnosis)

    prompt_tokens = estimate_tokens(json.dumps(diagnosis)) + 150
    completion_tokens = estimate_tokens(fix_result.get("fixed_config", "")) + 100
    TOKEN_ESTIMATE.labels(service=SERVICE, direction="prompt").inc(prompt_tokens)
    TOKEN_ESTIMATE.labels(service=SERVICE, direction="completion").inc(completion_tokens)

    FIX_OPS.labels(service=SERVICE, file=req.file_id).inc()
    _fixes_count += 1
    FIXES_RUN_GAUGE.labels(service=SERVICE).set(_fixes_count)

    quality = _compute_quality_score(req.file_id)

    return {
        "ok": True,
        "fix": fix_result,
        "quality_score": quality,
        "file_id": req.file_id,
        "mode": RCA_MODE,
        "fix_mode": FIX_MODE,
        "model": OPENAI_MODEL,
        "tokens_used": {
            "prompt": prompt_tokens,
            "completion": completion_tokens,
            "total": prompt_tokens + completion_tokens,
        },
        "next_step": f"Use POST /infra/validate with file_id='{req.file_id}' to verify the fix passes security checks",
    }


class ValidateRequest(BaseModel):
    file_id: str


@app.post("/infra/validate")
def validate_infra(req: ValidateRequest):
    global _validations_count

    if req.file_id not in INFRA_FILES:
        raise HTTPException(status_code=404, detail=f"File '{req.file_id}' not found.")

    fdata = INFRA_FILES[req.file_id]
    validation = MOCK_VALIDATIONS[req.file_id]
    fixed_content = _load_file_content(req.file_id, "fixed")

    original_bugs = fdata["bugs"]
    bugs_fixed = []
    for bug in original_bugs:
        bugs_fixed.append({
            "bug_id": bug["id"],
            "title": bug["title"],
            "severity": bug["severity"],
            "status": "FIXED",
        })

    result = validation["overall"]
    VALIDATE_OPS.labels(service=SERVICE, file=req.file_id, result=result).inc()
    _validations_count += 1
    VALIDATIONS_RUN_GAUGE.labels(service=SERVICE).set(_validations_count)

    response = {
        "ok": True,
        "validation": {
            "file": req.file_id,
            "overall_result": result,
            "bugs_addressed": bugs_fixed,
            "fixed_content_preview": fixed_content[:500] + ("..." if len(fixed_content) > 500 else ""),
        },
    }

    if fdata["type"] == "terraform":
        response["validation"]["terraform_validate"] = validation["terraform_validate"]
        response["validation"]["tfsec_results"] = validation["tfsec_results"]
    else:
        response["validation"]["kubectl_validate"] = validation.get("kubectl_validate", {})
        response["validation"]["kubesec_results"] = validation.get("kubesec_results", {})

    response["comparison"] = {
        "before": f"{len(original_bugs)} security/reliability issues",
        "after": f"0 issues — all {len(original_bugs)} bugs fixed",
        "tools_used": "tfsec + terraform validate" if fdata["type"] == "terraform" else "kubesec + kubectl validate",
    }

    return response


class CIReviewRequest(BaseModel):
    file_id: Optional[str] = None
    pr_title: Optional[str] = "fix: remediate infrastructure security findings"


@app.post("/infra/ci-review")
def ci_review(req: CIReviewRequest):
    global _ci_reviews_count

    files_to_review = [req.file_id] if req.file_id else list(INFRA_FILES.keys())
    for fid in files_to_review:
        if fid not in INFRA_FILES:
            raise HTTPException(status_code=404, detail=f"File '{fid}' not found.")

    if RCA_MODE != "mock":
        api_key = os.environ.get("OPENAI_API_KEY", "")
        if not api_key:
            raise HTTPException(
                status_code=501,
                detail="Live mode (RCA_MODE=llm) requires OPENAI_API_KEY. Set it in .env and restart, or use RCA_MODE=mock.",
            )

    pipeline_steps = [
        {
            "step": 1,
            "name": "checkout",
            "status": "PASSED",
            "duration_seconds": 3,
            "description": "Check out repository code",
        },
        {
            "step": 2,
            "name": "terraform-fmt",
            "status": "PASSED",
            "duration_seconds": 2,
            "description": "Verify Terraform formatting",
        },
        {
            "step": 3,
            "name": "terraform-validate",
            "status": "PASSED",
            "duration_seconds": 5,
            "description": "Validate Terraform syntax and configuration",
        },
        {
            "step": 4,
            "name": "tfsec-scan",
            "status": "PASSED",
            "duration_seconds": 12,
            "description": "Run tfsec security scanner — 0 findings",
        },
        {
            "step": 5,
            "name": "kubesec-scan",
            "status": "PASSED",
            "duration_seconds": 8,
            "description": "Run kubesec on Kubernetes manifests — score 9/10",
        },
        {
            "step": 6,
            "name": "ai-review",
            "status": "APPROVED",
            "duration_seconds": 15,
            "description": "AI reviewer analyzed changes — all fixes verified correct",
            "ai_comments": [c for c in [
                {
                    "file": "s3-bucket.tf",
                    "comment": "Encryption and public access block correctly added. KMS with bucket_key_enabled is cost-efficient.",
                    "verdict": "APPROVED",
                },
                {
                    "file": "security-group.tf",
                    "comment": "Ingress properly restricted to VPC CIDR on ports 80/443 only. Good practice.",
                    "verdict": "APPROVED",
                },
                {
                    "file": "deployment.yaml",
                    "comment": "Security context hardened, resource limits added, readiness/liveness probes configured. Pod Security Standards Restricted compliant.",
                    "verdict": "APPROVED",
                },
            ] if c["file"] in files_to_review],
        },
    ]

    total_duration = sum(s["duration_seconds"] for s in pipeline_steps)
    all_passed = all(s["status"] in ("PASSED", "APPROVED") for s in pipeline_steps)
    overall = "APPROVED" if all_passed else "FAILED"

    CI_REVIEW_OPS.labels(service=SERVICE, result=overall).inc()
    _ci_reviews_count += 1
    CI_REVIEWS_GAUGE.labels(service=SERVICE).set(_ci_reviews_count)

    return {
        "ok": True,
        "ci_review": {
            "pr_title": req.pr_title,
            "files_reviewed": files_to_review,
            "overall_result": overall,
            "pipeline_steps": pipeline_steps,
            "total_duration_seconds": total_duration,
            "github_actions_workflow": "infra-security-review.yml",
        },
        "mode": RCA_MODE,
        "workflow_yaml": {
            "name": "Infrastructure Security Review",
            "on": "pull_request",
            "jobs": {
                "security-review": {
                    "runs-on": "ubuntu-latest",
                    "steps": [
                        "checkout",
                        "terraform fmt -check",
                        "terraform validate",
                        "tfsec --format json",
                        "kubesec scan deployment.yaml",
                        "ai-review (GPT-4o analysis of diff)",
                    ],
                },
            },
        },
        "comparison": {
            "manual_review": "2-4 hours, inconsistent coverage, reviewer fatigue on large PRs",
            "automated_ci": f"{total_duration} seconds, consistent checks, AI catches subtle issues",
            "improvement": f"{(2 * 3600) // total_duration}x faster with broader coverage",
        },
    }


@app.get("/stats")
def stats():
    total_bugs = sum(len(f["bugs"]) for f in INFRA_FILES.values())
    severity_breakdown = {}
    for f in INFRA_FILES.values():
        for b in f["bugs"]:
            severity_breakdown[b["severity"]] = severity_breakdown.get(b["severity"], 0) + 1

    file_summary = {}
    for fid, fdata in INFRA_FILES.items():
        file_summary[fid] = {
            "type": fdata["type"],
            "component": fdata["component"],
            "bug_count": len(fdata["bugs"]),
        }

    quality_summary = {}
    for fid in INFRA_FILES:
        qs = _compute_quality_score(fid)
        quality_summary[fid] = {"overall_score": qs["overall_score"], "grade": qs["grade"]}

    return {
        "total_files": len(INFRA_FILES),
        "total_bugs": total_bugs,
        "severity_breakdown": severity_breakdown,
        "file_summary": file_summary,
        "fix_quality_scores": quality_summary,
        "operations": {
            "scans_run": _scans_count,
            "diagnoses_run": _diagnoses_count,
            "fixes_generated": _fixes_count,
            "validations_run": _validations_count,
            "ci_reviews_run": _ci_reviews_count,
        },
        "scan_severity_filter": SCAN_SEVERITY,
        "fix_mode": FIX_MODE,
    }


@app.get("/metrics")
def metrics():
    FILES_TOTAL.labels(service=SERVICE).set(len(INFRA_FILES))
    total_bugs = sum(len(f["bugs"]) for f in INFRA_FILES.values())
    BUGS_TOTAL_GAUGE.labels(service=SERVICE).set(total_bugs)
    SCANS_RUN_GAUGE.labels(service=SERVICE).set(_scans_count)
    DIAGNOSES_RUN_GAUGE.labels(service=SERVICE).set(_diagnoses_count)
    FIXES_RUN_GAUGE.labels(service=SERVICE).set(_fixes_count)
    VALIDATIONS_RUN_GAUGE.labels(service=SERVICE).set(_validations_count)
    CI_REVIEWS_GAUGE.labels(service=SERVICE).set(_ci_reviews_count)
    SCAN_SEVERITY_GAUGE.labels(service=SERVICE, filter=SCAN_SEVERITY).set(1)

    return PlainTextResponse(
        content=generate_latest().decode("utf-8"),
        media_type=CONTENT_TYPE_LATEST,
    )


@app.on_event("startup")
def startup_event():
    logger.info(
        f"Infra Fix Gateway started — "
        f"{len(INFRA_FILES)} files, "
        f"{sum(len(f['bugs']) for f in INFRA_FILES.values())} bugs, "
        f"mode={RCA_MODE}, "
        f"scan_severity={SCAN_SEVERITY}, "
        f"fix_mode={FIX_MODE}"
    )
