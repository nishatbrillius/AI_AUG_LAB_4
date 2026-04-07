# Lab 4: AI-Generated Infrastructure Fix

Use AI to find and fix real infrastructure security bugs in Terraform and Kubernetes configs, validate the fixes programmatically, and automate the review workflow in CI.

## Quick Start

```bash
cd lab4-ai-infra-fix
docker compose up -d --build
curl -s http://localhost:7000/health | python3 -m json.tool
```

## What You Will Do

1. Examine 3 broken infrastructure config files (2 Terraform, 1 Kubernetes)
2. Run simulated security scans (tfsec/kubesec) to find 6 bugs
3. Use AI (mock) to diagnose each bug with detailed explanations
4. Generate AI-powered fixes (guided step-by-step or auto mode)
5. Validate fixes pass security checks
6. Simulate a GitHub Actions CI review pipeline

## Ports

| Service | Port | URL |
|---------|------|-----|
| Infra Fix Gateway | 7000 | http://localhost:7000 |
| Prometheus | 9090 | http://localhost:9090 |
| Grafana | 3000 | http://localhost:3000 (admin/admin) |

## The 6 Bugs

| Bug | File | Severity | Issue |
|-----|------|----------|-------|
| BUG-001 | s3-bucket.tf | CRITICAL | No server-side encryption |
| BUG-002 | s3-bucket.tf | HIGH | Public-read ACL |
| BUG-003 | security-group.tf | CRITICAL | Unrestricted ingress 0.0.0.0/0 |
| BUG-004 | deployment.yaml | CRITICAL | Container runs as root + privileged |
| BUG-005 | deployment.yaml | HIGH | No resource limits |
| BUG-006 | deployment.yaml | HIGH | No readiness/liveness probes |

## Mode

Runs entirely in **mock mode** — no API keys, cloud accounts, or real infrastructure needed.

## Full Instructions

See `docs/instructions.md` for the complete 6-part lab guide.
