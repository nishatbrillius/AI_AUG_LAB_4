#!/usr/bin/env bash
set -euo pipefail

BASE_URL="${1:-http://localhost:7000}"
PASS=0
FAIL=0

check() {
  local desc="$1"
  local result="$2"
  if [ "$result" = "true" ]; then
    echo "  PASS  $desc"
    PASS=$((PASS + 1))
  else
    echo "  FAIL  $desc"
    FAIL=$((FAIL + 1))
  fi
}

echo "=== Lab 4: AI Infrastructure Fix — Smoke Test ==="
echo "Target: $BASE_URL"
echo ""

echo "--- Waiting for service readiness ---"
for i in $(seq 1 30); do
  if curl -sf "$BASE_URL/health" > /dev/null 2>&1; then
    echo "  Service ready after ${i}s"
    break
  fi
  if [ "$i" -eq 30 ]; then
    echo "  FAIL: Service not ready after 30s"
    exit 1
  fi
  sleep 1
done
echo ""

echo "--- Health & Config ---"
HEALTH=$(curl -sf "$BASE_URL/health" 2>/dev/null || echo '{}')
check "Health endpoint returns ok" \
  "$(echo "$HEALTH" | python3 -c "import sys,json; print(str(json.load(sys.stdin).get('ok',False)).lower())" 2>/dev/null || echo false)"
check "Service mode is mock" \
  "$(echo "$HEALTH" | python3 -c "import sys,json; print(str(json.load(sys.stdin).get('mode','')=='mock').lower())" 2>/dev/null || echo false)"
check "Has 3 infra files" \
  "$(echo "$HEALTH" | python3 -c "import sys,json; print(str(json.load(sys.stdin).get('infra_files',0)==3).lower())" 2>/dev/null || echo false)"
check "Has 6 total bugs" \
  "$(echo "$HEALTH" | python3 -c "import sys,json; print(str(json.load(sys.stdin).get('total_bugs',0)==6).lower())" 2>/dev/null || echo false)"

echo ""
echo "--- File Listing ---"
FILES=$(curl -sf "$BASE_URL/infra/files" 2>/dev/null || echo '{}')
check "GET /infra/files returns 3 files" \
  "$(echo "$FILES" | python3 -c "import sys,json; print(str(json.load(sys.stdin).get('total_files',0)==3).lower())" 2>/dev/null || echo false)"
check "Total bugs is 6" \
  "$(echo "$FILES" | python3 -c "import sys,json; print(str(json.load(sys.stdin).get('total_bugs',0)==6).lower())" 2>/dev/null || echo false)"

echo ""
echo "--- File Detail ---"
DETAIL=$(curl -sf "$BASE_URL/infra/files/s3-bucket.tf" 2>/dev/null || echo '{}')
check "GET /infra/files/s3-bucket.tf returns file content" \
  "$(echo "$DETAIL" | python3 -c "import sys,json; d=json.load(sys.stdin); print(str('file' in d and 'content' in d.get('file',{})).lower())" 2>/dev/null || echo false)"

echo ""
echo "--- Scan ---"
SCAN=$(curl -sf -X POST "$BASE_URL/infra/scan" \
  -H "Content-Type: application/json" \
  -d '{"file_id":"s3-bucket.tf"}' 2>/dev/null || echo '{}')
check "POST /infra/scan returns findings" \
  "$(echo "$SCAN" | python3 -c "import sys,json; d=json.load(sys.stdin); print(str(d.get('scan',{}).get('total_findings',0)>0).lower())" 2>/dev/null || echo false)"

SCAN_ALL=$(curl -sf -X POST "$BASE_URL/infra/scan" \
  -H "Content-Type: application/json" \
  -d '{}' 2>/dev/null || echo '{}')
check "Full scan finds 6 bugs across all files" \
  "$(echo "$SCAN_ALL" | python3 -c "import sys,json; d=json.load(sys.stdin); print(str(d.get('scan',{}).get('total_findings',0)==6).lower())" 2>/dev/null || echo false)"

echo ""
echo "--- Diagnose ---"
DIAG=$(curl -sf -X POST "$BASE_URL/infra/diagnose" \
  -H "Content-Type: application/json" \
  -d '{"file_id":"security-group.tf"}' 2>/dev/null || echo '{}')
check "POST /infra/diagnose returns ok" \
  "$(echo "$DIAG" | python3 -c "import sys,json; print(str(json.load(sys.stdin).get('ok',False)).lower())" 2>/dev/null || echo false)"
check "Diagnosis includes AI analysis" \
  "$(echo "$DIAG" | python3 -c "import sys,json; d=json.load(sys.stdin); print(str('ai_analysis' in d.get('diagnosis',{})).lower())" 2>/dev/null || echo false)"

echo ""
echo "--- Fix ---"
FIX=$(curl -sf -X POST "$BASE_URL/infra/fix" \
  -H "Content-Type: application/json" \
  -d '{"file_id":"deployment.yaml"}' 2>/dev/null || echo '{}')
check "POST /infra/fix returns ok" \
  "$(echo "$FIX" | python3 -c "import sys,json; print(str(json.load(sys.stdin).get('ok',False)).lower())" 2>/dev/null || echo false)"
check "Fix includes fixed_config" \
  "$(echo "$FIX" | python3 -c "import sys,json; d=json.load(sys.stdin); print(str('fixed_config' in d.get('fix',{})).lower())" 2>/dev/null || echo false)"

echo ""
echo "--- Validate ---"
VAL=$(curl -sf -X POST "$BASE_URL/infra/validate" \
  -H "Content-Type: application/json" \
  -d '{"file_id":"s3-bucket.tf"}' 2>/dev/null || echo '{}')
check "POST /infra/validate returns ok" \
  "$(echo "$VAL" | python3 -c "import sys,json; print(str(json.load(sys.stdin).get('ok',False)).lower())" 2>/dev/null || echo false)"
check "Validation result is PASS" \
  "$(echo "$VAL" | python3 -c "import sys,json; d=json.load(sys.stdin); print(str(d.get('validation',{}).get('overall_result','')=='PASS').lower())" 2>/dev/null || echo false)"

echo ""
echo "--- CI Review ---"
CI=$(curl -sf -X POST "$BASE_URL/infra/ci-review" \
  -H "Content-Type: application/json" \
  -d '{}' 2>/dev/null || echo '{}')
check "POST /infra/ci-review returns ok" \
  "$(echo "$CI" | python3 -c "import sys,json; print(str(json.load(sys.stdin).get('ok',False)).lower())" 2>/dev/null || echo false)"
check "CI review is APPROVED" \
  "$(echo "$CI" | python3 -c "import sys,json; d=json.load(sys.stdin); print(str(d.get('ci_review',{}).get('overall_result','')=='APPROVED').lower())" 2>/dev/null || echo false)"

echo ""
echo "--- Stats ---"
STATS=$(curl -sf "$BASE_URL/stats" 2>/dev/null || echo '{}')
check "GET /stats returns file count" \
  "$(echo "$STATS" | python3 -c "import sys,json; d=json.load(sys.stdin); print(str(d.get('total_files',0)==3).lower())" 2>/dev/null || echo false)"

echo ""
echo "--- Metrics ---"
METRICS=$(curl -sf "$BASE_URL/metrics" 2>/dev/null || echo '')
check "GET /metrics returns Prometheus metrics" \
  "$(echo "$METRICS" | python3 -c "import sys; content=sys.stdin.read(); print(str('infra_files_total' in content).lower())" 2>/dev/null || echo false)"

echo ""
echo "================================"
echo "Results: $PASS passed, $FAIL failed ($(( PASS + FAIL )) total)"
echo "================================"

if [ "$FAIL" -gt 0 ]; then
  exit 1
fi
echo "All smoke tests passed!"
