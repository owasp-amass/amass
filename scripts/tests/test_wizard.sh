#!/usr/bin/env bash
#
# tests/test_wizard.sh — Comprehensive test suite for amass_wizard.sh
#
# Usage:
#   ./tests/test_wizard.sh          # offline unit, integration, import, & mock-API tests
#   ./tests/test_wizard.sh --live   # also probe real internet APIs with dummy keys
#
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
WIZARD="$ROOT_DIR/amass_wizard.sh"
RUN_LIVE=false
[[ "${1:-}" == "--live" ]] && RUN_LIVE=true

pass() { printf "  \033[32m✔\033[0m %s\n" "$1"; }
fail_test() { printf "  \033[31m✘ FAILED:\033[0m %s\n" "$1" >&2; exit 1; }
assert_eq() {
  local got="$1" want="$2" msg="${3:-assertion}"
  if [[ "$got" != "$want" ]]; then
    fail_test "$msg (got '$got', expected '$want')"
  fi
}

echo "== Syntax checks =="
bash -n "$WIZARD"
pass "bash -n syntax check"
if [[ -x /bin/bash ]]; then
  /bin/bash -n "$WIZARD"
  pass "/bin/bash -n syntax check ($(/bin/bash --version | head -1))"
fi

# Core test runner parameterized by shell binary so we test both Bash 3.2 and 5.x.
run_core_suite() {
  local sh_bin="$1"
  echo
  echo "== Unit, YAML, Rotation, Scope & Import suite under $sh_bin =="
  "$sh_bin" -s "$WIZARD" <<'EOS'
set -euo pipefail
WIZARD="$1"

fail_inner() { printf "  ✘ %s\n" "$1" >&2; exit 1; }
assert_eq() {
  [[ "$1" == "$2" ]] || fail_inner "${3:-mismatch}: got '$1', expected '$2'"
}

TMP_ROOT="$(mktemp -d)"
trap 'rm -rf "$TMP_ROOT"' EXIT

export AMASS_CONFIG_DIR="$TMP_ROOT/amass_cfg"
export AMASS_IMPORT_SUBFINDER="$TMP_ROOT/subfinder.yaml"
export AMASS_IMPORT_UNCOVER="$TMP_ROOT/uncover.yaml"
export AMASS_IMPORT_HARVESTER="$TMP_ROOT/harvester.yaml"
export AMASS_IMPORT_BBOT="$TMP_ROOT/bbot.yml"

# Clear any ambient API env vars so tests are hermetic.
unset SHODAN_API_KEY GITHUB_TOKEN GH_TOKEN GITLAB_TOKEN PDCP_API_KEY CHAOS_KEY \
      VIRUSTOTAL_API_KEY VT_API_KEY URLSCAN_API_KEY OTX_API_KEY ALIENVAULT_API_KEY \
      SECURITYTRAILS_API_KEY HUNTER_API_KEY IPINFO_TOKEN IPDATA_API_KEY \
      FULLHUNT_API_KEY NETLAS_API_KEY LEAKIX_API_KEY BINARYEDGE_API_KEY \
      WHOISXML_API_KEY BUILTWITH_API_KEY BEVIGIL_API_KEY ONYPHE_API_KEY \
      QUAKE_TOKEN HACKERTARGET_API_KEY CENSYS_PAT CENSYS_API_TOKEN \
      CENSYS_API_ID CENSYS_API_SECRET FOFA_EMAIL FOFA_KEY

# 1. CLI flags on nonexistent config dir (including empty IMPORT_ITEMS under set -u!)
"$WIZARD" --help | grep -- "--free" >/dev/null
"$WIZARD" --help | grep -- "--import" >/dev/null
"$WIZARD" --check | grep "datasources.yaml missing" >/dev/null
"$WIZARD" --list | grep "Catalog (48 sources" >/dev/null
"$WIZARD" --verify | grep "No configured keys" >/dev/null
"$WIZARD" --import --yes | grep "No new credentials found" >/dev/null

# 2. Source wizard functions
# shellcheck disable=SC1090
source "$WIZARD"

# 3. Catalog integrity (48 unique sources, 14 free)
assert_eq "${#SOURCES[@]}" "48" "catalog total count"
free_cnt=0
for e in "${SOURCES[@]}"; do
  IFS='|' read -r sname sttl surl stype stier <<<"$e"
  [[ -n "$sname" && -n "$sttl" && -n "$surl" && -n "$stype" && -n "$stier" ]] || fail_inner "malformed catalog entry: $e"
  [[ "$stier" == "free" ]] && free_cnt=$((free_cnt + 1))
done
assert_eq "$free_cnt" "14" "free tier source count"

# 4. String & masking helpers
assert_eq "$(mask_key "x")" "****" "mask 1-char"
assert_eq "$(mask_key "abcd")" "****" "mask 4-char"
assert_eq "$(mask_key "abcdef")" "a****f" "mask 6-char"
assert_eq "$(mask_key "1234567890")" "12****90" "mask 10-char"
assert_eq "$(trim_ws $'  hello_key\r\n ')" "hello_key" "trim_ws"
assert_eq "$(urlencode 'a b&c=d?e#f')" "a%20b%26c%3Dd%3Fe%23f" "urlencode"

# 5. Upstream null-placeholder datasources.yaml must report 0 configured
mkdir -p "$AMASS_CONFIG_DIR"
cat >"$DS_CFG" <<'YAML'
datasources:
  - name: Shodan
    ttl: 10080
    creds:
      account:
        apikey: null
  - name: GitHub
    ttl: 4320
    creds:
      accountname:
        apikey: null
  - name: PassiveTotal
    ttl: 10080
    creds:
      account:
        username: null
        apikey: null
YAML
assert_eq "$(configured_count)" "0" "null template configured_count"
assert_eq "$(existing_entry Shodan)" "" "null template existing_entry"

# 6. Fresh-install bootstrap + all 6 credential shapes + special chars
rm -rf "$AMASS_CONFIG_DIR"
tricky_pw="p@ss\"word\\with\$quotes:and#hash'end"
upsert_source "Shodan" 10080 "key" "shodan_key_123456"
upsert_source "Censys" 10080 "keysecret" "censys_pat_token_abcdef" ""
upsert_source "ZoomEye" 1440 "userpass" "user@example.com" "$tricky_pw"
upsert_source "FOFA" 10080 "userkey" "fofa@example.com" "fofa_api_key_9999"
upsert_source "C99" 4320 "dualkey" "c99_key_one_1111" "c99_key_two_2222"
upsert_source "FacebookCT" 4320 "dualapp" "123456789012345" "fb_sec_111111" "987654321098765" "fb_sec_222222"

# Upsert idempotency (replace Shodan, count stays 6)
upsert_source "Shodan" 10080 "key" "shodan_replaced_654321"
assert_eq "$(configured_count)" "6" "configured_count after 6 upserts"

# Verify tricky password & numeric string tag preserved verbatim
got_pw="$(yq -r '.datasources[] | select(.name == "ZoomEye") | .creds.account.password' "$DS_CFG")"
assert_eq "$got_pw" "$tricky_pw" "tricky password YAML round-trip"
fb_tag="$(yq -r '.datasources[] | select(.name == "FacebookCT") | .creds.app1.apikey | tag' "$DS_CFG")"
assert_eq "$fb_tag" "!!str" "numeric Facebook App ID YAML string tag"

# Verify permissions & config.yaml auto-linking
if stat -f "%Lp" "$AMASS_CONFIG_DIR" >/dev/null 2>&1; then
  assert_eq "$(stat -f "%Lp" "$AMASS_CONFIG_DIR")" "700" "dir mode 700"
  assert_eq "$(stat -f "%Lp" "$DS_CFG")" "600" "datasources.yaml mode 600"
  assert_eq "$(stat -f "%Lp" "$MAIN_CFG")" "600" "config.yaml mode 600"
else
  assert_eq "$(stat -c "%a" "$AMASS_CONFIG_DIR")" "700" "dir mode 700"
  assert_eq "$(stat -c "%a" "$DS_CFG")" "600" "datasources.yaml mode 600"
  assert_eq "$(stat -c "%a" "$MAIN_CFG")" "600" "config.yaml mode 600"
fi
assert_eq "$(yq -r '.options.datasources' "$MAIN_CFG")" "./datasources.yaml" "config.yaml auto-link"

# 7. Multi-key rotation (`append_source_cred`)
upsert_source "GitHub" 4320 "key" "ghp_firsttoken1111"
append_source_cred "GitHub" 4320 "key" "ghp_secondtoken2222"
append_source_cred "GitHub" 4320 "key" "ghp_thirdtoken3333"
assert_eq "$(configured_count)" "7" "configured_count deduplicates multi-key GitHub"
gh_slots="$(existing_pairs_all "GitHub" "key" | wc -l | tr -d ' ')"
assert_eq "$gh_slots" "3" "GitHub has 3 rotation accounts"
[[ "$(existing_masked_summary "GitHub")" == *"(3 keys)" ]] || fail_inner "masked summary should report (3 keys)"

# Delete check
delete_source "C99"
assert_eq "$(configured_count)" "6" "configured_count after deleting C99"

# 8. Scope domains & out-of-scope blacklists
add_scope_domain "Example.COM"
add_scope_domain "target.org"
add_scope_domain "example.com" # duplicate
! add_scope_domain "bad domain!"
add_scope_blacklist "dev.example.com"
add_scope_blacklist "oos.example.com"
assert_eq "$(yq -r '.scope.domains | join(",")' "$MAIN_CFG")" "example.com,target.org" "scope domains sorted & unique"
assert_eq "$(yq -r '.scope.blacklist | join(",")' "$MAIN_CFG")" "dev.example.com,oos.example.com" "scope blacklist sorted & unique"
remove_scope_domain "target.org"
remove_scope_blacklist "dev.example.com"
assert_eq "$(yq -r '.scope.domains | join(",")' "$MAIN_CFG")" "example.com" "scope domain removed"
assert_eq "$(yq -r '.scope.blacklist | join(",")' "$MAIN_CFG")" "oos.example.com" "scope blacklist removed"

# 9. End-to-end `--import --yes` across env, subfinder, uncover, theHarvester, and bbot
rm -rf "$AMASS_CONFIG_DIR"
cat >"$AMASS_IMPORT_SUBFINDER" <<'YAML'
github:
  - ghp_sf_token_aaaa1111
  - ghp_sf_token_bbbb2222
intelx:
  - 2.intelx.io:intelx-uuid-key-9999
fofa:
  - recon@example.com:fofa_subfinder_key_8888
censys:
  - censys_id_111:censys_sec_222
YAML

cat >"$AMASS_IMPORT_UNCOVER" <<'YAML'
quake:
  - quake_uncover_token_7777
YAML

cat >"$AMASS_IMPORT_HARVESTER" <<'YAML'
apikeys:
  projectDiscovery:
    key: pdcp_harvester_key_6666  # gitleaks:allow
  hunter:
    key: hunter_harvester_key_5555
YAML

cat >"$AMASS_IMPORT_BBOT" <<'YAML'
modules:
  otx:
    api_key: otx_bbot_key_4444
  leakix:
    api_key: leakix_bbot_key_3333
YAML

SHODAN_API_KEY="shodan_env_key_1212" URLSCAN_API_KEY="urlscan_env_key_3434" \
  "$WIZARD" --import --yes >/dev/null

# Verify imported counts & field transformations
assert_eq "$(configured_count)" "11" "imported 11 distinct sources"
assert_eq "$(existing_pairs_all "GitHub" "key" | wc -l | tr -d ' ')" "2" "imported both subfinder GitHub keys"
assert_eq "$(yq -r '.datasources[] | select(.name == "IntelX") | .creds.account.apikey' "$DS_CFG")" "intelx-uuid-key-9999" "stripped 2.intelx.io: host prefix"
assert_eq "$(yq -r '.datasources[] | select(.name == "FOFA") | .creds.account.username' "$DS_CFG")" "recon@example.com" "FOFA username split"
assert_eq "$(yq -r '.datasources[] | select(.name == "FOFA") | .creds.account.apikey' "$DS_CFG")" "fofa_subfinder_key_8888" "FOFA apikey split"
assert_eq "$(yq -r '.datasources[] | select(.name == "Censys") | .creds.account.secret' "$DS_CFG")" "censys_sec_222" "Censys secret split"
assert_eq "$(yq -r '.datasources[] | select(.name == "Chaos") | .creds.account.apikey' "$DS_CFG")" "pdcp_harvester_key_6666" "theHarvester projectDiscovery -> Chaos"
assert_eq "$(yq -r '.datasources[] | select(.name == "AlienVault") | .creds.account.apikey' "$DS_CFG")" "otx_bbot_key_4444" "bbot otx -> AlienVault"

# Re-running import must be 100% idempotent (0 new credentials)
SHODAN_API_KEY="shodan_env_key_1212" URLSCAN_API_KEY="urlscan_env_key_3434" \
  "$WIZARD" --import --yes | grep "No new credentials found" >/dev/null
EOS
  pass "All unit, YAML, rotation, scope & import assertions passed under $sh_bin"
}

if [[ -x /bin/bash ]]; then
  run_core_suite /bin/bash
fi
run_core_suite bash

# ---------- Mock HTTP Server Suite for all 22 Live Validators ----------------
echo
echo "== Mock HTTP API validation & parallel --verify suite =="
MOCK_TMP="$(mktemp -d)"
cleanup_mock() {
  [[ -n "${MOCK_PID:-}" ]] && kill "$MOCK_PID" 2>/dev/null || true
  rm -rf "$MOCK_TMP"
}
trap cleanup_mock EXIT

python3 - "$MOCK_TMP/port" <<'PY' &
import http.server, json, socketserver, sys, urllib.parse

port_file = sys.argv[1]

VALID_BODIES = {
    "Shodan":         {"plan": "freelancer", "query_credits": 87},
    "Censys":         {"result": {}},
    "GitHub":         {"login": "amass-tester"},
    "GitLab":         {"username": "gl-tester"},
    "SecurityTrails": {"success": True},
    "BinaryEdge":     {"requests_left": 240},
    "VirusTotal":     {"data": {"attributes": {"quotas": {"api_requests_daily": {"used": 12, "allowed": 500}}}}},
    "URLScan":        {"limits": {"search": {"day": {"remaining": 95}}}},
    "Hunter":         {"data": {"plan_name": "Free", "requests": {"searches": {"available": 25, "used": 3}}}},
    "IPinfo":         {"requests": {"remaining": 49120}},
    "IPdata":         {"ip": "8.8.8.8"},
    "AlienVault":     {"username": "otx-hunter"},
    "Chaos":          {"domain": "example.com", "subdomains": []},
    "FullHunt":       {"user_credits": {"remaining_credits": 99}},
    "Netlas":         {"email": "u@example.com"},
    "ONYPHE":         {"error": 0, "results": [{"credits": 450}]},
    "FOFA":           {"error": False, "username": "fofa-pro"},
    "BuiltWith":      {"Errors": [], "remaining": 310},
    "WhoisXMLAPI":    {"data": [{"credits": 480}]},
    "LeakIX":         [],
    "BeVigil":        {"subdomains": []},
    "Quake":          {"code": 0, "data": {"credit": 3000}},
}

# HTTP-200 error traps (APIs that return 200 OK with an error body on bad keys!)
HTTP200_ERRORS = {
    "Shodan":    {"error": "Invalid API key"},
    "ONYPHE":    {"error": 3, "text": "Invalid API key"},
    "FOFA":      {"error": True, "errmsg": "[-700] invalid account"},
    "BuiltWith": {"Errors": [{"Message": "API Key is incorrect", "Code": -2}]},
    "Quake":     {"code": "q3005", "message": "invalid token"},
}

class Handler(http.server.BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):
        pass

    def do_GET(self):
        parsed = urllib.parse.urlparse(self.path)
        src = parsed.path.strip("/").split("/")[0]
        qs = urllib.parse.parse_qs(parsed.query)

        # Extract token from headers or query params
        raw_tokens = [
            self.headers.get("Authorization", ""),
            self.headers.get("PRIVATE-TOKEN", ""),
            self.headers.get("APIKEY", ""),
            self.headers.get("X-Key", ""),
            self.headers.get("x-apikey", ""),
            self.headers.get("API-Key", ""),
            self.headers.get("X-OTX-API-KEY", ""),
            self.headers.get("X-API-KEY", ""),
            self.headers.get("X-API-Key", ""),
            self.headers.get("api-key", ""),
            self.headers.get("X-Access-Token", ""),
            self.headers.get("X-QuakeToken", ""),
            *(qs.get("key", [])),
            *(qs.get("api_key", [])),
            *(qs.get("api-key", [])),
            *(qs.get("KEY", [])),
            *(qs.get("apiKey", [])),
        ]
        joined = " ".join(raw_tokens)

        if "RATELIMIT" in joined:
            self.send_response(429)
            self.end_headers()
            self.wfile.write(b'{"error":"rate limited"}')
            return
        if "SERVERERR" in joined:
            self.send_response(503)
            self.end_headers()
            return
        if "VALID" in joined:
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(json.dumps(VALID_BODIES.get(src, {})).encode())
            return

        # Invalid credential path
        if src in HTTP200_ERRORS:
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(json.dumps(HTTP200_ERRORS[src]).encode())
        elif src in ("URLScan", "Chaos", "Netlas", "IPdata"):
            self.send_response(400)
            self.end_headers()
        else:
            self.send_response(401)
            self.end_headers()

with socketserver.TCPServer(("127.0.0.1", 0), Handler) as httpd:
    with open(port_file, "w") as f:
        f.write(str(httpd.server_address[1]))
    httpd.serve_forever()
PY
MOCK_PID=$!

for _ in {1..40}; do
  [[ -s "$MOCK_TMP/port" ]] && break
  sleep 0.05
done
[[ -s "$MOCK_TMP/port" ]] || fail_test "Mock server failed to start"
MOCK_PORT="$(cat "$MOCK_TMP/port")"

export AMASS_WIZARD_MOCK_URL="http://127.0.0.1:$MOCK_PORT"
export AMASS_CONFIG_DIR="$MOCK_TMP/cfg"
# shellcheck disable=SC1090
source "$WIZARD"

LIVE_22=(
  Shodan Censys GitHub GitLab SecurityTrails BinaryEdge VirusTotal URLScan
  Hunter IPinfo IPdata AlienVault Chaos FullHunt Netlas ONYPHE
  FOFA BuiltWith WhoisXMLAPI LeakIX BeVigil Quake
)

for src in "${LIVE_22[@]}"; do
  if [[ "$src" == "FOFA" ]]; then
    validate_key "$src" "user@example.com" "VALID_FOFA_KEY"
    assert_eq "$?" "0" "$src valid key rc=0"
    set +e; validate_key "$src" "user@example.com" "BAD_FOFA_KEY"; rc=$?; set -e
    assert_eq "$rc" "1" "$src invalid key rc=1 (HTTP 200 error trap)"
  else
    validate_key "$src" "VALID_TOKEN_12345" ""
    assert_eq "$?" "0" "$src valid key rc=0"
    set +e; validate_key "$src" "BAD_TOKEN_12345" ""; rc=$?; set -e
    assert_eq "$rc" "1" "$src invalid key rc=1"
  fi
done
pass "All 22 validators pass valid keys (rc=0) & catch invalid/HTTP-200-error keys (rc=1)"

# Quota / plan note assertions on key sources
validate_key "Shodan" "VALID_KEY" ""
assert_eq "$VALIDATION_NOTE" "plan: freelancer, 87 credits" "Shodan plan+credits note"
validate_key "Hunter" "VALID_KEY" ""
assert_eq "$VALIDATION_NOTE" "plan: Free, 22/25 left" "Hunter quota note"
validate_key "GitHub" "VALID_KEY" ""
assert_eq "$VALIDATION_NOTE" "@amass-tester" "GitHub @login note"

# Rate-limit (429) and 503 must return rc=3 (inconclusive), NOT rc=1 (rejected)
set +e; validate_key "GitHub" "RATELIMIT_KEY" ""; rc=$?; set -e
assert_eq "$rc" "3" "HTTP 429 returns rc=3 inconclusive"
set +e; validate_key "GitHub" "SERVERERR_KEY" ""; rc=$?; set -e
assert_eq "$rc" "3" "HTTP 503 returns rc=3 inconclusive"
pass "Quota extraction & transient error classification (429/503 -> rc=3) verified"

# Parallel `--verify` end-to-end test (all valid -> exit 0; with 1 bad rotated key -> exit 1)
upsert_source "Shodan" 10080 "key" "VALID_SHODAN_1111"
upsert_source "GitHub" 4320 "key" "VALID_GH_1111"
append_source_cred "GitHub" 4320 "key" "VALID_GH_2222"
upsert_source "FOFA" 10080 "userkey" "u@example.com" "VALID_FOFA_3333"
upsert_source "DNSDB" 4320 "key" "UNCHECKED_KEY_4444"

verify_out="$("$WIZARD" --verify)"
[[ "$verify_out" == *"4 valid, 0 rejected, 1 unchecked"* ]] || fail_test "Parallel --verify valid summary mismatch: $verify_out"
pass "Parallel --verify exits 0 and validates multi-key rotated accounts"

append_source_cred "GitHub" 4320 "key" "BAD_GH_REVOKED"
set +e
verify_bad_out="$("$WIZARD" --verify)"
verify_bad_rc=$?
set -e
assert_eq "$verify_bad_rc" "1" "--verify exits 1 when a rejected key is present"
[[ "$verify_bad_out" == *"4 valid, 1 rejected, 1 unchecked"* ]] || fail_test "Parallel --verify bad summary mismatch"
pass "Parallel --verify catches revoked rotated key and exits non-zero"

unset AMASS_WIZARD_MOCK_URL

if $RUN_LIVE; then
  echo
  echo "== Live internet dummy-key rejection smoke test =="
  for src in Shodan Censys GitHub GitLab SecurityTrails BinaryEdge VirusTotal URLScan Hunter IPinfo IPdata AlienVault Chaos FullHunt Netlas ONYPHE FOFA BuiltWith WhoisXMLAPI LeakIX BeVigil Quake; do
    set +e
    if [[ "$src" == "FOFA" ]]; then
      validate_key "$src" "invalid@example.com" "00000000-0000-0000-0000-000000000000"
    else
      validate_key "$src" "00000000-0000-0000-0000-000000000000" ""
    fi
    rc=$?
    set -e
    if [[ "$rc" -ne 1 && "$rc" -ne 3 ]]; then
      fail_test "Live probe for $src returned unexpected rc=$rc"
    fi
    printf "  %-16s -> rc=%d\n" "$src" "$rc"
  done
  pass "All 22 live internet endpoints responded as expected"
fi

echo
printf "\033[1;32mALL TEST SUITES PASSED!\033[0m\n"
