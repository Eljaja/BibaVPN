#!/usr/bin/env bash
set -euo pipefail

root="$(cd "$(dirname "$0")/.." && pwd)"
test_dir="$(mktemp -d)"
trap 'rm -rf "$test_dir"' EXIT
mkdir -p "$test_dir/bin"
cp "$root/start.sh" "$test_dir/start.sh"
cat >"$test_dir/bin/docker" <<'EOF'
#!/usr/bin/env bash
printf '%s\n' "$*" >> "$DOCKER_CALLS"
printf '%s\n' "$BIBA_INVITE_PUBLIC" >> "$INVITE_ENDPOINTS"
case " $* " in
  *' pull '*) [[ "${FAIL_PULL:-0}" != 1 ]] ;;
  *' run '*) printf '%s\n' "${TEST_MESH_ADDRESS:-200:abcd::1}" ;;
  *' logs '*) echo 'biba://test-invite' ;;
esac
EOF
cat >"$test_dir/bin/ip" <<'EOF'
#!/usr/bin/env bash
set -eu
echo "$*" >> ip-calls
[[ "$*" == '-j address show up scope global' ]] || exit 1
cat addresses.json
exit "${IP_STATUS:-0}"
EOF
cat >"$test_dir/bin/openssl" <<'EOF'
#!/usr/bin/env bash
echo "$*" >> openssl-calls
exec "$REAL_OPENSSL" "$@"
EOF
REAL_OPENSSL="$(command -v openssl)"
export REAL_OPENSSL INVITE_ENDPOINTS="$test_dir/endpoints"
chmod +x "$test_dir/bin/"*
export PATH="$test_dir/bin:$PATH" DOCKER_CALLS="$test_dir/calls"
cd "$test_dir"
unset BIBA_INVITE_PUBLIC

check_endpoint() {
  grep -Fxq "BIBA_INVITE_PUBLIC=$1" .biba-start.env
  grep -Fq "Connect: $1 (SNI:" output
  grep -Fxq "$1" "$INVITE_ENDPOINTS"
  : > "$INVITE_ENDPOINTS"
}

cat > addresses.json <<'EOF'
[{"flags":["UP"],"addr_info":[
  {"scope":"global","local":"172.17.0.1"},
  {"scope":"global","local":"1.1.1.1"},
  {"scope":"global","local":"2606:4700::1","temporary":true}
]},{"flags":["UP"],"addr_info":[{"scope":"global","local":"1.1.1.1"}]}]
EOF

bash start.sh > output 2>&1
check_endpoint '1.1.1.1:8443'
grep -q 'pull biba-server' "$DOCKER_CALLS"
grep -q 'up -d --no-build --pull never biba-server' "$DOCKER_CALLS"
grep -q 'stop yb-mesh' "$DOCKER_CALLS"
grep -q '^BIBA_SERVER_IMAGE=eljaja/bibavpn-server:latest$' .biba-start.env
! grep -q 'pull yb-mesh-init' "$DOCKER_CALLS"

: > "$DOCKER_CALLS"
echo '[{"flags":["UP"],"addr_info":[{"scope":"global","local":"2606:4700::1"}]}]' > addresses.json
bash start.sh --mesh > output 2>&1
check_endpoint '[2606:4700::1]:8443'
grep -q 'pull yb-mesh-init' "$DOCKER_CALLS"
grep -q 'run --pull never --rm -T --quiet yb-mesh-init init' "$DOCKER_CALLS"
grep -q 'up -d --no-build --pull never yb-mesh' "$DOCKER_CALLS"
grep -q '^BIBA_YB_MESH_ENDPOINT=\[200:abcd::1\]:8443$' .biba-start.env
grep -q '^BIBA_SERVER_IMAGE=eljaja/bibavpn-server:mesh$' .biba-start.env
! grep -q ' compose .* build ' "$DOCKER_CALLS"

cp .biba-start.env saved-env
: > "$DOCKER_CALLS"
: > openssl-calls
expect_address_error() {
  if bash start.sh --mesh > output 2>&1; then exit 1; fi
  grep -q 'BIBA_INVITE_PUBLIC=' output
  cmp -s saved-env .biba-start.env
  [[ ! -s "$DOCKER_CALLS" && ! -s openssl-calls ]]
}

# Even a partial result with a single valid IP must be rejected if ip fails.
IP_STATUS=1 expect_address_error
echo '[]' > addresses.json
expect_address_error
cat > addresses.json <<'EOF'
[{"flags":["UP"],"addr_info":[
  {"scope":"global","local":"10.0.0.1"},
  {"scope":"global","local":"100.64.0.1"},
  {"scope":"global","local":"192.0.2.1"},
  {"scope":"global","local":"fd00::1"},
  {"scope":"global","local":"2001:db8::1"},
  {"scope":"global","local":"2606:4700::1","tentative":true}
]}]
EOF
expect_address_error
echo '[{"flags":["UP"],"addr_info":[{"scope":"global","local":"1.1.1.1"},{"scope":"global","local":"2606:4700::1"}]}]' > addresses.json
expect_address_error

: > ip-calls
BIBA_INVITE_PUBLIC=127.0.0.1:8443 bash start.sh > output 2>&1
check_endpoint '127.0.0.1:8443'
export BIBA_INVITE_PUBLIC=vpn.example.com:443
bash start.sh --mesh > output 2>&1
check_endpoint "$BIBA_INVITE_PUBLIC"
[[ ! -s ip-calls ]]
cp .biba-start.env saved-env
if FAIL_PULL=1 bash start.sh --mesh > output 2>&1; then exit 1; fi
cmp -s saved-env .biba-start.env
if TEST_MESH_ADDRESS=invalid bash start.sh --mesh > output 2>&1; then exit 1; fi
cmp -s saved-env .biba-start.env
if bash start.sh --build > output 2>&1; then exit 1; fi
echo 'start.sh prebuilt image checks passed'
