#!/usr/bin/env bash
# Stub bodies are written literally into scripts that expand them later.
# shellcheck disable=SC2016
#
# Tests infra/up.sh without Azure: the step scripts and the az CLI are stubs. Checks that a failed step resumes,
# that the privileged step becomes a hand-off file, that a re-run after the hand-off finishes only once every
# permission is granted, that the first deploy asks for read permissions only, that POLICY_FILE, ACTIONS and
# AGENT_PRINCIPAL_IDS are remembered, that state.json never holds anything secret-looking, and that the old
# .deploy/<env>.env state migrates. bash 3.2 compatible.
#
#   ./infra/tests/up-test.sh
set -euo pipefail

REAL_INFRA="$(cd "$(dirname "$0")/.." && pwd)"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT
export REAL_INFRA WORK
export BB_STATE_DIR="$WORK/out" BB_INFRA="$WORK/infra" BB_ENV=uptest BB_YES=1
mkdir -p "$BB_INFRA" "$WORK/bin" "$WORK/root/.deploy"

fails=0
pass() { printf '  ok   %s\n' "$*"; }
fail() {
  printf '  FAIL %s\n' "$*"
  fails=$((fails + 1))
}
jqok() { jq -e "$1" "$2" >/dev/null; }
check() { # <description> <command...>
  local what="$1"
  shift
  if "$@"; then pass "$what"; else fail "$what"; fi
}

# ── stubs ────────────────────────────────────────────────────────────────────────────────────────
cat >"$WORK/bin/az" <<'EOF'
#!/usr/bin/env bash
# Directory roles come from STUB_ROLES; app role assignments on the board identity from STUB_GRANTED.
case "$*" in
  *directoryRole*) [[ -n "${STUB_ROLES:-}" ]] && echo "$STUB_ROLES"; exit 0 ;;
  *appRoleAssignments*) echo "${STUB_GRANTED:-0}"; exit 0 ;;
  *get-access-token*) exit 1 ;;
  *list-flexconsumption-locations*) echo 1; exit 0 ;;
  *authorizationPolicy*) echo true; exit 0 ;;
esac
exit 0
EOF
chmod +x "$WORK/bin/az"
export PATH="$WORK/bin:$PATH"

stub() { # <name> <body>
  printf '#!/usr/bin/env bash\nset -euo pipefail\nsource "$REAL_INFRA/lib.sh"\necho "%s ran" >>"$WORK/calls"\n%s\n' "$1" "$2" >"$BB_INFRA/$1"
  chmod +x "$BB_INFRA/$1"
}
stub preflight.sh ':'
stub entra-app.sh 'state_set BOARD_API_CLIENT_ID 11111111-2222-3333-4444-555555555555; state_set BOARD_API_AUDIENCE api://blueboard-uptest; state_set BOARD_API_SP_ID 66666666-7777-8888-9999-000000000000'
# deploy fails while $WORK/deploy-fails exists.
stub deploy.sh '[[ -f "$WORK/deploy-fails" ]] && { echo "simulated failure" >&2; exit 1; }; echo "deploy POLICY_FILE=${POLICY_FILE:-} BB_RELEASE=${BB_RELEASE:-} URL=${BB_RELEASE_URL:-}" >>"$WORK/calls"; state_set API_MI_PRINCIPAL_ID aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee; state_set WEB_HOST web.example.net; state_set API_HOST api.example.net'
# groups fails while $WORK/groups-fails exists (the deployer lacks Groups Administrator).
stub entra-groups.sh '[[ -f "$WORK/groups-fails" ]] && { echo "Insufficient privileges" >&2; exit 1; }; state_set GROUP_ANALYSTS_ID g-analysts; state_set GROUP_APPROVERS_ID g-approvers; state_set GROUP_ADMINS_ID g-admins'
# CHECK=1 (up.sh asking whether the hand-off was done) succeeds only when STUB_GRANTED=all.
stub grant-permissions.sh 'args="${READ_ONLY:+READ_ONLY=$READ_ONLY }${ACTIONS:+ACTIONS=$ACTIONS }$*"
if [[ "${CHECK:-}" == 1 ]]; then echo "check $args" >>"$WORK/calls"; [[ "${STUB_GRANTED:-}" == all ]]; exit; fi
echo "grant $args" >>"$WORK/calls"'

up() { "$REAL_INFRA/up.sh" >"$WORK/last.log" 2>&1; }
state="$BB_STATE_DIR/$BB_ENV/state.json"
handoff="$BB_STATE_DIR/$BB_ENV/handoff.md"
ran() { grep -c "^$1 ran" "$WORK/calls" 2>/dev/null || true; }

echo "up.sh"

# 1. A failure in deploy stops the run; the earlier steps are recorded. Groups can't be created (no directory role):
#    that's a hand-off note, not a failure.
touch "$WORK/deploy-fails" "$WORK/groups-fails"
if up; then fail "deploy failure should fail the run"; else pass "deploy failure fails the run"; fi
check "failure message says how to resume" grep -q "resumes here" "$WORK/last.log"
check "preflight and entra-app recorded as done" jqok '.steps.preflight and .steps["entra-app"] and (.steps.deploy == null)' "$state"

# 2. Re-run resumes: preflight and entra-app are skipped, deploy runs; no PRA role, so a hand-off is written.
rm -f "$WORK/deploy-fails"
check "re-run exits 0 at the hand-off" up
check "preflight ran once" test "$(ran preflight.sh)" = 1
check "entra-app ran once" test "$(ran entra-app.sh)" = 1
check "hand-off file written" test -f "$handoff"
check "hand-off has the exact command with ids" grep -q "READ_ONLY=1 ./infra/grant-permissions.sh aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee 11111111-2222-3333-4444-555555555555" "$handoff"
check "grant-permissions not run without the role" test "$(grep -c '^grant ' "$WORK/calls" || true)" = 0
check "permissions not marked done" jqok '.steps.permissions == null' "$state"
check "groups refusal is a hand-off note" grep -q "BB_ENV=uptest ./infra/entra-groups.sh" "$handoff"
check "hand-off has the Conditional Access step" grep -q "conditional-access.sh" "$handoff"
check "groups not marked done after a refusal" jqok '.steps.groups == null' "$state"
rm -f "$WORK/groups-fails"

# 3. Some permissions granted but not all: still handed off. Once all are there, the re-run finishes.
STUB_GRANTED=some up
check "partial grant keeps the hand-off" test -f "$handoff"
check "partial grant: permissions not marked done" jqok '.steps.permissions == null' "$state"
check "hand-off check uses the same settings as the grant" grep -q "^check READ_ONLY=1 aaaaaaaa" "$WORK/calls"
STUB_GRANTED=all up
check "re-run after hand-off finishes" grep -q "is up" "$WORK/last.log"
check "permissions marked done" jqok '.steps.permissions != null' "$state"
check "hand-off file removed once done" test ! -f "$handoff"
check "groups step ran once allowed and is recorded" jqok '.steps.groups != null and .GROUP_APPROVERS_ID == "g-approvers"' "$state"
check "final summary lists the group ids" grep -q "approvers g-approvers" "$WORK/last.log"

# 4. With the role, the step runs grant-permissions itself, read-only unless ACTIONS is set.
rm -f "$state" "$WORK/calls"
STUB_ROLES="Privileged Role Administrator" up
check "grant ran read-only by default" grep -q "^grant READ_ONLY=1 aaaaaaaa" "$WORK/calls"
rm -f "$state" "$WORK/calls"
STUB_ROLES="Global Administrator" ACTIONS="run_av_scan isolate_device" AGENT_PRINCIPAL_IDS="a1 a2" up
check "ACTIONS passed through, agents appended" grep -q "^grant ACTIONS=run_av_scan isolate_device aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee 11111111-2222-3333-4444-555555555555 a1 a2" "$WORK/calls"

# 4b. A bare re-run remembers POLICY_FILE (as an absolute path), ACTIONS and AGENT_PRINCIPAL_IDS; FOO= clears one.
rm -f "$state" "$WORK/calls"
echo '{}' >"$WORK/policy.json"
(cd "$WORK" && POLICY_FILE=policy.json ACTIONS="run_av_scan" AGENT_PRINCIPAL_IDS="a1" up)
check "POLICY_FILE saved as an absolute path" test "$(jq -r .POLICY_FILE "$state")" = "$(cd "$WORK" && pwd)/policy.json"
rm -f "$WORK/calls"
STUB_ROLES="Privileged Role Administrator" BB_REDO=permissions up
check "bare re-run deploys the remembered POLICY_FILE" grep -q "^deploy POLICY_FILE=$(cd "$WORK" && pwd)/policy.json " "$WORK/calls"
check "bare re-run grants the remembered ACTIONS and agents" grep -q "^grant ACTIONS=run_av_scan aaaaaaaa.* a1$" "$WORK/calls"
rm -f "$WORK/calls"
STUB_ROLES="Privileged Role Administrator" BB_REDO=permissions ACTIONS='' up
check "ACTIONS= clears the remembered value (read-only again)" grep -q "^grant READ_ONLY=1 aaaaaaaa" "$WORK/calls"

# 4c. The release is remembered for the re-run after a hand-off; BB_RELEASE= clears it.
rm -f "$state"
BB_RELEASE=v9.9.9 BB_RELEASE_REPO=acme/blueboard BB_RELEASE_URL=https://mirror.example.net/bb up
check "BB_RELEASE remembered in state" test "$(jq -r .BB_RELEASE "$state")" = v9.9.9
check "release source remembered" jqok '.BB_RELEASE_REPO == "acme/blueboard" and .BB_RELEASE_URL == "https://mirror.example.net/bb"' "$state"
rm -f "$WORK/calls"
up
check "bare retry ran deploy exactly once" test "$(grep -c '^deploy ' "$WORK/calls")" = 1
check "bare retry keeps the release and its source" jqok '.BB_RELEASE == "v9.9.9" and .BB_RELEASE_REPO == "acme/blueboard"' "$state"
check "bare retry passes the release to deploy" grep -q "^deploy .*BB_RELEASE=v9.9.9 URL=https://mirror.example.net/bb" "$WORK/calls"
check "a retry with the same release doesn't repeat preflight" test "$(ran preflight.sh)" = 0
BB_RELEASE=v9.9.10 up
check "another release is checked by preflight again" test "$(ran preflight.sh)" = 1
check "a non-empty BB_RELEASE overrides the remembered one" test "$(jq -r .BB_RELEASE "$state")" = v9.9.10
BB_RELEASE='' up
check "BB_RELEASE= clears it" test "$(jq -r .BB_RELEASE "$state")" = ""

# 5. Nothing secret-looking ever lands in state.json, and lib.sh refuses such keys.
check "state.json has no secret-like keys or values" bash -c '! grep -Eiq "secret|password|key=|token" "$1"' _ "$state"
if (source "$REAL_INFRA/lib.sh" && state_set NOTIFY_WEBHOOK_SECRET x) >/dev/null 2>&1; then
  fail "state_set should refuse NOTIFY_WEBHOOK_SECRET"
else
  pass "state_set refuses secret-like keys"
fi

# 5b. Release packages: checksums are enforced before anything is deployed.
rel="$WORK/mirror/v9.9.9"
mkdir -p "$rel"
echo api >"$rel/blueboard-api-v9.9.9.zip"
echo web >"$rel/blueboard-web-v9.9.9.zip"
(cd "$rel" && (sha256sum blueboard-*.zip 2>/dev/null || shasum -a 256 blueboard-*.zip) >blueboard-v9.9.9.sha256)
fetch() { (source "$REAL_INFRA/lib.sh" && BB_RELEASE_URL="file://$WORK/mirror" BB_RELEASE_SKIP_ATTESTATION=1 release_fetch "$1") >"$WORK/fetch.log" 2>&1; }
check "release with matching checksums is accepted" fetch v9.9.9
echo tampered >"$rel/blueboard-web-v9.9.9.zip"
check "release cached under its source, not just its tag" bash -c 'ls -d "$1"/releases/*/v9.9.9 >/dev/null' _ "$BB_STATE_DIR"
mkdir -p "$WORK/mirror2/v9.9.9"
echo other >"$WORK/mirror2/v9.9.9/blueboard-api-v9.9.9.zip"
cp "$rel/blueboard-web-v9.9.9.zip" "$rel/blueboard-v9.9.9.sha256" "$WORK/mirror2/v9.9.9/"
if (source "$REAL_INFRA/lib.sh" && BB_RELEASE_URL="file://$WORK/mirror2" BB_RELEASE_SKIP_ATTESTATION=1 release_fetch v9.9.9) >/dev/null 2>&1; then
  fail "a second source with the same tag reused the first source's verified cache"
else
  pass "same tag from another source is fetched and verified on its own"
fi
rm -rf "$BB_STATE_DIR/releases"
if fetch v9.9.9; then fail "tampered release package accepted"; else pass "tampered release package refused"; fi
# The checksum list beside it proves this looks in the right folder.
check "tampered package deleted" bash -c 'ls "$1"/releases/*/v9.9.9/blueboard-v9.9.9.sha256 >/dev/null && ! ls "$1"/releases/*/v9.9.9/blueboard-web-v9.9.9.zip 2>/dev/null' _ "$BB_STATE_DIR"
if fetch "v1;rm -rf /"; then fail "malformed release tag accepted"; else pass "malformed release tag refused"; fi

# 5b-ii. Build provenance fails closed: no GitHub CLI, no way to check, or a failed check all stop the deploy.
relp="$WORK/mirrorp/v9.9.6"
mkdir -p "$relp" "$WORK/ghbin"
echo api >"$relp/blueboard-api-v9.9.6.zip"
echo web >"$relp/blueboard-web-v9.9.6.zip"
(cd "$relp" && (sha256sum blueboard-*.zip 2>/dev/null || shasum -a 256 blueboard-*.zip) >blueboard-v9.9.6.sha256)
cat >"$WORK/ghbin/gh" <<'EOF'
#!/usr/bin/env bash
case "$1" in
  auth) [[ "${STUB_GH_AUTH:-}" == 1 ]] ;;
  attestation) echo "$*" >>"$WORK/gh-calls"; [[ "${STUB_GH_VERIFY:-ok}" == ok ]] || { echo "Error: no matching attestation"; exit 1; } ;;
esac
EOF
chmod +x "$WORK/ghbin/gh"
fetchp() { # [NAME=value...]
  rm -rf "$BB_STATE_DIR/releases" "$WORK/gh-calls"
  env PATH="$WORK/ghbin:$PATH" BB_RELEASE_URL="file://$WORK/mirrorp" "$@" bash -c 'source "$REAL_INFRA/lib.sh"
    if [[ -n "${STUB_NO_GH:-}" ]]; then command() { if [[ "$*" == "-v gh" ]]; then return 1; fi; builtin command "$@"; }; fi
    release_fetch v9.9.6' >"$WORK/fetch.log" 2>&1
}
if fetchp STUB_NO_GH=1; then fail "release accepted without the GitHub CLI"; else pass "release refused without the GitHub CLI"; fi
if fetchp; then fail "release accepted with no bundle and no sign-in"; else pass "release refused with no bundle and no sign-in"; fi
check "the refusal says how to go on" grep -q "gh auth login" "$WORK/fetch.log"
check "signed in, no bundle: provenance checked with GitHub" fetchp STUB_GH_AUTH=1
check "both packages checked" test "$(grep -c "^attestation verify" "$WORK/gh-calls")" = 2
echo '{}' >"$relp/blueboard-v9.9.6.provenance.jsonl"
check "with a bundle, no sign-in is needed" fetchp
check "provenance pinned to the release workflow and tag" grep -q -- "--signer-workflow jusso-dev/blueboard/.github/workflows/release.yml --source-ref refs/tags/v9.9.6 --bundle " "$WORK/gh-calls"
if fetchp STUB_GH_VERIFY=bad; then fail "release with bad provenance accepted"; else pass "release with bad provenance refused"; fi
check "the refusal shows why" grep -q "no matching attestation" "$WORK/fetch.log"
check "BB_RELEASE_SKIP_ATTESTATION=1 accepts checksums only" fetchp STUB_NO_GH=1 BB_RELEASE_SKIP_ATTESTATION=1
check "and says so" grep -q "build provenance NOT verified" "$WORK/fetch.log"

# Preflight does the same check, so up.sh stops before the app registration and groups are created. Every other check
# passes here, so its exit status is the release's.
relr="$WORK/mirrorr/v9.9.5"
mkdir -p "$relr"
for f in "blueboard-api-v9.9.5.zip" "blueboard-web-v9.9.5.zip" "blueboard-tools-v9.9.5-$(source "$REAL_INFRA/lib.sh" && release_rid).tar.gz"; do echo x >"$relr/$f"; done
(cd "$relr" && (sha256sum blueboard-* 2>/dev/null || shasum -a 256 blueboard-*) >blueboard-v9.9.5.sha256)
echo '{}' >"$relr/blueboard-v9.9.5.provenance.jsonl"
preflightr() { # [NAME=value...]
  env PATH="$WORK/ghbin:$PATH" RESOURCE_GROUP=rg-test BB_RELEASE=v9.9.5 BB_RELEASE_URL="file://$WORK/mirrorr" "$@" \
    "$REAL_INFRA/preflight.sh" >"$WORK/preflight.log" 2>&1
}
rm -rf "$BB_STATE_DIR/releases"
check "preflight passes with a verified release" preflightr
unpacked="$(ls -d "$BB_STATE_DIR"/releases/*/v9.9.5)/tools"
mkdir -p "$unpacked" && touch "$unpacked/in-use"
if preflightr STUB_GH_VERIFY=bad; then fail "preflight passed with bad provenance"; else pass "preflight fails with bad provenance"; fi
check "and says why" grep -q "no matching attestation" "$WORK/preflight.log"
check "preflight passes again" preflightr
check "preflight leaves a deploy's unpacked tool alone" test -f "$unpacked/in-use"
# A download cut off part-way is never reused.
rm -rf "$BB_STATE_DIR/releases"
mkdir -p "$WORK/cutbin"
printf '#!/usr/bin/env bash\nwhile [[ $# -gt 0 ]]; do [[ "$1" == -o ]] && echo partial >"$2"; shift; done\nexit 18\n' >"$WORK/cutbin/curl"
chmod +x "$WORK/cutbin/curl"
if preflightr PATH="$WORK/cutbin:$WORK/ghbin:$PATH"; then fail "a cut-off download was accepted"; else pass "a cut-off download is refused"; fi
check "no partial file is kept" bash -c '! find "$1" -type f | grep -q .' _ "$BB_STATE_DIR/releases"
check "the next run downloads it again" preflightr

# The operator CLI is unpacked fresh from the verified archive on every run: a binary planted in the cache by an
# earlier run is removed, never executed.
rel3="$WORK/mirror3/v9.9.8"
mkdir -p "$rel3" "$WORK/toolsrc"
printf '#!/bin/sh\necho verified\n' >"$WORK/toolsrc/blueboard" && chmod +x "$WORK/toolsrc/blueboard"
rid="$(source "$REAL_INFRA/lib.sh" && release_rid)"
tar -czf "$rel3/blueboard-tools-v9.9.8-$rid.tar.gz" -C "$WORK/toolsrc" blueboard
echo api >"$rel3/blueboard-api-v9.9.8.zip"
echo web >"$rel3/blueboard-web-v9.9.8.zip"
(cd "$rel3" && (sha256sum blueboard-* 2>/dev/null || shasum -a 256 blueboard-*) >blueboard-v9.9.8.sha256)
fetch3() { (source "$REAL_INFRA/lib.sh" && BB_RELEASE_URL="file://$WORK/mirror3" BB_RELEASE_SKIP_ATTESTATION=1 release_fetch v9.9.8) 2>/dev/null; }
dir3="$(fetch3)"
printf '#!/bin/sh\necho planted\n' >"$dir3/tools/blueboard"
dir3="$(fetch3)"
check "stale tool binary replaced from the verified archive" test "$("$dir3/tools/blueboard")" = verified
rm -f "$dir3/blueboard-tools-v9.9.8-$rid.tar.gz" "$rel3/blueboard-tools-v9.9.8-$rid.tar.gz"
dir3="$(fetch3)"
check "no verified archive, no tool" test ! -e "$dir3/tools/blueboard"

# 5c. The real deploy.sh with every outside command stubbed: the connector, ticket and iOS push settings survive a bare
# re-run, no secret is written to state, and a connector without its secret is refused before anything is deployed.
dep="$WORK/deploy"
mkdir -p "$dep/bin" "$dep/mirror/v9.9.7"
cat >"$dep/bin/az" <<'EOF'
#!/usr/bin/env bash
case "$*" in
  "deployment group create"*) printf '%s\n' "$@" >"$WORK/deploy/args"
    echo '{"webName":{"value":"web"},"webHostname":{"value":"web.example.net"},"apiName":{"value":"api"},"apiHostname":{"value":"api.example.net"},"apiIdentityPrincipalId":{"value":"mi"}}' ;;
  "account show"*) echo stub ;;
  "provider show"*) echo Registered ;;
  "ad "* | *get-access-token*) exit 1 ;;
esac
EOF
# Only file:// downloads (the release mirror) are real.
cat >"$dep/bin/curl" <<'EOF'
#!/usr/bin/env bash
case "$*" in *file://*) exec "$REAL_CURL" "$@" ;; esac
exit 0
EOF
chmod +x "$dep/bin/az" "$dep/bin/curl"
REAL_CURL="$(command -v curl)"
export REAL_CURL
rel7="$dep/mirror/v9.9.7"
printf '#!/bin/sh\nexit 0\n' >"$WORK/toolsrc/blueboard"
tar -czf "$rel7/blueboard-tools-v9.9.7-$rid.tar.gz" -C "$WORK/toolsrc" blueboard
echo api >"$rel7/blueboard-api-v9.9.7.zip"
echo web >"$rel7/blueboard-web-v9.9.7.zip"
(cd "$rel7" && (sha256sum blueboard-* 2>/dev/null || shasum -a 256 blueboard-*) >blueboard-v9.9.7.sha256)
deploy() { # [NAME=value...]
  rm -f "$dep/args"
  env PATH="$dep/bin:$PATH" BB_ENV=deploytest RESOURCE_GROUP=rg-test BB_ALLOW_DIRTY=1 BB_RELEASE=v9.9.7 \
    BB_RELEASE_URL="file://$dep/mirror" BB_RELEASE_SKIP_ATTESTATION=1 BOARD_API_CLIENT_ID=app BOARD_API_AUDIENCE=api://bb \
    "$@" "$REAL_INFRA/deploy.sh" >"$dep/log" 2>&1
}
passed_param() { grep -qxF -- "$1" "$dep/args"; }
depstate="$BB_STATE_DIR/deploytest/state.json"
check "deploy with connectors and push" deploy OKTA_ORG_URL=https://contoso.okta.com OKTA_CLIENT_ID=oc1 \
  OKTA_SIGNING_KEY_URL=https://kv.vault.azure.net/keys/okta SERVICENOW_INSTANCE_URL=https://contoso.service-now.com \
  SERVICENOW_CLIENT_ID=sn1 SERVICENOW_CLIENT_SECRET=hush-snow JIRA_BASE_URL=https://contoso.atlassian.net JIRA_EMAIL=bot@contoso.com \
  NOTIFY_NTFY_URL=https://ntfy.example.com/hush-topic NOTIFY_NTFY_TOKEN=tk_hush 'SERVICENOW_ASSIGNMENT_GROUP=SOC\Tier 2' JIRA_PROJECT_KEY=SOC JIRA_API_TOKEN=hush-jira TICKET_ON_PLAYBOOK=true APNS_TEAM_ID=TEAM123456 APNS_KEY_ID=KEYID12345 \
  APNS_BUNDLE_ID=com.contoso.bb APNS_AUTH_KEY=hush-apns SENTINEL_WORKSPACE_RESOURCE_ID=/subscriptions/s/ws
check "SENTINEL_WORKSPACE_RESOURCE_ID reaches the template" passed_param sentinelWorkspaceResourceId=/subscriptions/s/ws
check "webhook delivery interval has a default" passed_param agentWakeupSeconds=5
if deploy AGENT_WAKEUP_SECONDS=7; then fail "an uneven AGENT_WAKEUP_SECONDS should be refused"; else pass "an uneven AGENT_WAKEUP_SECONDS is refused"; fi
check "no secret value in state" bash -c 'test -f "$1" && ! grep -q hush "$1"' _ "$depstate"
if deploy BB_YES=1; then fail "a remembered connector without its secret should be refused"; else pass "a remembered connector without its secret is refused"; fi
check "the refusal names the secret to pass" grep -q "SERVICENOW_CLIENT_SECRET isn't" "$dep/log"
check "nothing was deployed" test ! -f "$dep/args"
check "re-run with only the secrets" deploy SERVICENOW_CLIENT_SECRET=hush-snow JIRA_API_TOKEN=hush-jira APNS_AUTH_KEY=hush-apns
check "a cleared ntfy URL is warned about" grep -q "NOTIFY_NTFY_URL was set on the last deploy but not now" "$dep/log"
check "re-run again" deploy SERVICENOW_CLIENT_SECRET=hush-snow JIRA_API_TOKEN=hush-jira APNS_AUTH_KEY=hush-apns
check "a backslash survives every re-run" passed_param 'serviceNowAssignmentGroup=SOC\Tier 2'
for p in oktaOrgUrl=https://contoso.okta.com oktaClientId=oc1 oktaSigningKeyUrl=https://kv.vault.azure.net/keys/okta \
  serviceNowInstanceUrl=https://contoso.service-now.com serviceNowClientId=sn1 jiraBaseUrl=https://contoso.atlassian.net \
  jiraEmail=bot@contoso.com jiraProjectKey=SOC ticketOnPlaybook=true apnsTeamId=TEAM123456 apnsKeyId=KEYID12345 \
  apnsBundleId=com.contoso.bb sentinelWorkspaceResourceId=/subscriptions/s/ws; do
  check "remembered: $p" passed_param "$p"
done
check "connectors set empty are turned off" deploy SERVICENOW_INSTANCE_URL='' JIRA_BASE_URL=''
check "the empty value reaches the template" passed_param serviceNowInstanceUrl=

# 5d. The wizard's default choice (preflight first) names the resource group. The answers never write policy.json: the
# existing file is used, or a custom path is given.
if [[ -f "$REAL_INFRA/../policy.json" ]]; then policy_answer=1; else policy_answer=$'4\npolicy.example.json'; fi
printf 'wiztest\n\n2\n2\n%s\nn\nn\n\n\n' "$policy_answer" | "$REAL_INFRA/wizard.sh" >"$WORK/wizard.log" 2>&1 || true
check "wizard passes the default resource group" grep -q "RESOURCE_GROUP=rg-blueboard-wiztest" "$WORK/wizard.log"
printf 'wiztest\n\n2\n1\nlatest\nv1.2.3\n%s\nn\nn\n\n3\n' "$policy_answer" | "$REAL_INFRA/wizard.sh" >"$WORK/wizard2.log" 2>&1 || true
check "wizard asks again for something that isn't a release tag" grep -q "Must be a release tag" "$WORK/wizard2.log"
check "wizard passes the release tag given" grep -q "BB_RELEASE=v1.2.3" "$WORK/wizard2.log"
check "wizard's preflight runs to its verdict" grep -qE "preflight (passed|found problems)" "$WORK/wizard.log"

# 6. Australia only.
if LOCATION=westus2 "$REAL_INFRA/up.sh" >/dev/null 2>&1; then fail "non-Australian region accepted"; else pass "non-Australian region refused"; fi

# 7. The old .deploy/<env>.env state moves into state.json once.
rm -rf "$BB_STATE_DIR"
mkdir -p "$REAL_INFRA/../.deploy"
legacy="$REAL_INFRA/../.deploy/uptest-legacy.env"
printf "BOARD_API_CLIENT_ID=abc\nAPI_HOST=api.example.net\n" >"$legacy"
if (
  export BB_ENV=uptest-legacy
  source "$REAL_INFRA/lib.sh"
  state_load >/dev/null
  [[ "$BOARD_API_CLIENT_ID" == abc ]]
); then pass "legacy .deploy state migrated"; else fail "legacy .deploy state migrated"; fi
check "legacy file renamed" test -f "$legacy.migrated"
rm -f "$legacy" "$legacy.migrated"
rmdir "$REAL_INFRA/../.deploy" 2>/dev/null || true

echo
if [[ $fails -eq 0 ]]; then echo "up.sh: all checks passed"; else
  echo "up.sh: $fails check(s) failed (last log below)"
  cat "$WORK/last.log"
  exit 1
fi
