#!/usr/bin/env bash
# Interactive guided deployment wizard for blueboard.
# Asks a few plain-English questions, builds the exact reproducible command,
# optionally runs preflight, and hands off to ./infra/up.sh.
#
# Usage:
#   ./infra/wizard.sh
set -euo pipefail

repo="$(cd "$(dirname "$0")/.." && pwd)"
cd "$repo"

prompt_default() {
  local prompt="$1" default="$2" reply=""
  read -r -p "$prompt [$default]: " reply
  printf '%s' "${reply:-$default}"
}

echo ""
echo "=============================================================="
echo "  blueboard · Guided Azure Deployment Wizard"
echo "=============================================================="
echo "  Safe by default: read-only permissions + dry-run broker."
echo "  Nothing is modified until you confirm at the end."
echo ""

# 1. Environment name
while true; do
  bb_env="$(prompt_default "1) Environment name (lowercase letters, digits, dashes)" "prod")"
  if [[ "$bb_env" =~ ^[a-z0-9][a-z0-9-]{0,20}$ ]]; then
    break
  fi
  echo "   Must match ^[a-z0-9][a-z0-9-]{0,20}$ (e.g. prod, test, soc-pilot)."
done

# 2. Australian region
echo ""
echo "2) Choose an Australian Azure region (data residency enforced):"
echo "   [1] australiaeast      (recommended: availability zones for zone-redundant Postgres HA)"
echo "   [2] australiasoutheast"
reg_choice="$(prompt_default "   Region" "1")"
case "$reg_choice" in
  2|australiasoutheast) location="australiasoutheast" ;;
  *) location="australiaeast" ;;
esac

# 3. Security profile
echo ""
echo "3) Choose a deployment profile:"
echo "   [1] production  (recommended for real data: VNet, Private Endpoints, Key Vault, HA Postgres, TLS 1.3, Sentinel audit export)"
echo "   [2] mvp         (smallest footprint / dry-run pilot: public endpoints with Entra auth, burstable Postgres)"
prof_choice="$(prompt_default "   Profile" "1")"
case "$prof_choice" in
  2|mvp) bb_profile="mvp" ;;
  *) bb_profile="production" ;;
esac

# 4. Release vs source
echo ""
# The newest tag in this checkout, if it has any: never a made-up one. A tag can exist without packages (v1.0.0).
default_tag="$(git describe --tags --abbrev=0 --match 'v[0-9]*' 2>/dev/null || true)"
release_base="${BB_RELEASE_URL:-https://github.com/${BB_RELEASE_REPO:-jusso-dev/blueboard}/releases/download}"
src_default="1"
if [[ -z "$default_tag" ]] || ! curl -fsSIL --max-time 10 -o /dev/null "${release_base%/}/$default_tag/blueboard-$default_tag.sha256" 2>/dev/null; then
  src_default="2"
fi
echo "4) How should application packages be sourced?"
echo "   [1] Verified GitHub Release (recommended in Azure Cloud Shell — no .NET or Node needed)"
echo "   [2] Build locally from this git checkout (requires .NET 10 SDK + Node 22 + pnpm)"
if [[ "$src_default" == "2" ]]; then
  echo "   No packages found for ${default_tag:-this checkout}: choose [1] only if you know a release that has them."
fi
src_choice="$(prompt_default "   Source" "$src_default")"
bb_release=""
if [[ "$src_choice" == "1" ]]; then
  while true; do
    bb_release="$(prompt_default "   Release tag, from github.com/jusso-dev/blueboard/releases" "$default_tag")"
    [[ "$bb_release" =~ ^v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?$ ]] && break
    echo "   Must be a release tag like vX.Y.Z."
  done
fi

# 5. Policy file
echo ""
echo "5) Choose your action policy file:"
if [[ -f "policy.json" ]]; then
  echo "   [1] Use existing ./policy.json"
  echo "   [2] Copy templates/policies/starter-readonly.json     -> policy.json (week-1 read-only pilot)"
  echo "   [3] Copy templates/policies/starter-balanced-soc.json -> policy.json (recommended balanced SOC)"
  echo "   [4] Copy templates/policies/starter-strict-regulated.json -> policy.json (strict 2-approver)"
  pol_default="1"
else
  echo "   [1] Copy templates/policies/starter-balanced-soc.json -> policy.json (recommended balanced SOC)"
  echo "   [2] Copy templates/policies/starter-readonly.json     -> policy.json (week-1 read-only pilot)"
  echo "   [3] Copy templates/policies/starter-strict-regulated.json -> policy.json (strict 2-approver)"
  echo "   [4] Enter custom policy file path"
  pol_default="1"
fi
pol_choice="$(prompt_default "   Policy" "$pol_default")"
policy_file="policy.json"
if [[ -f "policy.json" ]]; then
  case "$pol_choice" in
    1) policy_file="policy.json" ;;
    2) cp templates/policies/starter-readonly.json policy.json ;;
    3) cp templates/policies/starter-balanced-soc.json policy.json ;;
    4) cp templates/policies/starter-strict-regulated.json policy.json ;;
    *) policy_file="$pol_choice" ;;
  esac
else
  case "$pol_choice" in
    1) cp templates/policies/starter-balanced-soc.json policy.json ;;
    2) cp templates/policies/starter-readonly.json policy.json ;;
    3) cp templates/policies/starter-strict-regulated.json policy.json ;;
    4) policy_file="$(prompt_default "   Path to policy JSON" "policy.json")" ;;
    *) cp templates/policies/starter-balanced-soc.json policy.json ;;
  esac
fi

# 6. Optional extras
echo ""
add_me="$(prompt_default "6) Add your signed-in account to blueboard-$bb_env-admins so you can open /setup? (y/n)" "y")"
front_door="$(prompt_default "7) Add Azure Front Door Premium + WAF in front of web & API? (y/n)" "n")"
sentinel_ws="$(prompt_default "8) Optional Sentinel Log Analytics workspace resource ID (blank to skip)" "")"

# The resource group this environment already uses, else up.sh's default (preflight.sh needs it named).
saved_rg="$(jq -r '.RESOURCE_GROUP // empty' "${BB_STATE_DIR:-infra/out}/$bb_env/state.json" 2>/dev/null || true)"
resource_group="${RESOURCE_GROUP:-${saved_rg:-rg-blueboard-$bb_env}}"

# Build env array cleanly
env_args=(
  "BB_ENV=$bb_env"
  "RESOURCE_GROUP=$resource_group"
  "LOCATION=$location"
  "BB_PROFILE=$bb_profile"
  "POLICY_FILE=$policy_file"
)
[[ -n "$bb_release" ]] && env_args+=("BB_RELEASE=$bb_release")
[[ "$add_me" =~ ^[Yy] ]] && env_args+=("GROUP_ADD_ME=1")
if [[ "$front_door" =~ ^[Yy] ]]; then
  env_args+=("FRONT_DOOR=true" "WAF_MODE=Detection")
fi
[[ -n "$sentinel_ws" ]] && env_args+=("SENTINEL_WORKSPACE_RESOURCE_ID=$sentinel_ws")

# Display reproducible command
echo ""
echo "--------------------------------------------------------------"
echo "  Generated deployment command:"
echo "--------------------------------------------------------------"
printf '  '
printf '%q ' "${env_args[@]}"
echo "./infra/up.sh"
echo "--------------------------------------------------------------"
echo ""
echo "Next step:"
echo "  [1] Run read-only preflight first (changes nothing)"
echo "  [2] Run full resumable deploy now (./infra/up.sh)"
echo "  [3] Exit (copy the command above for your change ticket / CI)"
action="$(prompt_default "Choose" "1")"

case "$action" in
  1)
    echo ""
    env "${env_args[@]}" ./infra/preflight.sh
    echo ""
    go_now="$(prompt_default "Preflight finished. Run ./infra/up.sh now? (y/n)" "y")"
    if [[ "$go_now" =~ ^[Yy] ]]; then
      exec env "${env_args[@]}" ./infra/up.sh
    fi
    ;;
  2)
    exec env "${env_args[@]}" ./infra/up.sh
    ;;
  *)
    echo "Done. No changes were made."
    ;;
esac
