#!/usr/bin/env bash
# Records what changed and opens a pull request with it, so approving a
# server's change is a review like any other. Run by action.yml after a check
# that found a difference. New and changed tools stay switched off in the
# change it proposes: merging it accepts the record, not the tools.
#
# Usage: refresh-pr.sh <mcp-contract version> <markdown report>
set -euo pipefail

# Where the job's checkout stands now. Each refresh branches from here and puts
# the checkout back, so a second refresh in the same job carries only its own change.
start=$(git rev-parse HEAD)
start_branch=$(git symbolic-ref --quiet --short HEAD || true)

restore() {
  if [ -n "$start_branch" ]; then
    git switch --quiet "$start_branch"
  else
    git switch --quiet --detach "$start"
  fi
}

version=$1
report=$2

# CONFIGS is split and globbed on purpose: it names one or more files.
# shellcheck disable=SC2153,SC2206
configs=($CONFIGS)
files=()

# The same isolation the check had: the server that changed is the one approve runs again.
sandbox=()
if [ "${SANDBOX:-false}" = true ]; then sandbox=(--sandbox --sandbox-image "$SANDBOX_IMAGE"); fi

# The record beside a config, named as the CLI's schemaPathFor names it: the
# config's name without its last extension, then .schema.json.
schema_for() {
  local base=${1##*/}
  local dir=${1%"$base"}
  local stem=$base

  case $base in ?*.*) stem=${base%.*} ;; esac
  printf '%s%s.schema.json' "$dir" "$stem"
}

for config in "${configs[@]}"; do
  if npx -y "mcp-contract@$version" approve "$config" "${sandbox[@]}"; then
    files+=("$config" "$(schema_for "$config")")
  else
    echo "::warning::approve $config failed; it is left out of the pull request."
  fi
done

if [ "${#files[@]}" = 0 ]; then
  echo "Nothing to record: no config could be approved."
  exit 0
fi

if [ -z "$(git status --porcelain -- "${files[@]}")" ]; then
  echo "Nothing to record: approve wrote no change."
  exit 0
fi

# One branch per workflow, job and set of configs, so each check refreshes its
# own pull request, including matrix jobs that check different configs.
check=$(printf '%s' "$CONFIGS" | git hash-object --stdin | cut -c1-8)
branch="mcp-contract/refresh-$(printf '%s-%s' "$GITHUB_WORKFLOW" "$GITHUB_JOB" | tr -c 'A-Za-z0-9._-' '-')-$check"
base=$GITHUB_REF_NAME

trap restore EXIT
git switch --quiet -C "$branch" "$start"
git add -- "${files[@]}"
git -c user.name='github-actions[bot]' -c user.email='41898282+github-actions[bot]@users.noreply.github.com' \
  commit --quiet -m "Record the MCP server changes mcp-contract found"
git push --quiet --force "https://x-access-token:${MCP_CONTRACT_GITHUB_TOKEN}@${GITHUB_SERVER_URL#https://}/${GITHUB_REPOSITORY}.git" "HEAD:refs/heads/$branch"

body=$(mktemp)
{
  echo "mcp-contract found these changes and recorded them. New and changed tools stay switched off: merging accepts the record, and switching a tool on is a separate edit."
  echo
  cat "$report"
} >"$body"

# The token goes to gh alone, never into the environment a server starts with.
existing=$(GH_TOKEN=$MCP_CONTRACT_GITHUB_TOKEN gh pr list --head "$branch" --state open --json number --jq '.[0].number // empty')

if [ -z "$existing" ]; then
  GH_TOKEN=$MCP_CONTRACT_GITHUB_TOKEN gh pr create --head "$branch" --base "$base" \
    --title "mcp-contract: record MCP server changes in $CONFIGS" --body-file "$body"
else
  GH_TOKEN=$MCP_CONTRACT_GITHUB_TOKEN gh pr edit "$existing" --body-file "$body"
fi
