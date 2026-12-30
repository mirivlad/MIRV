#!/usr/bin/env bash
# TMS #380 acceptance: real Linux agent native install/registration/collection
# plus full Playwright PC discovery, adoption, asset card and rescan scenario.
set -euo pipefail
cd "$(dirname "$0")/.."
repo=$PWD
work=".work/agent-pc-e2e-$$"
label="mirv-test=agent-pc-$$"
mkdir -p "$work/tmp"
cleanup() {
  docker ps -aq --filter "label=$label" 2>/dev/null | xargs -r docker rm -f >/dev/null 2>&1 || true
  rm -rf "$repo/$work"
}
trap cleanup EXIT HUP INT TERM
if command -v go >/dev/null 2>&1; then
  (cd agent && go build -trimpath -buildvcs=false -o "$repo/$work/mirv-agent" ./cmd/mirv-agent)
else
  mkdir -p .work/agent-pc-e2e-gocache .work/agent-pc-e2e-gomodcache
  docker run --rm -u "$(id -u):$(id -g)" \
    -e HOME=/work/.work -e GOCACHE=/work/.work/agent-pc-e2e-gocache -e GOMODCACHE=/work/.work/agent-pc-e2e-gomodcache \
    -v "$PWD:/work" -w /work/agent golang:1.26.12-bookworm sh -ec \
    "CGO_ENABLED=0 go build -trimpath -buildvcs=false -o /work/$work/mirv-agent ./cmd/mirv-agent"
fi
mkdir -p "${MIRV_PC_SCREENSHOT_DIR:-$repo/.work/agent-pc-screenshots}"
engines=(chromium)
if [[ "${MIRV_FIREFOX_SMOKE:-0}" = 1 ]]; then engines+=(firefox); fi
for engine in "${engines[@]}"; do
  echo "Running agent-pc Playwright scenario ($engine)"
  MIRV_PC_ENGINE="$engine" \
  MIRV_AGENT_BINARY="$repo/$work/mirv-agent" \
  MIRV_PC_TEMP_DIR="$repo/$work/tmp" \
  MIRV_PC_SCREENSHOT_DIR="${MIRV_PC_SCREENSHOT_DIR:-$repo/.work/agent-pc-screenshots}" \
  MIRV_AGENT_TEST_LABEL="$label" \
  node web/agent-pc-smoke.mjs
done
