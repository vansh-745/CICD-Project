#!/usr/bin/env bash
set -euo pipefail
export RG_CI_KEY="$(python -c 'import secrets; print(secrets.token_urlsafe(32))')"
export RG_URL=http://127.0.0.1:8000 RG_DEMO=0
export RG_DB="$PWD/build/live.sqlite"
unset RG_REVIEWER_KEY RG_READER_KEY
rm -f build/deployment-health.json build/decision.json build/verification.txt
container="rg-checkout-${GITHUB_RUN_ID:-local}-${GITHUB_RUN_ATTEMPT:-1}"
gate_pid=''
cleanup(){ if [[ -n "$gate_pid" ]]; then kill "$gate_pid" 2>/dev/null || true; wait "$gate_pid" 2>/dev/null || true; fi; docker rm -f "$container" >/dev/null 2>&1 || true; }
trap cleanup EXIT
python -m uvicorn releaseguard.api:app --host 127.0.0.1 --port 8000 > build/gate.log 2>&1 &
gate_pid=$!
for i in {1..40}; do
  if curl -fsS http://127.0.0.1:8000/api/v1/health >/dev/null 2>&1; then break; fi
  kill -0 "$gate_pid"; sleep 1
done
curl -fsS http://127.0.0.1:8000/api/v1/health >/dev/null
# REVIEW/BLOCK/network failure = nonzero; no deployment. No continue-on-error.
python -m releaseguard.cli assess build/manifest.json --output build/decision.json
sha256sum -c build/checkout.sha256
python -m releaseguard.cli verify build/decision.json build/manifest.json --artifact build/checkout.tar | tee build/verification.txt
# Load the same archive after verification, validate image ID, run by ID not tag.
docker load -i build/checkout.tar
image_id="$(cat build/image-id.txt)"
[[ "$image_id" =~ ^sha256:[0-9a-f]{64}$ ]]
[[ "$(docker image inspect --format '{{.Id}}' releaseguard-checkout:ci)" == "$image_id" ]]
docker run -d --name "$container" --read-only --cap-drop ALL --security-opt no-new-privileges --memory 128m --cpus 0.5 -p 127.0.0.1:18080:8080 "$image_id"
for i in {1..30}; do
  if curl -fsS http://127.0.0.1:18080/health > build/health.tmp; then
    python -c 'import json; assert json.load(open("build/health.tmp"))["status"]=="ok"'
    mv build/health.tmp build/deployment-health.json
    exit 0
  fi
  sleep 1
done
exit 1
