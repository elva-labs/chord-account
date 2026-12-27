#!/usr/bin/env bash
# Blocks an account from the relay, or clears its block, in the deployment whose main stack is named. A block sets
# relay_blocked to 1 in the account's META and ends the relay connection of each of its registered devices, so the
# account is cut off at once; the authorizer refuses its devices from then on. Clearing removes the attribute.
# Runs with the credentials of the stage's chord-account-relay-block role, which the Relay block workflow assumes.
#
#   ops/relay-block.sh <main stack> <account id> block|clear
set -euo pipefail

if [ $# -ne 3 ]; then
  echo "usage: $0 <main stack> <account id> block|clear" >&2
  exit 2
fi
stack=$1 account=$2 action=$3

if ! [[ $account =~ ^[A-Za-z0-9_-]{22}$ ]]; then
  echo "::error::An account id is 22 characters of base64url."
  exit 1
fi
case $action in
  block) update=('SET #blocked = :one' --expression-attribute-values '{":one":{"N":"1"}}') ;;
  clear) update=('REMOVE #blocked') ;;
  *)
    echo "::error::The action is block or clear, not '$action'."
    exit 1
    ;;
esac

if ! outputs=$(aws cloudformation describe-stacks --stack-name "$stack" --query 'Stacks[0].Outputs' --output json 2>/dev/null); then
  echo "::error::Could not read the stack outputs."
  exit 1
fi
output() {
  jq -r --arg name "$1" '.[] | select(.OutputKey == $name) | .OutputValue' <<<"$outputs"
}
table=$(output AccountTable)
endpoint=$(output RelayDataEndpoint)
parameter=$(output RelayCommandParameter)
host=
if [ -n "$parameter" ]; then
  host="link-1.${ACCOUNT_DOMAIN:?The stage needs ACCOUNT_DOMAIN}"
fi
if [ -z "$table" ] || [ "$table" = None ] || [ -z "$endpoint" ] || [ "$endpoint" = None ]; then
  echo "::error::$stack does not name the account table and the relay's data endpoint."
  exit 1
fi

key=$(jq -nc --arg pk "ACCOUNT#$account" '{pk: {S: $pk}, sk: {S: "META"}}')
# The condition keeps the update from making a META for an account that does not exist.
if ! aws dynamodb update-item --table-name "$table" --key "$key" \
  --condition-expression 'attribute_exists(#pk)' \
  --expression-attribute-names '{"#blocked":"relay_blocked","#pk":"pk"}' \
  --update-expression "${update[@]}" 2>"${RUNNER_TEMP:-/tmp}/update.err"; then
  if grep -q ConditionalCheckFailedException "${RUNNER_TEMP:-/tmp}/update.err"; then
    echo "::error::There is no such account."
  else
    echo "::error::The relay block could not be updated." >&2
  fi
  exit 1
fi

if [ "$action" = clear ]; then
  echo "The relay block is cleared."
  exit 0
fi

query=(--table-name "$table")
if [ -n "$host" ]; then
  query+=(--consistent-read)
fi
if ! devices=$(aws dynamodb query "${query[@]}" \
  --key-condition-expression '#pk = :pk AND begins_with(#sk, :device)' \
  --expression-attribute-names '{"#pk":"pk","#sk":"sk"}' \
  --expression-attribute-values "$(jq -nc --arg pk "ACCOUNT#$account" '{":pk": {S: $pk}, ":device": {S: "DEVICE#"}}')" \
  --projection-expression '#sk' --output json 2>/dev/null | jq -r '.Items[].sk.S | sub("^DEVICE#"; "")' 2>/dev/null); then
  echo "::error::The block is in place, but the device list could not be read. No disconnections were requested. Run the block again."
  exit 1
fi

# Keep the secret out of arguments, diagnostics and the workflow log.
send_batch() {
  local header
  header=$(AWS_MAX_ATTEMPTS=3 aws ssm get-parameter --name "$parameter" --with-decryption \
    --cli-connect-timeout 5 --cli-read-timeout 5 --output json |
    jq -er '.Parameter | select(.Type == "SecureString") | .Value | fromjson | .current |
      select(type == "string" and length >= 32 and (test("[^!-~]") | not)) | "X-Relay-Secret: " + .') || return 1
  printf '%s\n' "$header" | curl -q --silent --max-time 5 --header @- \
    --header 'Content-Type: application/json' --data "$1" --output /dev/null \
    --write-out '%{http_code}' "https://$host:8443/command" | grep -x 200 >/dev/null
}

end_own() {
  set +x
  local batches body
  batches=$(jq -Rsc --arg account "$account" '
    split("\n") | map(select(length > 0)) |
    range(0;length;24) as $i | {op:"end",account:$account,devices:.[$i:$i+24]}' <<<"$devices") || return 1
  local failed=0
  while read -r body; do
    if ! send_batch "$body" && ! (sleep 1 && send_batch "$body") && ! (sleep 2 && send_batch "$body"); then
      failed=1
    fi
  done <<<"$batches"
  return "$failed"
}

own=
if [ -n "$host" ] && [ -n "$devices" ]; then
  end_own 2>/dev/null &
  own=$!
fi

ended=0 failed=0
for device in $devices; do
  if AWS_MAX_ATTEMPTS=4 aws iot-data delete-connection --endpoint-url "https://$endpoint" --client-id "$device" \
    2>"${RUNNER_TEMP:-/tmp}/delete.err"; then
    ended=$((ended + 1))
  elif grep -q ResourceNotFoundException "${RUNNER_TEMP:-/tmp}/delete.err"; then
    : # Not connected.
  else
    failed=$((failed + 1))
  fi
done
if [ -n "$own" ] && ! wait "$own"; then
  echo "::warning::Could not confirm all disconnections at Chord's relay. Rechecks close remaining connections within about a minute. If checks are down, connections close five minutes after the last good check or at credential expiry, whichever comes first."
fi
echo "The account is blocked from the relay. Connections ended: $ended. Failed: $failed."
if [ "$failed" -gt 0 ]; then
  echo "::warning::$failed connections were not ended; the authorizer refuses them at their next refresh within about ten minutes."
fi
