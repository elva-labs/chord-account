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
  echo "::error::An account id is 22 characters of base64url, not '$account'."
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

output() {
  aws cloudformation describe-stacks --stack-name "$stack" \
    --query "Stacks[0].Outputs[?OutputKey=='$1'].OutputValue" --output text
}
table=$(output AccountTable)
endpoint=$(output RelayDataEndpoint)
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
    echo "::error::There is no account $account."
  else
    cat "${RUNNER_TEMP:-/tmp}/update.err" >&2
  fi
  exit 1
fi

if [ "$action" = clear ]; then
  echo "The relay block of $account is cleared."
  exit 0
fi

devices=$(aws dynamodb query --table-name "$table" \
  --key-condition-expression '#pk = :pk AND begins_with(#sk, :device)' \
  --expression-attribute-names '{"#pk":"pk","#sk":"sk"}' \
  --expression-attribute-values "$(jq -nc --arg pk "ACCOUNT#$account" '{":pk": {S: $pk}, ":device": {S: "DEVICE#"}}')" \
  --projection-expression '#sk' --output json | jq -r '.Items[].sk.S | sub("^DEVICE#"; "")')

ended=0 failed=0
for device in $devices; do
  if aws iot-data delete-connection --endpoint-url "https://$endpoint" --client-id "$device" \
    2>"${RUNNER_TEMP:-/tmp}/delete.err"; then
    ended=$((ended + 1))
  elif grep -q ResourceNotFoundException "${RUNNER_TEMP:-/tmp}/delete.err"; then
    : # Not connected.
  else
    failed=$((failed + 1))
    cat "${RUNNER_TEMP:-/tmp}/delete.err" >&2
  fi
done
echo "$account is blocked from the relay. Connections ended: $ended. Failed: $failed."
if [ "$failed" -gt 0 ]; then
  echo "::warning::$failed connections were not ended; the authorizer refuses them at their next refresh."
fi
