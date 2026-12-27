#!/usr/bin/env bash
# Exercise the workflow script with local stand-ins for AWS and the command listener.
set -euo pipefail
export RUNNER_TEMP
RUNNER_TEMP=$(mktemp -d)
trap 'rm -rf "$RUNNER_TEMP"' EXIT
export PATH="$RUNNER_TEMP:$PATH"
cat >"$RUNNER_TEMP/aws" <<'AWS'
#!/usr/bin/env bash
set -eu
echo "$1 $2" >>"$RUNNER_TEMP/calls"
case "$1 $2" in
  'cloudformation describe-stacks')
    jq -nc --arg enabled "$enabled" '
      {AccountTable:"accounts", RelayDataEndpoint:"iot.example.com"} +
      (if $enabled=="yes" then {RelayCommandParameter:"/command"} else {} end)
      | to_entries | map({OutputKey:.key, OutputValue:.value})' ;;
  'dynamodb update-item') ;;
  'dynamodb query')
    if [[ $scenario == list_failure ]]; then echo 'private-error' >&2; exit 1; fi
    echo '{"Items":[{"sk":{"S":"DEVICE#AQEBAQEBAQEBAQEBAQEBAQ"}},{"sk":{"S":"DEVICE#AgICAgICAgICAgICAgICAg"}}]}' ;;
  'ssm get-parameter')
    [[ $* == *"--name /command --with-decryption"* ]]
    [[ $scenario != unavailable ]] || exit 1
    jq -nc '{Parameter:{Type:"SecureString",Value:({current:("dummy" * 8)}|tojson)}}' ;;
  'iot-data delete-connection')
    echo "${!#}" >>"$RUNNER_TEMP/iot"
    echo "device ${!#} at iot.example.com" >&2
    exit "$iot_status" ;;
  *) exit 1 ;;
esac
AWS
cat >"$RUNNER_TEMP/curl" <<'CURL'
#!/usr/bin/env bash
set -eu
[[ $* != *dummy* && ${!#} == https://link-1.example.com:8443/command ]]
[[ $(cat) == "X-Relay-Secret: $(printf 'dummy%.0s' {1..8})" ]]
while [[ $1 != --data ]]; do shift; done
echo "$2" >"$RUNNER_TEMP/body"
echo attempt >>"$RUNNER_TEMP/tries"
if [[ $scenario == retry && $(wc -l <"$RUNNER_TEMP/tries") -eq 1 ]]; then echo 503; else echo "$status"; fi
CURL
chmod +x "$RUNNER_TEMP/aws" "$RUNNER_TEMP/curl"
export ACCOUNT_DOMAIN=example.com
export enabled status iot_status scenario
for scenario in off clear block list_failure retry refused unavailable iot_failure; do
  enabled=yes action=block status=200 iot_status=0
  case $scenario in
    off) enabled=no ;;
    clear) action=clear ;;
    refused) status=403 ;;
    iot_failure) iot_status=1 ;;
  esac
  for file in body calls iot tries; do : >"$RUNNER_TEMP/$file"; done
  rc=0
  result=$(bash "$(dirname "$0")/relay-block.sh" stack oKCgoKCgoKCgoKCgoKCgoA "$action" 2>&1) || rc=$?
  if [[ $scenario == list_failure ]]; then
    [[ $rc == 1 && $result == *"block is in place"* && $result != *private-error* ]]
    [[ ! -s "$RUNNER_TEMP/iot" && ! -s "$RUNNER_TEMP/body" ]]
    continue
  fi
  [[ $rc == 0 ]]
  if [[ $scenario == retry ]]; then [[ $(wc -l <"$RUNNER_TEMP/tries") -eq 2 ]]; fi
  if [[ $scenario == refused ]]; then
    [[ $(wc -l <"$RUNNER_TEMP/tries") -eq 3 && $result == *"five minutes"* ]]
  fi
  [[ $result != *dummy* && $result != *iot.example.com* && $result != *link-1* && $result != *oKCgoKCgoKCgoKCgoKCgoA* ]]
  [[ $(sed -n 2p "$RUNNER_TEMP/calls") == "dynamodb update-item" ]]
  if [[ $action == clear ]]; then
    [[ $(wc -l <"$RUNNER_TEMP/calls") -eq 2 ]]
    continue
  fi
  [[ $(sed -n 3p "$RUNNER_TEMP/calls") == "dynamodb query" ]]
  expected=$(jq '.[0].request' "$(dirname "$0")/../api/tests/vectors/relay/command.json")
  diff <(jq -r '.devices[]' <<<"$expected") "$RUNNER_TEMP/iot"
  if [[ $enabled == no ]]; then
    if grep -q ssm "$RUNNER_TEMP/calls"; then exit 1; fi
    [[ ! -s "$RUNNER_TEMP/body" ]]
  elif [[ $scenario == unavailable ]]; then
    [[ $result == *"Could not confirm"* ]]
    [[ ! -s "$RUNNER_TEMP/body" ]]
  else
    [[ $(jq -S . "$RUNNER_TEMP/body") == "$(jq -S . <<<"$expected")" ]]
    if [[ $status == 403 ]]; then
      [[ $result == *"Could not confirm"* ]]
    else
      [[ $result != *"Could not confirm"* ]]
    fi
  fi
done
