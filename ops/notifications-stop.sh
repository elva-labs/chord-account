#!/usr/bin/env bash
# Sets or clears the notifications' stop switch in the deployment whose main stack is named. While it is set, the
# sender drops every message without sending it and the API creates no intent to wake phones; clearing it lets new
# events wake phones again, and nothing is sent for the events created while it was set. Runs with the credentials of
# the stage's chord-account-push-stop role, which the Notifications stop workflow assumes.
#
#   ops/notifications-stop.sh <main stack> stop|clear
set -euo pipefail

if [ $# -ne 2 ]; then
  echo "usage: $0 <main stack> stop|clear" >&2
  exit 2
fi
stack=$1 action=$2

case $action in
  stop | clear) ;;
  *)
    echo "::error::The action is stop or clear, not '$action'."
    exit 1
    ;;
esac

table=$(aws cloudformation describe-stacks --stack-name "$stack" \
  --query "Stacks[0].Outputs[?OutputKey=='NotificationsTable'].OutputValue" --output text)
if [ -z "$table" ] || [ "$table" = None ]; then
  echo "::error::$stack does not name the notifications table."
  exit 1
fi

key='{"pk":{"S":"SENDER"},"sk":{"S":"STOP"}}'
if [ "$action" = stop ]; then
  aws dynamodb put-item --table-name "$table" \
    --item '{"pk":{"S":"SENDER"},"sk":{"S":"STOP"},"stopped":{"N":"1"}}'
  echo "The stop switch is set: no message goes to any phone until it is cleared."
else
  aws dynamodb delete-item --table-name "$table" --key "$key"
  echo "The stop switch is cleared: new events wake phones again."
fi
