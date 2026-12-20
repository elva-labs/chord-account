#!/usr/bin/env bash
# Activates a cost allocation tag in the AWS account the credentials are for, so that a budget on the tag counts.
# The key is known to billing only up to a day after the first resource carrying it exists; until then the call
# refuses it, which passes with a notice and is tried again by the next deploy. Activating a tag that is active
# changes nothing. Runs with the credentials of the deploy role, which the Deploy workflows assume.
#
#   ops/cost-tag.sh <tag key>
set -euo pipefail

if [ $# -ne 1 ]; then
  echo "usage: $0 <tag key>" >&2
  exit 2
fi
key=$1

# Cost Explorer answers in us-east-1 alone.
if answer=$(aws ce update-cost-allocation-tags-status --region us-east-1 --output json \
  --cost-allocation-tags-status "TagKey=$key,Status=Active" 2>&1); then
  errors=$(jq -r '.Errors // [] | map("\(.Code // ""): \(.Message // "")") | join("; ")' <<<"$answer")
  if [ -z "$errors" ]; then
    echo "The cost allocation tag $key is active."
    exit 0
  fi
else
  errors=$answer
fi

if grep -Eqi 'AccessDenied|not authorized|UnauthorizedOperation' <<<"$errors"; then
  echo "::error::The deploy role may not activate the cost allocation tag $key. It needs ce:UpdateCostAllocationTagsStatus, and when the AWS account is a member of an organization only the organization's management account can activate tags: activate $key there by hand. AWS answered: $errors"
  exit 1
fi
if grep -Eqi 'TagKeysNotFound|not found|not exist|missing|^404:' <<<"$errors"; then
  echo "::notice::Billing does not know the tag key $key yet; it does up to a day after the first resource carrying it exists. The next deploy activates it. AWS answered: $errors"
  exit 0
fi
echo "::error::The cost allocation tag $key was not activated. AWS answered: $errors"
exit 1
