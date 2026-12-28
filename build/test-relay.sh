#!/usr/bin/env bash
# Run in infra after npm ci. No lookups or stage credentials.
set -euo pipefail
synth() {
  local args=() setting
  for setting in "$@"; do args+=(-c "$setting"); done
  npx --no-install cdk synth --ci --no-lookups --quiet "${args[@]}"
}
refuse() {
  local reason=$1 diagnostic
  shift
  if diagnostic=$(synth "$@" 2>&1) || ! grep -Fq "$reason" <<<"$diagnostic"; then
    echo "::error::Relay guard failed. Expected $reason"
    exit 1
  fi
}
machine=(ownRelay=true alarmEmail=fixture@example.invalid)
tickets=(relayTickets=true requireRelayTickets=true)
synth "${machine[@]}"
synth "${machine[@]}" relayTickets=true
synth "${machine[@]}" "${tickets[@]}" firstTicketChordVersion=1.0.0 minRelayChordVersion=1.0.0
refuse "needs alarmEmail" ownRelay=true
refuse "needs alarmEmail" "${machine[@]}" reserveRelayCheck=false
refuse "Only dev and prod" stage=other ownRelay=true
refuse "needs relayTickets" "${machine[@]}" requireRelayTickets=true minRelayChordVersion=1.0.0 firstTicketChordVersion=1.0.0
refuse "nonzero" "${machine[@]}" "${tickets[@]}" firstTicketChordVersion=1.0.0
refuse "first ticket release" "${machine[@]}" "${tickets[@]}" minRelayChordVersion=1.0.0
refuse "first ticket release" "${machine[@]}" "${tickets[@]}" minRelayChordVersion=1.0.1 firstTicketChordVersion=1.0.0
for old in 0.9.9 1.0.0-beta.42 1.0.0-beta.3 1.0.0-beta.041 1.0.0-unknown; do
  refuse "first ticket release" "${machine[@]}" "${tickets[@]}" "minRelayChordVersion=$old" "firstTicketChordVersion=$old"
done
