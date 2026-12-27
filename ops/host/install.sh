#!/bin/bash
# Called over the authenticated SSH channel. Keep the last working package.
set -euo pipefail
umask 077
cd /opt/chord
activate() {
    ln -sfn "$1" next
    mv -Tf next current
    install -m 644 current/relay.service /etc/systemd/system/
    systemctl daemon-reload
    systemctl enable relay
    systemctl reset-failed relay || true
    systemctl restart relay
}
case "$1" in
  rollback)
    test -L previous
    if test -d /etc/chord/backup; then
        cp /etc/chord/backup/{cert,key,environment} /etc/chord/
    fi
    activate "$(readlink previous)"
    ;;
  install)
    test -f /etc/chord/ready
    if test -L current; then
        ln -sfn "$(readlink current)" previous
    fi
    package=$(mktemp -d release.XXXXXXXX)
    tar -xf - -C "$package" --no-same-owner
    (cd "$package"
     ssh-keygen -Y verify -f /etc/chord/signers -I ci -n chord-relay -s SHA256SUMS.sig < SHA256SUMS
     sha256sum --strict -c SHA256SUMS)
    chmod 755 "$package" "$package/relay"
    activate "$package"
    ;;
  prune)
    rm -rf /etc/chord/backup
    for dir in release.*; do
        if ! [ "$dir" -ef current ] && ! [ "$dir" -ef previous ]; then
            rm -rf -- "$dir"
        fi
    done
    ;;
  *) exit 2 ;;
esac
