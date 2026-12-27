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
    package=$(readlink verified)
    cp /etc/chord/"$package"/{cert,key,environment} /etc/chord/
    activate "$package"
    ;;
  install)
    test -f /etc/chord/ready
    package=$(mktemp -d release.XXXXXXXX)
    tar -xf - -C "$package" --no-same-owner
    (cd "$package"
     ssh-keygen -Y verify -f /etc/chord/signers -I ci -n chord-relay -s SHA256SUMS.sig < SHA256SUMS
     sha256sum --strict -c SHA256SUMS)
    chmod 755 "$package" "$package/relay"
    activate "$package"
    ;;
  prune)
    package=$(readlink current)
    install -d -m 700 "/etc/chord/$package"
    cp /etc/chord/{cert,key,environment} "/etc/chord/$package/"
    if test -L verified; then
        ln -sfn "$(readlink verified)" previous
    fi
    ln -sfn "$package" next
    mv -Tf next verified
    for dir in release.*; do
        if ! [ "$dir" -ef current ] && ! [ "$dir" -ef previous ]; then
            rm -rf -- "$dir" "/etc/chord/$dir"
        fi
    done
    ;;
  *) exit 2 ;;
esac
