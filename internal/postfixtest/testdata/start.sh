#!/bin/sh
# Starts Postfix with the configuration in /pf and waits.
set -e
cp /pf/main.cf /pf/vmailbox /pf/dearpost_transport /pf/hc /pf/bc /etc/postfix/
postmap /etc/postfix/vmailbox /etc/postfix/dearpost_transport
groupadd -g 5000 vmail 2>/dev/null || true
useradd -u 5000 -g 5000 vmail 2>/dev/null || true
mkdir -p /var/mail/vhosts && chown -R 5000:5000 /var/mail/vhosts
cp /etc/resolv.conf /etc/services /etc/hosts /var/spool/postfix/etc/ 2>/dev/null || true
postfix start
exec sleep infinity
