#!/bin/sh
set -e
sed "s/CHANGE_ME_TURNSTILE_INTERNAL_SECRET/${TURNSTILE_INTERNAL_SECRET}/g" /config/praxis-gateway.yaml > /run/gateway.yaml
exec /usr/local/bin/praxis-ai -c /run/gateway.yaml
