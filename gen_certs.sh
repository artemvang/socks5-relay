#!/usr/bin/env bash
# Generates a self-signed CA, a relay server cert, and one agent client cert.
# Tenant id is encoded as the agent cert's CN (here: "1234"). Generate one
# agent cert per tenant in production; revoke by removing/replacing.
set -euo pipefail

cd "$(dirname "$0")"
mkdir -p certs
cd certs

DAYS=3650
TENANT="${1:-1234}"

if [[ ! -f ca.crt ]]; then
    openssl genrsa -out ca.key 2048
    openssl req -x509 -new -nodes -key ca.key -sha256 -days "$DAYS" \
        -subj "/CN=socks-relay-ca" -out ca.crt
fi

if [[ ! -f relay.crt ]]; then
    openssl genrsa -out relay.key 2048
    openssl req -new -key relay.key -subj "/CN=relay" -out relay.csr
    cat > relay.ext <<EOF
subjectAltName = DNS:relay,DNS:localhost,IP:127.0.0.1
extendedKeyUsage = serverAuth
EOF
    openssl x509 -req -in relay.csr -CA ca.crt -CAkey ca.key -CAcreateserial \
        -out relay.crt -days "$DAYS" -sha256 -extfile relay.ext
    rm relay.csr relay.ext
fi

# Agent cert: CN = tenant id. Relay enforces clientAuth EKU.
openssl genrsa -out "agent-${TENANT}.key" 2048
openssl req -new -key "agent-${TENANT}.key" -subj "/CN=${TENANT}" -out "agent-${TENANT}.csr"
cat > "agent-${TENANT}.ext" <<EOF
extendedKeyUsage = clientAuth
EOF
openssl x509 -req -in "agent-${TENANT}.csr" -CA ca.crt -CAkey ca.key -CAcreateserial \
    -out "agent-${TENANT}.crt" -days "$DAYS" -sha256 -extfile "agent-${TENANT}.ext"
rm "agent-${TENANT}.csr" "agent-${TENANT}.ext"

echo "Generated:"
ls -1 *.crt *.key
