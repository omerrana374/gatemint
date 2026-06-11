#!/bin/bash
# Generates RSA-2048 key pair for JWT RS256 signing.
# Run once before starting the server: ./scripts/gen_keys.sh

set -e

mkdir -p keys

# Generate private key
openssl genrsa -out keys/private.pem 2048

# Extract public key
openssl rsa -in keys/private.pem -pubout -out keys/public.pem

echo "Keys generated:"
echo "  Private: keys/private.pem  (keep secret, never commit)"
echo "  Public:  keys/public.pem   (safe to share with other services for token verification)"
