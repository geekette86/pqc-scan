#!/usr/bin/env bash
# Regenerates the test certificates (100-year validity; the code under test takes "now" as a parameter).
set -euo pipefail
cd "$(dirname "$0")"
tmp=$(mktemp -d); trap 'rm -rf "$tmp"' EXIT

mk() { # <name> <digest> <openssl -newkey args...>
  local name=$1 digest=$2; shift 2
  openssl req -x509 -nodes -days 36500 -"$digest" -newkey "$@" -keyout "$tmp/key" \
    -out "$name.pem" -subj "/CN=$name.example.com" 2>/dev/null
}

mk rsa2048      sha256 rsa:2048
mk rsa1024      sha256 rsa:1024
mk rsa2048-sha1 sha1   rsa:2048
mk ec-p256      sha256 ec -pkeyopt ec_paramgen_curve:P-256
mk ec-p384      sha384 ec -pkeyopt ec_paramgen_curve:P-384
openssl req -x509 -nodes -days 36500 -newkey ed25519 -keyout "$tmp/key" \
  -out ed25519.pem -subj "/CN=ed25519.example.com" 2>/dev/null
# tls.crt usually holds the leaf followed by intermediates: only the first one is analysed.
cat rsa2048.pem ec-p256.pem > chain.pem
