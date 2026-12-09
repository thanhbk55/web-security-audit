#!/bin/sh
# Regenerates the TLS fixtures used by the test suite.
#
# These keys and certificates are TEST DATA ONLY. They are published in the
# repository on purpose, protect nothing, and are trusted by nothing except
# the mock servers in tests/. Works with OpenSSL and LibreSSL.
#
#   ca.crt                 test root CA
#   intermediate.crt       intermediate CA signed by the root
#   good.crt / good.key    valid leaf for the *.test fixture hosts (signed by the intermediate)
#   expired.crt/.key       leaf whose validity ended in 2021
#   wronghost.crt/.key     valid leaf for a different host name
#   selfsigned.crt/.key    self-signed leaf
set -eu
cd "$(dirname "$0")"
WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT
mkdir "$WORK/db" && : > "$WORK/db/index.txt" && echo 1000 > "$WORK/db/serial"

# Writes the OpenSSL config for one certificate: $1 = common name, $2 = subjectAltName.
# (Values are written literally; LibreSSL neither honours -subj with prompt=no nor $ENV:: here.)
config() {
cat > "$WORK/openssl.cnf" <<EOF
[ req ]
distinguished_name = dn
prompt = no
[ dn ]
O = web-security-audit test fixtures
CN = $1
[ v3_ca ]
basicConstraints = critical, CA:TRUE
keyUsage = critical, keyCertSign, cRLSign
subjectKeyIdentifier = hash
[ v3_leaf ]
basicConstraints = critical, CA:FALSE
keyUsage = critical, digitalSignature, keyEncipherment
extendedKeyUsage = serverAuth
subjectAltName = $2
[ ca ]
default_ca = test_ca
[ test_ca ]
dir = $WORK/db
database = $WORK/db/index.txt
serial = $WORK/db/serial
new_certs_dir = $WORK/db
default_md = sha256
policy = policy_any
unique_subject = no
[ policy_any ]
organizationName = optional
commonName = supplied
EOF
}

# Root and intermediate (valid about 100 years so the fixtures never need rotating).
config "WSA Test Root CA" "DNS:unused.test"
openssl req -x509 -newkey rsa:2048 -nodes -sha256 -days 36500 -config "$WORK/openssl.cnf" -extensions v3_ca \
  -keyout "$WORK/ca.key" -out ca.crt 2>/dev/null
config "WSA Test Intermediate CA" "DNS:unused.test"
openssl req -newkey rsa:2048 -nodes -config "$WORK/openssl.cnf" -keyout "$WORK/int.key" -out "$WORK/int.csr" 2>/dev/null
openssl ca -batch -config "$WORK/openssl.cnf" -cert ca.crt -keyfile "$WORK/ca.key" -extensions v3_ca \
  -startdate 20250101000000Z -enddate 21250101000000Z -in "$WORK/int.csr" -out "$WORK/int.pem" 2>/dev/null
openssl x509 -in "$WORK/int.pem" -out intermediate.crt

leaf() { # file name, common name, subjectAltName, start date, end date
  config "$2" "$3"
  openssl req -newkey rsa:2048 -nodes -config "$WORK/openssl.cnf" -keyout "$1.key" -out "$WORK/$1.csr" 2>/dev/null
  openssl ca -batch -config "$WORK/openssl.cnf" -cert intermediate.crt -keyfile "$WORK/int.key" -extensions v3_leaf \
    -startdate "$4" -enddate "$5" -in "$WORK/$1.csr" -out "$WORK/$1.pem" 2>/dev/null
  openssl x509 -in "$WORK/$1.pem" -out "$1.crt"
}

HOSTS="DNS:secure.test,DNS:www.secure.test,DNS:mta-sts.secure.test,DNS:legacy.test,DNS:www.legacy.test,DNS:plain.test,DNS:data.iana.org,DNS:rdap.registry.test,DNS:localhost,IP:127.0.0.1"
leaf good secure.test "$HOSTS" 20250101000000Z 21250101000000Z
leaf expired expired.test "DNS:expired.test" 20200101000000Z 20210101000000Z
leaf wronghost other.test "DNS:other.test" 20250101000000Z 21250101000000Z

config "selfsigned.test" "DNS:selfsigned.test"
openssl req -x509 -newkey rsa:2048 -nodes -sha256 -days 36500 -config "$WORK/openssl.cnf" -extensions v3_leaf \
  -keyout selfsigned.key -out selfsigned.crt 2>/dev/null

echo "Fixtures written to $(pwd)"
