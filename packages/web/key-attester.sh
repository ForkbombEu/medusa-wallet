#!/bin/sh
# Makes the deployment's key attester at the first start of the container: an EC P-256 key and its self-signed
# certificate, in one JSON file nginx serves as <BASE_PATH>key-attester.json, PRIVATE KEY INCLUDED, for every browser to
# sign key attestations with (docs/deploy-coolify.md). It is a public test key: it proves nothing about who signs.
#
# The nginx image runs it from /docker-entrypoint.d before nginx starts, and stops the container when a script there
# fails, so this one always ends well: without an attester the site still works. The file is made only on a mounted
# volume, only when there is none, and never changed afterwards.

dir=/var/lib/medusa
file=$dir/key-attester.json

log() {
  echo "key-attester: $*"
}

fingerprint() {
  sed -n 's/.*"certificate":"\([A-Za-z0-9+/=]*\)".*/\1/p' "$file" 2>/dev/null | openssl base64 -d -A |
    openssl x509 -inform DER -noout -fingerprint -sha256 2>/dev/null | sed 's/.*=//'
}

# base64url of stdin, without padding.
base64url() {
  openssl base64 -A | tr '+/' '-_' | tr -d '='
}

# Writes the attester's JSON to $1, working in the directory $2; fails when any step does.
generate() {
  cat > "$2/openssl.cnf" <<'EOF' || return 1
[req]
prompt = no
distinguished_name = name
x509_extensions = extensions
[name]
CN = Medusa PUBLIC TEST Key Attester
[extensions]
keyUsage = critical, digitalSignature
subjectKeyIdentifier = hash
EOF
  openssl ecparam -name prime256v1 -genkey -noout -out "$2/key.pem" &&
    openssl req -x509 -new -sha256 -days 3650 -config "$2/openssl.cnf" -key "$2/key.pem" -outform DER \
      -out "$2/certificate.der" &&
    openssl ec -in "$2/key.pem" -outform DER -out "$2/key.der" 2>/dev/null || return 1
  # RFC 5915 with a named curve: d is the 32 bytes after the 7 byte head, x and y the last 64 bytes.
  [ "$(wc -c < "$2/key.der")" -eq 121 ] || return 1
  d=$(tail -c +8 "$2/key.der" | head -c 32 | base64url)
  x=$(tail -c 64 "$2/key.der" | head -c 32 | base64url)
  y=$(tail -c 32 "$2/key.der" | base64url)
  certificate=$(openssl base64 -A -in "$2/certificate.der") || return 1
  [ "${#d}/${#x}/${#y}" = 43/43/43 ] && [ -n "$certificate" ] || return 1
  printf '{"privateJwk":{"kty":"EC","crv":"P-256","x":"%s","y":"%s","d":"%s"},"certificate":"%s"}\n' \
    "$x" "$y" "$d" "$certificate" > "$1"
}

create() {
  work=$(mktemp -d) || return 1
  # Beside the file, so naming it is atomic.
  part=$(mktemp "$dir/.key-attester.XXXXXX" 2>/dev/null) || {
    rm -rf "$work"
    return 1
  }
  trap 'rm -rf "$work" "$part"' EXIT
  trap 'exit 0' HUP INT TERM
  # ln gives the finished file its name in one step, and fails rather than replace one another container just made.
  generate "$part" "$work" && chmod 644 "$part" && sync "$part" && ln "$part" "$file"
}

if [ -e "$file" ] || [ -L "$file" ]; then
  if sha256=$(fingerprint) && [ -n "$sha256" ]; then
    log "using $file, certificate SHA-256 $sha256"
  else
    log "WARNING: $file exists but is not readable as a key attester. It is left as it is, and the site runs without its attester; to make a new one, delete the file and restart."
  fi
elif ! mountpoint -q "$dir"; then
  log "no volume is mounted on $dir: the site runs without its own key attester. Mount a persistent volume there to have one."
elif create; then
  log "created $file, certificate SHA-256 $(fingerprint). Its private key is public: test use only."
elif [ -e "$file" ]; then
  log "using $file, made by another container meanwhile, certificate SHA-256 $(fingerprint)"
else
  log "WARNING: could not create $file, which needs $dir writable by uid $(id -u): the site runs without its own key attester."
fi
exit 0
