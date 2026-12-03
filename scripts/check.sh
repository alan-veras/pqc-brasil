#!/usr/bin/env bash
# One TLS handshake per site: which key exchange group does the server pick
# when the client offers a post-quantum hybrid first? No HTTP request is sent.
set -euo pipefail
cd "$(dirname "$0")/.."

GROUPS_OFFERED="X25519MLKEM768:X25519:P-256:P-384"
openssl list -tls-groups | grep -q X25519MLKEM768 || { echo "OpenSSL 3.5+ required" >&2; exit 1; }

# probe HOST GROUPS -> JSON object
probe() {
  local host=$1 groups=$2 out proto group cert status
  out=$(timeout 15 openssl s_client -connect "$host:443" -servername "$host" \
        -groups "$groups" </dev/null 2>&1) || true
  proto=$(sed -n 's/^Protocol: *//p;s/^ *Protocol *: *//p' <<<"$out" | head -n1)
  group=$(sed -n 's/^Negotiated TLS1.3 group: //p' <<<"$out" | head -n1)
  [ -n "$group" ] && [ "$group" != "<NULL>" ] ||
    group=$(sed -n 's/^\(Peer\|Server\) Temp Key: //p' <<<"$out" | head -n1 | sed 's/, [0-9]* bits//')
  if ! grep -q 'BEGIN CERTIFICATE' <<<"$out"; then
    status="not_measured"; proto=""; group=""; cert=""
  else
    cert=$(openssl x509 -noout -text <<<"$out" 2>/dev/null |
      awk -F': ' '/Public Key Algorithm/{a=$2} /Public-Key:/{b=$2} /NIST CURVE/{c=$2}
        END{if(a ~ /rsa/){gsub(/[() a-z]/,"",b); print "RSA " b} else if(c){print "ECC " c} else print a}')
    case $group in *MLKEM*) status="pq" ;; *) status="classical" ;; esac
  fi
  jq -nc --arg status "$status" --arg tls "$proto" --arg group "$group" --arg cert "$cert" \
    '{status:$status, tls:$tls, group:$group, cert:$cert}'
}

# Controls: the script must be able to say "no". Abort if it cannot.
[ "$(probe s3.sa-east-1.amazonaws.com X25519 | jq -r .status)" = classical ] ||
  { echo "control failed: X25519-only client was not reported as classical" >&2; exit 1; }
[ "$(probe does-not-exist.invalid "$GROUPS_OFFERED" | jq -r .status)" = not_measured ] ||
  { echo "control failed: invalid host was measured" >&2; exit 1; }

results=$(tail -n +2 sites.csv | while IFS=, read -r category name host; do
  probe "$host" "$GROUPS_OFFERED" </dev/null |
    jq -c --arg c "$category" --arg n "$name" --arg h "$host" '{category:$c, name:$n, host:$h} + .'
  sleep 1
done | jq -s .)

# Do not publish a run where almost nothing answered.
total=$(jq length <<<"$results")
measured=$(jq '[.[] | select(.status != "not_measured")] | length' <<<"$results")
[ $((measured * 2)) -ge "$total" ] || { echo "only $measured of $total measured" >&2; exit 1; }

now=$(date -u +%Y-%m-%dT%H:%M:%SZ)
jq -n --arg date "$now" --arg openssl "$(openssl version)" --arg groups "$GROUPS_OFFERED" \
  --arg origin "${ORIGIN:-local machine}" --argjson results "$results" \
  '{date:$date, openssl:$openssl, groups:$groups, origin:$origin, results:$results}' \
  > docs/data/latest.json
cp docs/data/latest.json "data/history/${now%%T*}.json"
echo "measured $measured of $total"
