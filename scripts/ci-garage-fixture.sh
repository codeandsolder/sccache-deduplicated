#!/usr/bin/env bash
set -euo pipefail
umask 077
dir="${RUNNER_TEMP:?}/garage-cas-experiment"
mkdir -p "$dir"
garage="$dir/garage"
curl -fsSL --retry 3 https://garagehq.deuxfleurs.fr/_releases/v2.4.1/x86_64-unknown-linux-musl/garage -o "$garage"
printf '%s  %s\n' ae49f8de4aaee6b5ca305f7cbdccc8cd8a29b2804aac074649f18bfb83d0a2b6 "$garage" | sha256sum -c -
chmod 700 "$garage"
secret=$(openssl rand -hex 32)
cat > "$dir/garage.toml" <<EOF
metadata_dir = "$dir/meta"
data_dir = "$dir/data"
db_engine = "lmdb"
replication_factor = 1
rpc_bind_addr = "127.0.0.1:19481"
rpc_public_addr = "127.0.0.1:19481"
rpc_secret = "$secret"
[s3_api]
s3_region = "garage"
api_bind_addr = "127.0.0.1:19480"
root_domain = ".s3.garage.localhost"
EOF
"$garage" -c "$dir/garage.toml" server >"$dir/server.log" 2>&1 &
echo "$!" > "$dir/garage.pid"
g=("$garage" -c "$dir/garage.toml")
for ((i=0;i<60;i++)); do
    if "${g[@]}" status >/dev/null 2>&1; then break; fi
    sleep 1
done
"${g[@]}" status
node=$("${g[@]}" node id | cut -d@ -f1)
"${g[@]}" layout assign -z ci -c 100G "$node"
"${g[@]}" layout apply --version 1
"${g[@]}" bucket create cas
key="GK$(openssl rand -hex 12)"
password=$(openssl rand -hex 32)
"${g[@]}" key import --yes -n cas "$key" "$password" >/dev/null
"${g[@]}" bucket allow cas --read --write --key cas >/dev/null
jq -n --arg key "$key" --arg secret "$password" '{endpoint:"http://127.0.0.1:19480",bucket:"cas",region:"garage",prefix:"fixture",access_key:$key,secret_key:$secret}' > "$dir/fixture.json"
# Abandoned ticket payloads are transient; retained owner objects are not.
curl -fsS --aws-sigv4 'aws:amz:garage:s3' --user "$key:$password" -H 'x-amz-content-sha256: UNSIGNED-PAYLOAD' -H 'Content-Type: application/xml' -X PUT --data-binary '<LifecycleConfiguration><Rule><ID>transfers</ID><Filter><Prefix>transfers/</Prefix></Filter><Status>Enabled</Status><Expiration><Days>1</Days></Expiration></Rule></LifecycleConfiguration>' 'http://127.0.0.1:19480/cas?lifecycle'
# Verify a signed object round trip before the tests start.
printf 'garage fixture' > "$dir/probe"
curl -fsS --aws-sigv4 'aws:amz:garage:s3' --user "$key:$password" -H 'x-amz-content-sha256: UNSIGNED-PAYLOAD' -T "$dir/probe" http://127.0.0.1:19480/cas/probe
curl -fsS --aws-sigv4 'aws:amz:garage:s3' --user "$key:$password" -H 'x-amz-content-sha256: UNSIGNED-PAYLOAD' http://127.0.0.1:19480/cas/probe | cmp "$dir/probe" -
rm "$dir/probe"
echo "Garage CAS fixture ready"
