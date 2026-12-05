#!/bin/sh
# Download the public inputs into data/ (not committed except the pinned root store).
# - CCADB: every disclosed WebPKI intermediate, with PEM and key algorithm.
# - Tranco: the research top-1M list (ID recorded in data/tranco.id).
# - Chrome Root Store: root_store.certs from chromium at a pinned commit.
set -eu
cd "$(dirname "$0")/.."
mkdir -p data
CRS_COMMIT="${CRS_COMMIT:-main}"
if [ ! -s data/ccadb-intermediates.csv ]; then
  curl -fsSL -o data/ccadb-intermediates.csv \
    "https://ccadb.my.salesforce-sites.com/mozilla/PublicAllIntermediateCertsWithPEMCSV"
fi
if [ ! -s data/tranco.csv ]; then
  ID="${TRANCO_ID:-$(curl -fsSL https://tranco-list.eu/top-1m-id)}"
  curl -fsSL -o data/tranco.zip "https://tranco-list.eu/download_daily/${ID}"
  unzip -o -q data/tranco.zip -d data/ && mv data/top-1m.csv data/tranco.csv && rm data/tranco.zip
  echo "$ID" > data/tranco.id
fi
if [ ! -s src/curvefall/data/root_store.certs ]; then
  mkdir -p src/curvefall/data
  curl -fsSL "https://chromium.googlesource.com/chromium/src/+/${CRS_COMMIT}/net/data/ssl/chrome_root_store/root_store.certs?format=TEXT" \
    | base64 -d > src/curvefall/data/root_store.certs
  curl -fsSL "https://api.github.com/repos/chromium/chromium/commits?path=net/data/ssl/chrome_root_store/root_store.certs&per_page=1" \
    | python3 -c "import json,sys;c=json.load(sys.stdin)[0];print(c['sha'], c['commit']['committer']['date'])" \
    > src/curvefall/data/root_store.version
fi
wc -l data/tranco.csv; cat data/tranco.id src/curvefall/data/root_store.version
grep -c 'BEGIN CERTIFICATE' src/curvefall/data/root_store.certs
