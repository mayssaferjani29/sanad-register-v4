#!/usr/bin/env bash
# Runs the witness firmware on a PC (fake LoRa, flash and NVS), then checks the logs it wrote
# with the same code the web verifier uses. Needs git, cmake, g++ and Node 20 or later.
set -euo pipefail
cd "$(dirname "$0")"
mkdir -p build
MB="${MBEDTLS_DIR:-build/mbedtls}"
if [ ! -f "$MB/build/library/libmbedcrypto.a" ]; then
  if [ ! -d "$MB" ]; then
    git clone --depth 1 -b v3.6.2 --recurse-submodules --shallow-submodules https://github.com/Mbed-TLS/mbedtls.git "$MB"
  fi
  cmake -S "$MB" -B "$MB/build" -DENABLE_TESTING=OFF -DENABLE_PROGRAMS=OFF -DCMAKE_BUILD_TYPE=Release > /dev/null
  cmake --build "$MB/build" --target mbedcrypto -j 2 > /dev/null
fi
g++ -std=c++17 -O1 -Wall -Wextra -Ihote/shim -I../temoin/src -I"$MB/include" -include esp_random.h \
  hote/scenario.cpp ../temoin/src/main.cpp ../temoin/src/registre_core.cpp \
  "$MB/build/library/libmbedcrypto.a" -o build/scenario
rm -rf sortie && mkdir -p sortie/flash
echo "== Witness firmware on a PC"
./build/scenario sortie | grep -E "^\[(PASS|FAIL)\]|TESTS"
echo "== Web verifier"
node verif.test.mjs sortie
echo "== Browser simulator writes the firmware's format"
g++ -std=c++17 -O1 -I../temoin/src -I"$MB/include" hote/verifier_c.cpp ../temoin/src/registre_core.cpp \
  "$MB/build/library/libmbedcrypto.a" -o build/verifier_c
node simulateur.test.mjs sortie
./build/verifier_c sortie/simule.log
./build/verifier_c sortie/simule2.log
./build/verifier_c sortie/normal.log
