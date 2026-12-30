#!/usr/bin/env bash
# Compile the refund circuit and run a Groth16 setup.
# The setup here is a single local contribution: fine for the demo,
# not for production, which needs a multi-party ceremony.
set -euo pipefail
cd "$(dirname "$0")"
mkdir -p build
SNARKJS="node ../node_modules/snarkjs/build/cli.cjs"

circom circuits/refund.circom --r1cs --wasm -o build -l ../node_modules > build/compile.log
grep -E "non-linear|linear constraints" build/compile.log

if [ ! -f build/pot12_final.ptau ]; then
  $SNARKJS powersoftau new bn128 12 build/pot12_0000.ptau > /dev/null
  $SNARKJS powersoftau contribute build/pot12_0000.ptau build/pot12_0001.ptau \
    --name="agent-gate dev" -e="$(head -c 64 /dev/urandom | base64)" > /dev/null
  $SNARKJS powersoftau prepare phase2 build/pot12_0001.ptau build/pot12_final.ptau > /dev/null
fi
$SNARKJS groth16 setup build/refund.r1cs build/pot12_final.ptau build/refund_0000.zkey > /dev/null
$SNARKJS zkey contribute build/refund_0000.zkey build/refund.zkey \
  --name="agent-gate dev" -e="$(head -c 64 /dev/urandom | base64)" > /dev/null
$SNARKJS zkey export verificationkey build/refund.zkey refund_vkey.json > /dev/null
echo "built: build/refund_js/refund.wasm, build/refund.zkey, refund_vkey.json"
