#!/usr/bin/env bash
# End-to-end test on made-up data. Run: bash run_tests.sh
cd "$(mktemp -d)"; V="$OLDPWD/vault.py"
export VAULT_PASSPHRASE='demo-only-correct-horse-battery'
run() { echo; echo "\$ $*" | sed "s|$V|vault.py|"; "$@"; echo "[exit code $?]"; }
mkdir -p company/hr company/finance/2026 company/empty
echo "Name,Role
Asha,Analyst" > company/hr/staff.csv
echo "Q4 budget: 120000" > company/finance/2026/budget.txt
head -c 200000 /dev/urandom > company/logo.bin
: > company/blank.txt

echo "=== 1. Encrypt ==="
run python3 "$V" encrypt company locked --backup key-backup.json
run ls locked
echo; echo "=== 2. Restore and compare ==="
run python3 "$V" decrypt locked restored
run diff -r company restored
echo; echo "=== 3. Wrong passphrase ==="
VAULT_PASSPHRASE='not-the-passphrase' run python3 "$V" decrypt locked nope
echo; echo "=== 4. Lost key file, recover with backup ==="
mv locked/key.json lost-key.json
run python3 "$V" verify locked
run python3 "$V" verify locked --keyfile key-backup.json
mv lost-key.json locked/key.json
echo; echo "=== 5. Tampered file: only intact files come back ==="
cp -r locked broken
B=$(ls -S broken | head -1)
printf 'XXXX' | dd of="broken/$B" bs=1 seek=100 conv=notrunc status=none
run python3 "$V" decrypt broken partial
run test ! -e partial/logo.bin
echo; echo "=== 6. No overwriting ==="
run python3 "$V" decrypt locked restored
