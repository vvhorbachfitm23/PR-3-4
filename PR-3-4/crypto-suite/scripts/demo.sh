#!/usr/bin/env bash
# Повна демонстрація всіх завдань ПР №3-4 у командному режимі.
# Запуск з кореня проєкту:  bash scripts/demo.sh
# Паролі передаються через змінні середовища лише для автоматизації демо;
# в інтерактивному режимі програма питає їх приховано (getpass).
set -u
cd "$(dirname "$0")/.."
PY=${PY:-python3}
CS="$PY -m cryptosuite"

export CRYPTOSUITE_KS_PASSWORD="Demo-Master-Pass-2026"
export CRYPTOSUITE_PASSWORD="Alice-Key-Pass-2026"
rm -rf demo_run && mkdir -p demo_run && cd demo_run
CS="$PY -m cryptosuite"
export PYTHONPATH="$(cd .. && pwd)"
cp ../data/sample.txt .

step() { echo; echo "=================================================================="; echo "### $*"; echo "=================================================================="; }

step "1. Симетричне шифрування: сховище ключів, режими, ротація"
$CS keystore init --max-age-days 90 --max-uses 1000
$CS keystore new --label docs --bits 256
for m in GCM CBC-HMAC CTR-HMAC CHACHA20; do
  $CS sym enc --label docs --mode $m --in sample.txt --out out/sample.$m.enc
  $CS sym dec --in out/sample.$m.enc --out out/sample.$m.dec && cmp sample.txt out/sample.$m.dec && echo "  ✔ $m: розшифрований файл ідентичний оригіналу"
done
echo; echo "--- заголовок контейнера GCM (відкрита частина):"; head -c 200 out/sample.GCM.enc | strings | head -2
$CS keystore list
$CS keystore rotate --label docs
$CS sym enc --label docs --mode GCM --text "Новий документ після ротації" --out out/after_rotation.enc
echo "--- старий файл (зашифрований ключем, що став retired) все ще розшифровується:"
$CS sym dec --in out/sample.GCM.enc
$CS keystore list
echo "--- сирий ключ base64 замість сховища:"
K=$($CS sym genkey --bits 128 2>/dev/null)
$CS sym enc --key "$K" --mode CBC --text "Привіт, AES-128-CBC+HMAC" --out out/raw.enc
$CS sym dec --key "$K" --in out/raw.enc

step "2. Асиметричне шифрування: RSA та ECC, PEM, підпис"
$CS asym gen --type rsa-3072 --priv keys/alice.pem --pub keys/alice.pub.pem --export OPENSSH DER
$CS asym gen --type ec-p256  --priv keys/bob.pem   --pub keys/bob.pub.pem
echo "--- приватний ключ зберігається зашифрованим (PKCS#8):"; head -1 keys/alice.pem
echo "--- публічний ключ (PEM):"; cat keys/bob.pub.pem
$CS asym info --key keys/alice.pub.pem
$CS asym enc --pub keys/alice.pub.pem --text "Короткий секрет для RSA-OAEP" --out out/rsa.bin
$CS asym dec --priv keys/alice.pem --in out/rsa.bin
$CS asym enc --pub keys/bob.pub.pem --in sample.txt --out out/ecies.bin
$CS asym dec --priv keys/bob.pem --in out/ecies.bin
$CS asym sign --priv keys/alice.pem --in sample.txt --sig out/sample.rsa.sig
$CS asym verify --pub keys/alice.pub.pem --in sample.txt --sig out/sample.rsa.sig
$CS asym sign --priv keys/bob.pem --in sample.txt --sig out/sample.ec.sig
$CS asym verify --pub keys/bob.pub.pem --in sample.txt --sig out/sample.ec.sig
echo "--- змінюємо файл і перевіряємо підпис знову:"
cp sample.txt tampered.txt; echo "!" >> tampered.txt
$CS asym verify --pub keys/alice.pub.pem --in tampered.txt --sig out/sample.rsa.sig; echo "  (код виходу: $?)"

step "3. Гібридне шифрування: Боб -> Аліса (з підписом Боба)"
head -c 2000000 /dev/urandom > big.bin
CRYPTOSUITE_SIGN_PASSWORD="$CRYPTOSUITE_PASSWORD" $CS hybrid enc --to keys/alice.pub.pem --sign-with keys/bob.pem --in big.bin --out out/big.hyb
$CS hybrid dec --priv keys/alice.pem --sender keys/bob.pub.pem --require-signature --in out/big.hyb --out out/big.dec
cmp big.bin out/big.dec && echo "  ✔ 2 МБ відновлено без змін"
$CS hybrid enc --to keys/bob.pub.pem --text "Привіт, Бобе! Це гібрид AES-GCM + ECIES" --out out/msg.hyb
$CS hybrid dec --priv keys/bob.pem --in out/msg.hyb
echo "--- спроба Аліси розшифрувати повідомлення для Боба:"
$CS hybrid dec --priv keys/alice.pem --in out/msg.hyb; echo "  (код виходу: $?)"

step "4. Обробка виняткових ситуацій"
$CS demo-errors
echo "--- приклади з CLI:"
$CS sym dec --key "не_base64!!" --in out/raw.enc; echo "  (код виходу: $?)"
CRYPTOSUITE_PASSWORD=wrongpass1 $CS asym sign --priv keys/alice.pem --in sample.txt --sig out/x.sig; echo "  (код виходу: $?)"
$CS asym verify --pub sample.txt --in sample.txt --sig out/sample.rsa.sig; echo "  (код виходу: $?)"
$PY - <<'EOF'
d = bytearray(open("out/sample.GCM.enc","rb").read()); d[-5] ^= 0xFF
open("out/corrupted.enc","wb").write(d)
EOF
$CS sym dec --in out/corrupted.enc; echo "  (код виходу: $?)"

step "5. Журнал подій (останні 25 записів)"
$CS log --tail 25
echo; echo "Сирий журнал: demo_run/logs/crypto.jsonl"; tail -n 3 logs/crypto.jsonl
