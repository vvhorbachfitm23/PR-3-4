# CryptoSuite — ПР №3-4: симетричне, асиметричне та гібридне шифрування

Навчальний модуль на Python (бібліотека [`cryptography`](https://cryptography.io/), бекенд OpenSSL) з консольним застосунком.

| Завдання | Де реалізовано |
|---|---|
| 1. Симетричне шифрування, CSPRNG, salt, режими AES (GCM / CBC+HMAC / CTR+HMAC) і ChaCha20-Poly1305, контроль цілісності, ротація ключів | `cryptosuite/symmetric.py`, `cryptosuite/keystore.py`, `docs/KEY_MANAGEMENT.md` |
| 2. RSA та ECC: генерація, зберігання приватного ключа зашифрованим, експорт PEM/DER/OpenSSH, підпис і перевірка, шифрування/дешифрування | `cryptosuite/asymmetric.py` |
| 3. Гібридне шифрування (AES-256-GCM + RSA-OAEP / ECIES), необов'язковий підпис відправника | `cryptosuite/hybrid.py` |
| 4. Виміри продуктивності, порівняльні таблиці, обробка виняткових ситуацій | `cryptosuite/benchmark.py`, `cryptosuite/errors_demo.py`, `results/` |
| 5. Прототип застосунку (CLI + інтерактивне меню), валідація, детальна інформація про операції, журналювання | `cryptosuite/cli.py`, `cryptosuite/interactive.py`, `cryptosuite/service.py`, `cryptosuite/logger.py` |

## Встановлення на Ubuntu (22.04 / 24.04)

```bash
sudo apt update && sudo apt install -y python3 python3-venv python3-pip git
git clone https://github.com/<ваш-логін>/crypto-suite.git && cd crypto-suite
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
python -m pytest -q            # 26 тестів мають пройти
```

## Швидкий старт

```bash
# інтерактивне меню
python -m cryptosuite menu

# повна автоматична демонстрація всіх 5 завдань
bash scripts/demo.sh | tee demo_output.txt

# бенчмарк (≈1–2 хв; --quick ≈ 15 с) -> results/bench.md, bench.json, *.csv, *.png
python -m cryptosuite bench --out results
```

### Приклади команд

```bash
# 1) симетрія: сховище ключів + шифрування у різних режимах
python -m cryptosuite keystore init
python -m cryptosuite sym enc --label docs --mode GCM      --in data/sample.txt --out outputs/s.gcm
python -m cryptosuite sym enc --label docs --mode CBC-HMAC --in data/sample.txt --out outputs/s.cbc
python -m cryptosuite sym dec --in outputs/s.gcm           # ключ знаходиться за key_id з заголовка
python -m cryptosuite keystore rotate --label docs
python -m cryptosuite keystore list

# 2) асиметрія
python -m cryptosuite asym gen --type rsa-3072 --priv keys/alice.pem --pub keys/alice.pub.pem --export OPENSSH
python -m cryptosuite asym gen --type ec-p256  --priv keys/bob.pem   --pub keys/bob.pub.pem
python -m cryptosuite asym sign   --priv keys/alice.pem     --in data/sample.txt --sig outputs/s.sig
python -m cryptosuite asym verify --pub  keys/alice.pub.pem --in data/sample.txt --sig outputs/s.sig
python -m cryptosuite asym enc --pub keys/alice.pub.pem --text "секрет" --out outputs/r.bin
python -m cryptosuite asym dec --priv keys/alice.pem --in outputs/r.bin

# 3) гібрид: Боб шифрує для Аліси і підписує
python -m cryptosuite hybrid enc --to keys/alice.pub.pem --sign-with keys/bob.pem --in data/sample.txt --out outputs/m.hyb
python -m cryptosuite hybrid dec --priv keys/alice.pem --sender keys/bob.pub.pem --in outputs/m.hyb

# 4) обробка помилок і журнал
python -m cryptosuite demo-errors
python -m cryptosuite log --tail 30
```

Паролі запитуються приховано (`getpass`); для автоматизації їх можна передати змінними
`CRYPTOSUITE_KS_PASSWORD`, `CRYPTOSUITE_PASSWORD`, `CRYPTOSUITE_SIGN_PASSWORD`.

## Формати контейнерів

* Симетричний: `CSY2 | u16 len | JSON{v,mode,alg,key_id,salt,nonce} | ciphertext || tag/HMAC`
  (заголовок автентифікується: AAD для GCM/ChaCha20, частина даних HMAC для CBC/CTR).
* Гібридний: `CHY2 | u16 len | JSON{alg,kem,recipient,wrapped_key,nonce,signer?} | u32 len | ct||tag | u16 len | signature`.

## Безпека (що зроблено)

* лише CSPRNG (`secrets`), жодного `random`;
* scrypt для пароля сховища, HKDF + випадковий salt на кожне повідомлення;
* AEAD (GCM, ChaCha20-Poly1305) або Encrypt-then-MAC з окремим ключем HMAC; HMAC перевіряється до дешифрування;
* RSA-OAEP(SHA-256) і RSA-PSS, ECDSA, Ed25519, ECIES; RSA < 2048 біт заборонено;
* приватні ключі — PKCS#8 зашифровані паролем, файли з правами 0600;
* журнал не містить ключів, паролів і відкритого тексту.

## Структура

```
cryptosuite/   модуль (symmetric, keystore, asymmetric, hybrid, service, cli, interactive, benchmark, errors_demo, logger, errors)
tests/         pytest
scripts/       demo.sh
docs/          KEY_MANAGEMENT.md
results/       результати вимірювань
data/          sample.txt
```
