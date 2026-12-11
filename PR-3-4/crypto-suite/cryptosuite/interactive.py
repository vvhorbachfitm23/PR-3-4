"""Інтерактивне консольне меню (прототип застосунку, завдання 5)."""
from __future__ import annotations

import getpass
import os

from . import asymmetric as asym
from . import benchmark, errors_demo, service
from . import symmetric as sym
from .cli import show
from .errors import CryptoSuiteError, ValidationError
from .keystore import DEFAULT_PATH, KeyStore

MENU = """
╔══════════════════════════════════════════════════════╗
║            CryptoSuite — головне меню                ║
╠══════════════════════════════════════════════════════╣
║  1. Симетричне шифрування (AES / ChaCha20)           ║
║  2. Симетричне дешифрування                          ║
║  3. Генерація пари асиметричних ключів (RSA / ECC)   ║
║  4. Цифровий підпис                                  ║
║  5. Перевірка підпису                                ║
║  6. Гібридне шифрування (AES-GCM + RSA/ECC)          ║
║  7. Гібридне дешифрування                            ║
║  8. Сховище ключів: список / ротація / відкликання   ║
║  9. Швидкий бенчмарк                                 ║
║ 10. Демонстрація обробки помилок                     ║
║ 11. Переглянути журнал                               ║
║  0. Вихід                                            ║
╚══════════════════════════════════════════════════════╝"""


def ask(prompt: str, default: str | None = None, choices: list[str] | None = None) -> str:
    while True:
        suffix = f" [{default}]" if default else ""
        v = input(f"{prompt}{suffix}: ").strip() or (default or "")
        if not v:
            print("  ! Значення не може бути порожнім")
            continue
        if choices and v.upper() not in [c.upper() for c in choices]:
            print(f"  ! Допустимі значення: {', '.join(choices)}")
            continue
        return v


def ask_file(prompt: str, must_exist: bool = True, default: str | None = None) -> str:
    while True:
        p = ask(prompt, default)
        if must_exist and not os.path.isfile(p):
            print(f"  ! Файл '{p}' не знайдено")
            continue
        return p


def ask_data() -> tuple[bytes, str]:
    src = ask("Джерело даних: (t)екст чи (f)айл", "t", ["t", "f"]).lower()
    if src == "t":
        return ask("Введіть текст").encode("utf-8"), "<text>"
    p = ask_file("Шлях до файлу")
    return service._read(p), p


class Session:
    def __init__(self):
        self.ks: KeyStore | None = None

    def keystore(self) -> KeyStore:
        if self.ks is None:
            path = ask("Файл сховища ключів", DEFAULT_PATH)
            if os.path.exists(path):
                self.ks = KeyStore.open(getpass.getpass("Майстер-пароль: "), path)
            else:
                print("Сховище не знайдено — буде створене нове.")
                p1 = getpass.getpass("Новий майстер-пароль (≥8 символів): ")
                if p1 != getpass.getpass("Повторіть: "):
                    raise ValidationError("Паролі не збігаються")
                self.ks = KeyStore.create(p1, path)
        return self.ks

    # ------------------------------------------------------------------ пункти меню
    def sym_enc(self):
        mode = sym.normalize_mode(ask(f"Режим ({', '.join(sym.MODES)})", "GCM", list(sym.MODES) + ["CBC", "CTR"]))
        bits = 256 if mode == "CHACHA20" else int(ask("Розмір ключа AES (128/192/256)", "256", ["128", "192", "256"]))
        use_ks = ask("Ключ: (s)ховище чи (r)учний base64", "s", ["s", "r"]).lower() == "s"
        raw = None if use_ks else sym.key_from_b64(getpass.getpass("Ключ (base64, ввід приховано): "), mode)
        data, src = ask_data()
        out = ask("Вихідний файл", "outputs/message.enc")
        ks = self.keystore() if use_ks else None
        label = ask("Мітка ключа", "default") if use_ks else "raw"
        show(service.sym_encrypt(data, out, mode, ks=ks, label=label, bits=bits, raw_key=raw, src=src))

    def sym_dec(self):
        inp = ask_file("Зашифрований файл", default="outputs/message.enc")
        use_ks = ask("Ключ: (s)ховище чи (r)учний base64", "s", ["s", "r"]).lower() == "s"
        raw = None if use_ks else sym.key_from_b64(getpass.getpass("Ключ (base64): "))
        out = input("Вихідний файл (Enter — показати на екрані): ").strip() or None
        show(service.sym_decrypt(inp, out, ks=self.keystore() if use_ks else None, raw_key=raw), text_output=not out)

    def asym_gen(self):
        kind = ask(f"Тип ключа ({', '.join(asym.KEY_TYPES)})", "rsa-3072", list(asym.KEY_TYPES)).lower()
        name = ask("Ім'я пари (файли keys/<ім'я>.pem і keys/<ім'я>.pub.pem)", "user")
        pw = getpass.getpass("Пароль для приватного ключа (≥8 символів): ")
        if pw != getpass.getpass("Повторіть: "):
            raise ValidationError("Паролі не збігаються")
        exp = ("OPENSSH",) if kind not in ("x25519",) and ask("Експортувати також у OpenSSH? (y/n)", "n", ["y", "n"]) == "y" else ()
        show(service.asym_generate(kind, f"keys/{name}.pem", f"keys/{name}.pub.pem", pw, exp))

    def sign(self):
        data, src = ask_data()
        priv = ask_file("Приватний ключ (PEM)", default="keys/user.pem")
        show(service.asym_sign(data, priv, getpass.getpass("Пароль: "), ask("Файл підпису", "outputs/message.sig"), src))

    def verify(self):
        data, src = ask_data()
        pub = ask_file("Публічний ключ (PEM)", default="keys/user.pub.pem")
        sig = ask_file("Файл підпису", default="outputs/message.sig")
        show(service.asym_verify(data, pub, sig, src))
        print("ПІДПИС ДІЙСНИЙ ✔")

    def hyb_enc(self):
        data, src = ask_data()
        pub = ask_file("Публічний ключ отримувача", default="keys/user.pub.pem")
        signer = input("Приватний ключ відправника для підпису (Enter — без підпису): ").strip() or None
        spw = getpass.getpass("Пароль ключа відправника: ") if signer else None
        out = ask("Вихідний файл", "outputs/message.hyb")
        show(service.hybrid_encrypt(data, pub, out, signer_priv_path=signer, signer_password=spw, src=src))

    def hyb_dec(self):
        inp = ask_file("Гібридний контейнер", default="outputs/message.hyb")
        priv = ask_file("Ваш приватний ключ", default="keys/user.pem")
        pw = getpass.getpass("Пароль: ")
        sender = input("Публічний ключ відправника (Enter — не перевіряти підпис): ").strip() or None
        out = input("Вихідний файл (Enter — показати на екрані): ").strip() or None
        show(service.hybrid_decrypt(inp, priv, pw, out, signer_pub_path=sender), text_output=not out)

    def keys(self):
        ks = self.keystore()
        for m in ks.list_keys():
            print(f"  {m.key_id}  {m.label:<10} {m.bits:>3} біт  {m.status:<8} використань: {m.uses:<5} діє до {m.expires}")
        act = ask("(n)овий, (r)отація, (x) відкликати, (b) назад", "b", ["n", "r", "x", "b"]).lower()
        if act == "n":
            m, _ = ks.new_key(ask("Мітка"), int(ask("Біт", "256", ["128", "192", "256"])))
            print(f"Створено {m.key_id}")
        elif act == "r":
            m, _ = ks.rotate(ask("Мітка", "default"))
            print(f"Новий активний ключ {m.key_id}; попередній — retired")
        elif act == "x":
            ks.revoke(ask("key_id"))
            print("Відкликано")

    def bench(self):
        benchmark.run("results", quick=True)

    def demo(self):
        for i, r in enumerate(errors_demo.run(), 1):
            print(f"{i:>2}. {'✔' if r['ok'] else '✘'} {r['case']}\n     {r['got']}: {r['message']}")

    def log(self):
        from .cli import cmd_log
        cmd_log(type("A", (), {"tail": 15})())


def main():
    s = Session()
    actions = {"1": s.sym_enc, "2": s.sym_dec, "3": s.asym_gen, "4": s.sign, "5": s.verify, "6": s.hyb_enc,
               "7": s.hyb_dec, "8": s.keys, "9": s.bench, "10": s.demo, "11": s.log}
    while True:
        print(MENU)
        try:
            c = input("Ваш вибір: ").strip()
            if c == "0":
                break
            if c not in actions:
                print("  ! Невідомий пункт меню")
                continue
            actions[c]()
        except CryptoSuiteError as e:
            print(f"\n  ✘ ПОМИЛКА [{e.code}]: {e}")
        except (KeyboardInterrupt, EOFError):
            print("\nДо побачення!")
            break
        input("\nНатисніть Enter, щоб продовжити...")
