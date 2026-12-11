"""Консольний застосунок: командний режим (argparse) та інтерактивне меню.

Приклади:  python -m cryptosuite --help
           python -m cryptosuite menu
"""
from __future__ import annotations

import argparse
import base64
import getpass
import json
import os
import secrets
import sys

from . import __version__
from . import asymmetric as asym
from . import benchmark, errors_demo, service
from . import symmetric as sym
from .errors import CryptoSuiteError, ValidationError
from .keystore import DEFAULT_PATH, KeyStore
from .logger import LOG_FILE, log_event

LABELS = {"op": "Операція", "alg": "Алгоритм", "key_bits": "Розмір ключа, біт", "key_id": "ID ключа",
          "fingerprint": "Відбиток ключа", "recipient": "Отримувач (відбиток)", "signed": "Підписано",
          "sig_alg": "Алгоритм підпису", "signature": "Підпис", "result": "Результат", "in": "Вхід",
          "out": "Вихід", "sig": "Файл підпису", "priv": "Приватний ключ", "pub": "Публічний ключ",
          "in_bytes": "Розмір входу, Б", "out_bytes": "Розмір виходу, Б", "sig_bytes": "Розмір підпису, Б",
          "overhead_bytes": "Надлишок контейнера, Б", "ms_crypto": "Час криптооперації, мс",
          "ms_total": "Загальний час, мс"}


def show(res: dict, text_output: bool = False) -> None:
    print("─" * 60)
    for k, v in res.items():
        if k == "plaintext" or v is None:
            continue
        if isinstance(v, list):
            v = ", ".join(map(str, v))
        print(f"  {LABELS.get(k, k):<26} {v}")
    print("─" * 60)
    if text_output and "plaintext" in res:
        pt = res["plaintext"]
        try:
            print("Відкритий текст:", pt.decode("utf-8"))
        except UnicodeDecodeError:
            print(f"Відкритий текст (двійкові дані, {len(pt)} Б, base64):", base64.b64encode(pt[:96]).decode(), "...")


def password(arg: str | None, env: str, prompt: str, confirm: bool = False) -> str:
    if arg:
        return arg
    if os.environ.get(env):
        return os.environ[env]
    p = getpass.getpass(prompt)
    if confirm and getpass.getpass("Повторіть: ") != p:
        raise ValidationError("Паролі не збігаються")
    return p


def _input_data(args) -> tuple[bytes, str]:
    if getattr(args, "text", None) is not None:
        return args.text.encode("utf-8"), "<text>"
    if not args.infile:
        raise ValidationError("Вкажіть --in ФАЙЛ або --text 'ТЕКСТ'")
    return service._read(args.infile), args.infile


def _ks(args, create: bool = True) -> KeyStore:
    pw = password(getattr(args, "ks_password", None), "CRYPTOSUITE_KS_PASSWORD", "Майстер-пароль сховища: ")
    path = getattr(args, "keystore", DEFAULT_PATH)
    return KeyStore.open_or_create(pw, path) if create else KeyStore.open(pw, path)


# ======================================================================= команди
def cmd_keystore(a):
    if a.action == "init":
        pw = password(a.ks_password, "CRYPTOSUITE_KS_PASSWORD", "Новий майстер-пароль: ", confirm=True)
        ks = KeyStore.create(pw, a.keystore, max_age_days=a.max_age_days, max_uses=a.max_uses)
        print(f"Сховище створено: {a.keystore} (scrypt N=2^15, політика: {ks.policy})")
        return
    ks = _ks(a, create=False)
    if a.action == "list":
        print(f"{'KEY_ID':<17} {'МІТКА':<12} {'БІТ':>4} {'СТАТУС':<8} {'ВИКОР.':>6}  СТВОРЕНО → ДІЄ ДО")
        for m in ks.list_keys():
            print(f"{m.key_id:<17} {m.label:<12} {m.bits:>4} {m.status:<8} {m.uses:>6}  {m.created} → {m.expires}")
        print(f"Політика ротації: {ks.policy}")
    elif a.action == "new":
        m, _ = ks.new_key(a.label, a.bits)
        print(f"Створено ключ {m.key_id} ({m.bits} біт) з міткою '{m.label}', діє до {m.expires}")
    elif a.action == "rotate":
        m, _ = ks.rotate(a.label, a.bits)
        print(f"Ротація: новий активний ключ {m.key_id}; попередній переведено у 'retired' (лише дешифрування)")
    elif a.action == "revoke":
        ks.revoke(a.key_id)
        print(f"Ключ {a.key_id} відкликано")
    elif a.action == "passwd":
        new = password(None, "CRYPTOSUITE_KS_NEW_PASSWORD", "Новий майстер-пароль: ", confirm=True)
        ks.change_password(new)
        print("Майстер-пароль змінено, усі ключі переобгорнуто")


def cmd_sym(a):
    if a.action == "genkey":
        k = secrets.token_bytes(a.bits // 8)
        log_event("sym.genkey", bits=a.bits)
        print(base64.b64encode(k).decode())
        print(f"# Ключ AES-{a.bits} (base64). Зберігайте в секреті!", file=sys.stderr)
        return
    raw = sym.key_from_b64(a.key, getattr(a, "mode", None)) if a.key else None
    ks = None if raw is not None else _ks(a, create=(a.action == "enc"))
    if a.action == "enc":
        data, src = _input_data(a)
        show(service.sym_encrypt(data, a.outfile, a.mode, ks=ks, label=a.label, bits=a.bits, raw_key=raw, src=src))
    else:
        show(service.sym_decrypt(a.infile, a.outfile, ks=ks, raw_key=raw), text_output=not a.outfile)


def cmd_asym(a):
    if a.action == "gen":
        pw = password(a.password, "CRYPTOSUITE_PASSWORD", "Пароль для приватного ключа: ", confirm=True)
        show(service.asym_generate(a.type, a.priv, a.pub, pw, tuple(a.export)))
    elif a.action == "info":
        try:
            key = asym.load_public(a.key)
        except CryptoSuiteError:
            key = asym.load_private(a.key, password(a.password, "CRYPTOSUITE_PASSWORD", "Пароль: "))
        print(json.dumps(asym.key_info(key), ensure_ascii=False, indent=2))
    elif a.action == "export":
        out = asym.public_to_bytes(asym.load_public(a.pub), a.format)
        if a.out:
            service._write(a.out, out)
            print(f"Експортовано у {a.format}: {a.out}")
        else:
            sys.stdout.write(out.decode() if a.format != "DER" else base64.b64encode(out).decode() + "\n")
    elif a.action == "enc":
        data, src = _input_data(a)
        show(service.asym_encrypt(data, a.pub, a.outfile, src))
    elif a.action == "dec":
        pw = password(a.password, "CRYPTOSUITE_PASSWORD", "Пароль приватного ключа: ")
        show(service.asym_decrypt(a.infile, a.priv, pw, a.outfile), text_output=not a.outfile)
    elif a.action == "sign":
        data, src = _input_data(a)
        pw = password(a.password, "CRYPTOSUITE_PASSWORD", "Пароль приватного ключа: ")
        show(service.asym_sign(data, a.priv, pw, a.sig, src))
    elif a.action == "verify":
        data, src = _input_data(a)
        show(service.asym_verify(data, a.pub, a.sig, src))
        print("ПІДПИС ДІЙСНИЙ ✔")


def cmd_hybrid(a):
    if a.action == "enc":
        data, src = _input_data(a)
        spw = password(a.sign_password, "CRYPTOSUITE_SIGN_PASSWORD", "Пароль ключа підпису: ") if a.sign_with else None
        show(service.hybrid_encrypt(data, a.to, a.outfile, signer_priv_path=a.sign_with, signer_password=spw, src=src))
    else:
        pw = password(a.password, "CRYPTOSUITE_PASSWORD", "Пароль приватного ключа: ")
        show(service.hybrid_decrypt(a.infile, a.priv, pw, a.outfile, signer_pub_path=a.sender,
                                    require_signature=a.require_signature), text_output=not a.outfile)


def cmd_bench(a):
    benchmark.run(a.out, quick=a.quick)


def cmd_demo_errors(_a):
    rows = errors_demo.run()
    print(f"{'#':>2}  {'Сценарій':<46} {'Очікувано':<22} {'Отримано':<22} OK")
    for i, r in enumerate(rows, 1):
        print(f"{i:>2}  {r['case']:<46} {r['expected']:<22} {r['got']:<22} {'✔' if r['ok'] else '✘'}")
        print(f"      → {r['message']}")
    ok = sum(r["ok"] for r in rows)
    print(f"\nУспішно оброблено {ok}/{len(rows)} виняткових ситуацій")
    if ok != len(rows):
        sys.exit(1)


def cmd_log(a):
    if not os.path.exists(LOG_FILE):
        print("Журнал порожній")
        return
    with open(LOG_FILE, encoding="utf-8") as f:
        lines = f.readlines()[-a.tail:]
    for ln in lines:
        e = json.loads(ln)
        extra = {k: v for k, v in e.items() if k not in ("ts", "level", "event", "status")}
        print(f"{e['ts']} {e['level']:<7} {e['event']:<20} {e.get('status', ''):<5} "
              f"{json.dumps(extra, ensure_ascii=False)[:150]}")


def cmd_menu(_a):
    from .interactive import main as menu_main
    menu_main()


# ======================================================================= argparse
def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="cryptosuite", description="Модуль симетричного, асиметричного та гібридного шифрування")
    p.add_argument("--version", action="version", version=f"cryptosuite {__version__}")
    sp = p.add_subparsers(dest="cmd", required=True)

    def io(x, need_out=True, text=True):
        g = x.add_mutually_exclusive_group(required=text)
        g.add_argument("--in", dest="infile", help="вхідний файл")
        if text:
            g.add_argument("--text", help="вхідний текст замість файлу")
        if need_out:
            x.add_argument("--out", dest="outfile", required=True, help="вихідний файл")

    def ksargs(x):
        x.add_argument("--keystore", default=DEFAULT_PATH, help="файл сховища ключів (за замовч. keystore.json)")
        x.add_argument("--ks-password", help="майстер-пароль (або змінна CRYPTOSUITE_KS_PASSWORD)")

    # keystore
    k = sp.add_parser("keystore", help="керування сховищем симетричних ключів")
    ksp = k.add_subparsers(dest="action", required=True)
    ki = ksp.add_parser("init"); ksargs(ki)
    ki.add_argument("--max-age-days", type=int, default=90); ki.add_argument("--max-uses", type=int, default=100_000)
    kl = ksp.add_parser("list"); ksargs(kl)
    kn = ksp.add_parser("new"); ksargs(kn); kn.add_argument("--label", required=True)
    kn.add_argument("--bits", type=int, choices=[128, 192, 256], default=256)
    kr = ksp.add_parser("rotate"); ksargs(kr); kr.add_argument("--label", required=True)
    kr.add_argument("--bits", type=int, choices=[128, 192, 256])
    kv = ksp.add_parser("revoke"); ksargs(kv); kv.add_argument("--key-id", required=True)
    kp = ksp.add_parser("passwd"); ksargs(kp)
    k.set_defaults(func=cmd_keystore)

    # sym
    s = sp.add_parser("sym", help="симетричне шифрування")
    ssp = s.add_subparsers(dest="action", required=True)
    sg = ssp.add_parser("genkey", help="згенерувати сирий ключ (base64)")
    sg.add_argument("--bits", type=int, choices=[128, 192, 256], default=256)
    se = ssp.add_parser("enc"); io(se); ksargs(se)
    se.add_argument("--mode", default="GCM", help=f"режим: {', '.join(sym.MODES)}")
    se.add_argument("--label", default="default", help="мітка ключа у сховищі")
    se.add_argument("--bits", type=int, choices=[128, 192, 256], default=256)
    se.add_argument("--key", help="сирий ключ base64 замість сховища")
    sd = ssp.add_parser("dec"); ksargs(sd)
    sd.add_argument("--in", dest="infile", required=True); sd.add_argument("--out", dest="outfile")
    sd.add_argument("--key", help="сирий ключ base64 замість сховища")
    s.set_defaults(func=cmd_sym)

    # asym
    a = sp.add_parser("asym", help="асиметричні ключі, шифрування, підпис")
    asp = a.add_subparsers(dest="action", required=True)
    ag = asp.add_parser("gen"); ag.add_argument("--type", default="rsa-3072", choices=asym.KEY_TYPES)
    ag.add_argument("--priv", required=True); ag.add_argument("--pub", required=True); ag.add_argument("--password")
    ag.add_argument("--export", nargs="*", default=[], choices=["DER", "OPENSSH"], help="додаткові формати публічного ключа")
    ai = asp.add_parser("info"); ai.add_argument("--key", required=True); ai.add_argument("--password")
    ax = asp.add_parser("export"); ax.add_argument("--pub", required=True)
    ax.add_argument("--format", default="PEM", type=str.upper, choices=["PEM", "DER", "OPENSSH"]); ax.add_argument("--out")
    ae = asp.add_parser("enc"); io(ae); ae.add_argument("--pub", required=True)
    ad = asp.add_parser("dec"); ad.add_argument("--in", dest="infile", required=True); ad.add_argument("--out", dest="outfile")
    ad.add_argument("--priv", required=True); ad.add_argument("--password")
    asg = asp.add_parser("sign"); io(asg, need_out=False); asg.add_argument("--priv", required=True)
    asg.add_argument("--password"); asg.add_argument("--sig", required=True)
    av = asp.add_parser("verify"); io(av, need_out=False); av.add_argument("--pub", required=True)
    av.add_argument("--sig", required=True)
    a.set_defaults(func=cmd_asym)

    # hybrid
    h = sp.add_parser("hybrid", help="гібридне шифрування (AES-256-GCM + RSA/ECC)")
    hsp = h.add_subparsers(dest="action", required=True)
    he = hsp.add_parser("enc"); io(he); he.add_argument("--to", required=True, help="публічний ключ отримувача")
    he.add_argument("--sign-with", help="приватний ключ відправника для підпису"); he.add_argument("--sign-password")
    hd = hsp.add_parser("dec"); hd.add_argument("--in", dest="infile", required=True); hd.add_argument("--out", dest="outfile")
    hd.add_argument("--priv", required=True); hd.add_argument("--password")
    hd.add_argument("--sender", help="публічний ключ відправника для перевірки підпису")
    hd.add_argument("--require-signature", action="store_true")
    h.set_defaults(func=cmd_hybrid)

    b = sp.add_parser("bench", help="вимірювання продуктивності")
    b.add_argument("--out", default="results"); b.add_argument("--quick", action="store_true")
    b.set_defaults(func=cmd_bench)
    sp.add_parser("demo-errors", help="демонстрація обробки помилок").set_defaults(func=cmd_demo_errors)
    lg = sp.add_parser("log", help="переглянути журнал"); lg.add_argument("--tail", type=int, default=20)
    lg.set_defaults(func=cmd_log)
    sp.add_parser("menu", help="інтерактивне меню").set_defaults(func=cmd_menu)
    return p


def main(argv=None) -> int:
    args = build_parser().parse_args(argv)
    try:
        args.func(args)
        return 0
    except CryptoSuiteError as e:
        log_event("cli.error", status="fail", level=30, cmd=args.cmd, action=getattr(args, "action", None),
                  error=e.code, detail=str(e))
        print(f"ПОМИЛКА [{e.code}]: {e}", file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        print("\nПерервано", file=sys.stderr)
        return 130
