"""Вимірювання продуктивності.

* AES-режими (GCM, CBC-HMAC, CTR-HMAC) з ключами 128/256 біт та ChaCha20-Poly1305
  на різних обсягах даних – час шифрування/дешифрування і пропускна здатність (МБ/с);
* RSA 2048/3072/4096 та ECC (P-256, P-384, P-521, Ed25519, X25519) – генерація ключа,
  підпис, перевірка, шифрування/дешифрування 32-байтного ключа;
* гібридне шифрування 1 МБ з різними механізмами обгортання ключа.

Кожен вимір повторюється (мінімум `min_reps` разів і щонайменше `min_time` с),
у звіт іде медіана – вона стійка до випадкових "стрибків" планувальника ОС.
Вимірюється саме криптографія в пам'яті (без дискового вводу/виводу).
"""
from __future__ import annotations

import csv
import json
import os
import platform
import secrets
import statistics
import time
from datetime import datetime

import cryptography

from . import asymmetric as asym
from . import hybrid
from . import symmetric as sym
from .logger import log_event

MB = 1024 * 1024
FULL_SIZES = [1024, 64 * 1024, MB, 10 * MB, 50 * MB]
QUICK_SIZES = [1024, MB, 10 * MB]
SYM_CONFIGS = [("GCM", 128), ("GCM", 256), ("CBC-HMAC", 128), ("CBC-HMAC", 256),
               ("CTR-HMAC", 128), ("CTR-HMAC", 256), ("CHACHA20", 256)]
ASYM_TYPES = ["rsa-2048", "rsa-3072", "rsa-4096", "ec-p256", "ec-p384", "ec-p521", "ed25519", "x25519"]


def _measure(fn, min_reps: int = 3, min_time: float = 0.2, max_reps: int = 2000) -> float:
    """Медіанний час одного виклику fn() у секундах."""
    times = []
    start = time.perf_counter()
    while len(times) < min_reps or (time.perf_counter() - start < min_time and len(times) < max_reps):
        t0 = time.perf_counter()
        fn()
        times.append(time.perf_counter() - t0)
    return statistics.median(times)


def fmt_size(n: int) -> str:
    return f"{n // MB} МБ" if n >= MB else f"{n // 1024} КБ"


def bench_symmetric(sizes, progress=print) -> list[dict]:
    rows = []
    for size in sizes:
        data = secrets.token_bytes(size)
        for mode, bits in SYM_CONFIGS:
            key = secrets.token_bytes(bits // 8)
            blob = sym.encrypt(data, key, mode)
            assert sym.decrypt(blob, key)[0] == data
            reps = 3 if size >= 10 * MB else 5
            te = _measure(lambda: sym.encrypt(data, key, mode), min_reps=reps)
            td = _measure(lambda: sym.decrypt(blob, key), min_reps=reps)
            r = {"size_bytes": size, "size": fmt_size(size), "mode": mode, "alg": sym.alg_name(mode, len(key)),
                 "key_bits": bits, "enc_ms": te * 1000, "dec_ms": td * 1000,
                 "enc_mbps": size / MB / te, "dec_mbps": size / MB / td, "overhead_bytes": len(blob) - size}
            rows.append(r)
            progress(f"  {r['alg']:<28} {r['size']:>6}: enc {r['enc_ms']:9.3f} мс ({r['enc_mbps']:8.1f} МБ/с), "
                     f"dec {r['dec_ms']:9.3f} мс ({r['dec_mbps']:8.1f} МБ/с)")
    return rows


def bench_asymmetric(types, progress=print) -> list[dict]:
    rows = []
    msg = secrets.token_bytes(1024)
    aes_key = secrets.token_bytes(32)
    for kind in types:
        kg_reps = 3 if kind == "rsa-4096" else 5
        kg = _measure(lambda: asym.generate(kind), min_reps=kg_reps, min_time=0.5 if kind.startswith("rsa") else 0.2)
        priv = asym.generate(kind)
        pub = priv.public_key()
        info = asym.key_info(priv)
        r = {"type": kind, "alg": info["type"], "bits": info["bits"], "keygen_ms": kg * 1000,
             "sign_ms": None, "verify_ms": None, "sig_bytes": None, "enc_ms": None, "dec_ms": None, "ct_bytes": None}
        if info["can_sign"]:
            sig = asym.sign(priv, msg)
            r["sign_ms"] = _measure(lambda: asym.sign(priv, msg)) * 1000
            r["verify_ms"] = _measure(lambda: asym.verify(pub, msg, sig)) * 1000
            r["sig_bytes"] = len(sig)
        if info["can_encrypt"]:
            ct = asym.encrypt(pub, aes_key)
            r["enc_ms"] = _measure(lambda: asym.encrypt(pub, aes_key)) * 1000
            r["dec_ms"] = _measure(lambda: asym.decrypt(priv, ct)) * 1000
            r["ct_bytes"] = len(ct)
        rows.append(r)
        f = lambda v: "   —   " if v is None else f"{v:8.3f}"  # noqa: E731
        progress(f"  {kind:<9} keygen {r['keygen_ms']:9.2f} мс | sign {f(r['sign_ms'])} | verify {f(r['verify_ms'])}"
                 f" | wrap {f(r['enc_ms'])} | unwrap {f(r['dec_ms'])} мс")
    return rows


def bench_hybrid(size=MB, types=("rsa-2048", "rsa-3072", "rsa-4096", "ec-p256", "x25519"), progress=print):
    rows = []
    data = secrets.token_bytes(size)
    for kind in types:
        priv = asym.generate(kind)
        blob, _ = hybrid.encrypt(data, priv.public_key())
        te = _measure(lambda: hybrid.encrypt(data, priv.public_key()))
        td = _measure(lambda: hybrid.decrypt(blob, priv))
        rows.append({"kem": kind, "size": fmt_size(size), "enc_ms": te * 1000, "dec_ms": td * 1000,
                     "overhead_bytes": len(blob) - size})
        progress(f"  AES-256-GCM + {kind:<9} {fmt_size(size)}: enc {te * 1000:8.3f} мс, dec {td * 1000:8.3f} мс, "
                 f"надлишок {len(blob) - size} Б")
    return rows


def environment() -> dict:
    cpu = platform.processor() or ""
    try:
        with open("/proc/cpuinfo") as f:
            for line in f:
                if line.startswith("model name"):
                    cpu = line.split(":", 1)[1].strip()
                    break
        with open("/proc/cpuinfo") as f:
            aesni = " aes " in f.read()
    except OSError:
        aesni = None
    os_name = platform.platform()
    try:
        with open("/etc/os-release") as f:
            for line in f:
                if line.startswith("PRETTY_NAME="):
                    os_name = line.split("=", 1)[1].strip().strip('"')
    except OSError:
        pass
    from cryptography.hazmat.backends.openssl.backend import backend
    return {"date": datetime.now().isoformat(timespec="seconds"), "os": os_name, "kernel": platform.release(),
            "cpu": cpu, "cores": os.cpu_count(), "aes_ni": aesni, "python": platform.python_version(),
            "cryptography": cryptography.__version__, "openssl": backend.openssl_version_text()}


def to_markdown(res: dict) -> str:
    e = res["env"]
    L = ["# Результати вимірювань продуктивності", "",
         f"Дата: {e['date']}  ", f"ОС: {e['os']} (ядро {e['kernel']})  ",
         f"CPU: {e['cpu']}, ядер: {e['cores']}, AES-NI: {'так' if e['aes_ni'] else 'ні'}  ",
         f"Python {e['python']}, cryptography {e['cryptography']}, {e['openssl']}", "",
         "## 1. Симетричні алгоритми", "",
         "| Обсяг | Алгоритм | Шифрування, мс | Дешифрування, мс | Шифр., МБ/с | Дешифр., МБ/с | Надлишок, Б |",
         "|---:|---|---:|---:|---:|---:|---:|"]
    for r in res["symmetric"]:
        L.append(f"| {r['size']} | {r['alg']} | {r['enc_ms']:.3f} | {r['dec_ms']:.3f} | {r['enc_mbps']:.1f} | "
                 f"{r['dec_mbps']:.1f} | {r['overhead_bytes']} |")
    L += ["", "## 2. Асиметричні алгоритми (медіана, мс)", "",
          "| Ключ | Генерація | Підпис 1 КБ | Перевірка | Розмір підпису, Б | Шифр. 32 Б | Дешифр. | Шифротекст, Б |",
          "|---|---:|---:|---:|---:|---:|---:|---:|"]
    g = lambda v, p=3: "—" if v is None else (f"{v:.{p}f}" if isinstance(v, float) else str(v))  # noqa: E731
    for r in res["asymmetric"]:
        L.append(f"| {r['type']} | {g(r['keygen_ms'], 2)} | {g(r['sign_ms'])} | {g(r['verify_ms'])} | "
                 f"{g(r['sig_bytes'])} | {g(r['enc_ms'])} | {g(r['dec_ms'])} | {g(r['ct_bytes'])} |")
    L += ["", "## 3. Гібридне шифрування", "", "| Обгортання ключа | Обсяг | Шифрування, мс | Дешифрування, мс | Надлишок, Б |",
          "|---|---:|---:|---:|---:|"]
    for r in res["hybrid"]:
        L.append(f"| AES-256-GCM + {r['kem']} | {r['size']} | {r['enc_ms']:.3f} | {r['dec_ms']:.3f} | {r['overhead_bytes']} |")
    return "\n".join(L) + "\n"


def charts(res: dict, out_dir: str) -> list[str]:
    """Графіки (якщо встановлено matplotlib). Повертає список створених файлів."""
    try:
        import matplotlib
        matplotlib.use("Agg")
        import matplotlib.pyplot as plt
    except ImportError:
        return []
    colors = ["#257de0", "#f47230", "#00b894", "#d28e05"]
    ink, ink2, grid = "#191919", "#666666", "#e6e6e6"
    files = []

    # 1) пропускна здатність шифрування від обсягу (ключ 256 біт)
    fig, ax = plt.subplots(figsize=(8, 4.5), dpi=150)
    modes = ["GCM", "CTR-HMAC", "CBC-HMAC", "CHACHA20"]
    names = {"GCM": "AES-256-GCM", "CTR-HMAC": "AES-256-CTR+HMAC", "CBC-HMAC": "AES-256-CBC+HMAC",
             "CHACHA20": "ChaCha20-Poly1305"}
    for c, m in zip(colors, modes):
        pts = [r for r in res["symmetric"] if r["mode"] == m and r["key_bits"] == 256]
        xs = [r["size_bytes"] / 1024 for r in pts]
        ys = [r["enc_mbps"] for r in pts]
        ax.plot(xs, ys, color=c, lw=2, marker="o", ms=5, label=names[m])
        ax.annotate(names[m], (xs[-1], ys[-1]), xytext=(6, 0), textcoords="offset points",
                    va="center", fontsize=8, color=ink)
    ax.set_xscale("log")
    ax.set_xticks(xs, [fmt_size(int(x * 1024)) for x in xs])
    ax.minorticks_off()
    ax.set_xlim(xs[0] / 1.6, xs[-1] * 12)
    ax.set_xlabel("Обсяг даних (логарифмічна шкала)", color=ink2)
    ax.set_ylabel("Шифрування, МБ/с", color=ink2)
    ax.set_title("Пропускна здатність симетричних режимів (ключ 256 біт)", color=ink, loc="left", fontsize=11)
    ax.grid(True, color=grid, lw=0.8)
    ax.legend(frameon=False, fontsize=8, loc="upper left")
    for s in ("top", "right"):
        ax.spines[s].set_visible(False)
    fig.tight_layout()
    p = os.path.join(out_dir, "sym_throughput.png")
    fig.savefig(p)
    plt.close(fig)
    files.append(p)

    # 2) підпис / перевірка для асиметричних ключів
    rows = [r for r in res["asymmetric"] if r["sign_ms"] is not None]
    fig, ax = plt.subplots(figsize=(8, 4.5), dpi=150)
    import numpy as np
    y = np.arange(len(rows))
    h = 0.38
    ax.barh(y - h / 2 - 0.01, [r["sign_ms"] for r in rows], h, color=colors[0], label="Підпис")
    ax.barh(y + h / 2 + 0.01, [r["verify_ms"] for r in rows], h, color=colors[1], label="Перевірка")
    ax.set_yticks(y, [r["type"] for r in rows])
    ax.invert_yaxis()
    ax.set_xscale("log")
    ax.set_xlabel("Час однієї операції, мс (логарифмічна шкала)", color=ink2)
    ax.set_title("Підпис і перевірка: RSA проти ECC", color=ink, loc="left", fontsize=11)
    ax.grid(True, axis="x", color=grid, lw=0.8)
    ax.legend(frameon=False, fontsize=8, loc="lower right")
    for s in ("top", "right"):
        ax.spines[s].set_visible(False)
    fig.tight_layout()
    p = os.path.join(out_dir, "asym_sign_verify.png")
    fig.savefig(p)
    plt.close(fig)
    files.append(p)
    return files


def run(out_dir: str = "results", quick: bool = False, progress=print) -> dict:
    os.makedirs(out_dir, exist_ok=True)
    env = environment()
    progress(f"Середовище: {env['os']}, {env['cpu']}, AES-NI={env['aes_ni']}, {env['openssl']}")
    progress("[1/3] Симетричні режими...")
    s = bench_symmetric(QUICK_SIZES if quick else FULL_SIZES, progress)
    progress("[2/3] Асиметричні алгоритми...")
    a = bench_asymmetric(ASYM_TYPES, progress)
    progress("[3/3] Гібридне шифрування...")
    h = bench_hybrid(progress=progress)
    res = {"env": env, "symmetric": s, "asymmetric": a, "hybrid": h}
    with open(os.path.join(out_dir, "bench.json"), "w", encoding="utf-8") as f:
        json.dump(res, f, ensure_ascii=False, indent=2)
    with open(os.path.join(out_dir, "bench.md"), "w", encoding="utf-8") as f:
        f.write(to_markdown(res))
    with open(os.path.join(out_dir, "bench_symmetric.csv"), "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=list(s[0].keys()))
        w.writeheader()
        w.writerows(s)
    with open(os.path.join(out_dir, "bench_asymmetric.csv"), "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=list(a[0].keys()))
        w.writeheader()
        w.writerows(a)
    imgs = charts(res, out_dir)
    log_event("bench.run", quick=quick, out=out_dir, sym_rows=len(s), asym_rows=len(a), charts=len(imgs))
    progress(f"Результати збережено в {out_dir}/ (bench.md, bench.json, *.csv{', графіки PNG' if imgs else ''})")
    return res
