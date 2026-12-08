"""Ключи подписи VEDOMYJ VPN — один раз, на своём компьютере («Создать ключи.bat»). Только стандартная библиотека.

Создаёт в папке «Документы/VEDOMYJ VPN — ключи»:
  • release_key.json   — ключ подписи обновлений для ПК: программа ставит файл обновления, только если он
                         подписан этим ключом (подделку из чужого канала не поставит);
  • android_key.pk8    — ключ подписи APK (PKCS#8) и android_cert.der — его сертификат (X.509): с ними каждая
                         новая версия ставится на телефон поверх старой;
  • «Вставь в GitHub.txt» — три значения для Settings → Secrets and variables → Actions.

Ключи никуда не отправляются. Потеряешь — обновления придётся ставить начисто, поэтому сохрани копию папки
на флешку или в облако. Никому не показывай и не клади в репозиторий.
"""

from __future__ import annotations

import base64
import datetime
import hashlib
import json
import os
import secrets
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from release_keys import _prime  # noqa: E402

# ---------- DER (ASN.1) — ровно то, что нужно для ключа и сертификата ----------


def _len(n: int) -> bytes:
    if n < 0x80:
        return bytes([n])
    b = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(b)]) + b


def _tlv(tag: int, body: bytes) -> bytes:
    return bytes([tag]) + _len(len(body)) + body


def der_int(v: int) -> bytes:
    b = v.to_bytes(max(1, (v.bit_length() + 8) // 8), "big")  # +8: старший бит 0 — число положительное
    return _tlv(0x02, b)


def der_seq(*items: bytes) -> bytes:
    return _tlv(0x30, b"".join(items))


def der_set(*items: bytes) -> bytes:
    return _tlv(0x31, b"".join(items))


def der_oid(dotted: str) -> bytes:
    parts = [int(x) for x in dotted.split(".")]
    out = bytes([40 * parts[0] + parts[1]])
    for p in parts[2:]:
        chunk = [p & 0x7F]
        p >>= 7
        while p:
            chunk.append(0x80 | (p & 0x7F))
            p >>= 7
        out += bytes(reversed(chunk))
    return _tlv(0x06, out)


NULL = b"\x05\x00"
RSA_ALG = der_seq(der_oid("1.2.840.113549.1.1.1"), NULL)
SHA256_RSA = der_seq(der_oid("1.2.840.113549.1.1.11"), NULL)
_SHA256_PREFIX = bytes.fromhex("3031300d060960864801650304020105000420")


def der_time(t: datetime.datetime) -> bytes:
    if t.year < 2050:
        return _tlv(0x17, t.strftime("%y%m%d%H%M%SZ").encode())   # UTCTime
    return _tlv(0x18, t.strftime("%Y%m%d%H%M%SZ").encode())       # GeneralizedTime (с 2050 года — только он)


def der_name(cn: str, org: str) -> bytes:
    def rdn(oid: str, value: str) -> bytes:
        return der_set(der_seq(der_oid(oid), _tlv(0x0C, value.encode("utf-8"))))
    return der_seq(rdn("2.5.4.10", org), rdn("2.5.4.3", cn))


# ---------- RSA ----------

def rsa_keypair(bits: int) -> dict:
    e = 65537
    while True:
        p, q = _prime(bits // 2), _prime(bits // 2)
        phi = (p - 1) * (q - 1)
        if p != q and phi % e and (p * q).bit_length() == bits:
            break
    if p < q:
        p, q = q, p
    return {"n": p * q, "e": e, "d": pow(e, -1, phi), "p": p, "q": q}


def rsa_sign(message: bytes, k: dict) -> bytes:
    size = (k["n"].bit_length() + 7) // 8
    t = _SHA256_PREFIX + hashlib.sha256(message).digest()
    em = b"\x00\x01" + b"\xff" * (size - len(t) - 3) + b"\x00" + t
    return pow(int.from_bytes(em, "big"), k["d"], k["n"]).to_bytes(size, "big")


def pkcs8(k: dict) -> bytes:
    """PrivateKeyInfo (PKCS#8, без пароля) — так ключ принимает apksigner (--key)."""
    p, q, d = k["p"], k["q"], k["d"]
    rsa = der_seq(der_int(0), der_int(k["n"]), der_int(k["e"]), der_int(d), der_int(p), der_int(q),
                  der_int(d % (p - 1)), der_int(d % (q - 1)), der_int(pow(q, -1, p)))
    return der_seq(der_int(0), RSA_ALG, _tlv(0x04, rsa))


def public_key_info(k: dict) -> bytes:
    return der_seq(RSA_ALG, _tlv(0x03, b"\x00" + der_seq(der_int(k["n"]), der_int(k["e"]))))


def self_signed_cert(k: dict, cn: str = "VEDOMYJ VPN", org: str = "VEDOMYJ VPN", years: int = 30,
                     now: datetime.datetime | None = None) -> bytes:
    """Самоподписанный сертификат X.509 v3 для подписи APK (apksigner --cert)."""
    now = (now or datetime.datetime.now(datetime.timezone.utc)).replace(microsecond=0, tzinfo=None)
    name = der_name(cn, org)
    tbs = der_seq(
        _tlv(0xA0, der_int(2)),                                  # версия 3
        der_int(secrets.randbits(63) | 1),                       # серийный номер
        SHA256_RSA, name,
        der_seq(der_time(now - datetime.timedelta(days=1)), der_time(now.replace(year=now.year + years))),
        name, public_key_info(k))
    return der_seq(tbs, SHA256_RSA, _tlv(0x03, b"\x00" + rsa_sign(tbs, k)))


# ---------- папка с ключами ----------

def default_folder() -> str:
    home = os.path.expanduser("~")
    docs = os.path.join(home, "Documents")
    return os.path.join(docs if os.path.isdir(docs) else home, "VEDOMYJ VPN — ключи")


def make(folder: str, release_bits: int = 3072, android_bits: int = 3072) -> dict:
    """Создать все ключи в папке. Уже есть — ничего не трогаем (иначе старые версии не примут обновления)."""
    os.makedirs(folder, exist_ok=True)
    paths = {name: os.path.join(folder, name) for name in
             ("release_key.json", "android_key.pk8", "android_cert.der", "Вставь в GitHub.txt")}
    if any(os.path.exists(paths[n]) for n in ("release_key.json", "android_key.pk8")):
        raise FileExistsError(folder)
    rel = rsa_keypair(release_bits)
    rel_json = json.dumps({"n": rel["n"], "e": rel["e"], "d": rel["d"]})
    andr = rsa_keypair(android_bits)
    key_der, cert_der = pkcs8(andr), self_signed_cert(andr)
    with open(paths["release_key.json"], "w", encoding="utf-8") as f:
        f.write(rel_json)
    with open(paths["android_key.pk8"], "wb") as f:
        f.write(key_der)
    with open(paths["android_cert.der"], "wb") as f:
        f.write(cert_der)
    howto = (
        "Как включить подпись выпусков (один раз, ~2 минуты)\n"
        "===================================================\n\n"
        "1. Открой https://github.com/Satith666/vedomyj-vpn/settings/secrets/actions\n"
        "2. Нажми «New repository secret» три раза и вставь (Name — слева, Secret — всё после «=»):\n\n"
        f"RELEASE_KEY = {rel_json}\n\n"
        f"ANDROID_SIGN_KEY = {base64.b64encode(key_der).decode()}\n\n"
        f"ANDROID_SIGN_CERT = {base64.b64encode(cert_der).decode()}\n\n"
        "3. Готово. Напиши в чат, что секреты добавлены.\n\n"
        "Эту папку сохрани на флешку или в облако и никому не показывай: без неё новые версии\n"
        "не встанут поверх старых. Файл можно удалить после вставки — ключи лежат рядом.\n")
    with open(paths["Вставь в GitHub.txt"], "w", encoding="utf-8") as f:
        f.write(howto)
    return {"folder": folder, "release_n_bits": rel["n"].bit_length(),
            "cert_sha256": hashlib.sha256(cert_der).hexdigest()}


def main() -> int:
    for stream in (sys.stdout, sys.stderr):  # консоль Windows бывает не в UTF-8 — русский текст не должен ронять
        try:
            stream.reconfigure(encoding="utf-8", errors="replace")
        except (AttributeError, ValueError):
            pass
    folder = sys.argv[1] if len(sys.argv) > 1 else default_folder()
    print("VEDOMYJ VPN — создаю ключи подписи (это займёт до минуты)…", flush=True)
    try:
        info = make(folder)
    except FileExistsError:
        print(f"\nКлючи уже есть: {folder}\nНовые не создаю — иначе старые версии не примут обновления.")
        return 1
    print(f"\nГотово. Папка: {info['folder']}")
    print("Открой в ней «Вставь в GitHub.txt» и сделай, что там написано.")
    print(f"Отпечаток сертификата APK (SHA-256): {info['cert_sha256']}")
    if os.name == "nt":
        os.startfile(info["folder"])  # noqa: S606 — открыть папку в Проводнике
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
