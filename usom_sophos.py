#!/usr/bin/env python3
"""USOM/SGB zararli baglanti listesini Sophos Firewall icin duz metne cevirir.

Uretilen dosyalar: usom-ip.txt, usom-domain.txt, usom-url.txt
Her satirda tek kayit. Yalnizca Python standart kutuphanesi kullanir.
Hata olursa mevcut dosyalara dokunmaz.
"""
import argparse
import ipaddress
import json
import os
import re
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timedelta

API = "https://siberguvenlik.gov.tr/api/address/index"
# Listede yanlislikla yer alsa bile asla engellenmeyecek adresler.
# Ek adresler icin: /etc/usom-sophos/istisna.txt
KORUNAN = {
    "google.com", "googleapis.com", "gstatic.com", "youtube.com", "microsoft.com",
    "windowsupdate.com", "office.com", "apple.com", "whatsapp.com", "cloudflare.com",
    "sophos.com", "hpe.com", "arubanetworks.com", "github.com",
    "eba.gov.tr", "meb.gov.tr", "turkiye.gov.tr", "siberguvenlik.gov.tr",
}
KORUNAN_IP = {"1.1.1.1", "1.0.0.1", "1.1.1.3", "1.0.0.3", "8.8.8.8", "8.8.4.4", "9.9.9.9"}
ETIKET = re.compile(r"^(?!-)[a-z0-9_-]{1,63}(?<!-)$")


def log(m):
    print(m, flush=True)


def getir(api, params, deneme=6, bekle=3.0):
    url = api + "?" + urllib.parse.urlencode(params)
    for n in range(1, deneme + 1):
        try:
            ist = urllib.request.Request(url, headers={
                "Accept": "application/json", "User-Agent": "usom-sophos/1.0"})
            with urllib.request.urlopen(ist, timeout=60) as r:
                return json.loads(r.read().decode("utf-8"))
        except (urllib.error.URLError, OSError, ValueError) as e:
            if n == deneme:
                raise RuntimeError(f"API yanit vermedi: {e}") from e
            time.sleep(bekle * n)


def sayfa_getir(api, params, sayfa, boyut, bekle):
    """Bir sayfayi getirir; bozuk govde gelirse sayfayi 10 parcaya boler."""
    b = {}
    for _ in range(2):
        b = getir(api, {**params, "page": sayfa, "per-page": boyut}, bekle=bekle)
        if isinstance(b, dict) and isinstance(b.get("totalCount"), int) \
                and isinstance(b.get("models"), list):
            return b["totalCount"], b["models"]
    if boyut < 10:
        raise RuntimeError(f"beklenmeyen API yaniti: {str(b)[:120]}")
    alt, kayitlar, toplam = boyut // 10, [], 0
    for i in range(10):
        no = (sayfa - 1) * 10 + i + 1
        # Son sayfadan sonrasi son sayfayi tekrarlar; toplam bilinince dur.
        if toplam and (no - 1) * alt >= toplam:
            break
        toplam, parca = sayfa_getir(api, params, no, alt, bekle)
        kayitlar += parca
    return toplam, kayitlar


def tumunu_getir(api, tur, gun, boyut, bekle):
    params = {"type": tur}
    if gun:
        params["date_gte"] = (datetime.now() - timedelta(days=gun)).strftime("%Y-%m-%d %H:%M:%S")
    kayit, sayfa, okunan = {}, 1, 0
    while True:
        toplam, satirlar = sayfa_getir(api, params, sayfa, boyut, bekle)
        okunan += len(satirlar)
        for s in satirlar:
            if isinstance(s, dict) and isinstance(s.get("url"), str):
                kayit[s.get("id", s["url"])] = s["url"]
        log(f"  {tur}: {min(sayfa * boyut, toplam)}/{toplam}")
        if sayfa * boyut >= toplam:
            break
        sayfa += 1
        time.sleep(bekle / 3)
    if toplam and okunan < toplam * 0.98:
        raise RuntimeError(f"{tur}: eksik indirme ({okunan}/{toplam})")
    return list(kayit.values())


def korunuyor(host, istisna):
    p = host.split(".")
    return any(".".join(p[i:]) in istisna for i in range(len(p)))


def alan_adi(x):
    x = x.strip().lower().rstrip(".")
    if x.startswith("*."):
        x = x[2:]
    try:
        x.encode("ascii")
    except UnicodeError:
        try:
            x = x.encode("idna").decode("ascii")
        except UnicodeError:
            return None
    p = x.split(".")
    if len(x) > 253 or len(p) < 2 or p[-1].isdigit() or not all(ETIKET.match(i) for i in p):
        return None
    return x


def ipv4(x):
    try:
        ip = ipaddress.IPv4Address(x.strip())
    except ValueError:
        return None
    return str(ip) if ip.is_global and not ip.is_multicast else None


def ayikla(ham, istisna):
    """Ham kayitlari ip / domain / url olarak ayirir."""
    ip, dom, url = set(), set(), set()
    for x in ham:
        x = x.strip()
        if not x or re.search(r"[\s\x00-\x1f]", x):
            continue
        m = re.match(r"^([a-z]+)://", x, re.I)
        sema = m.group(1).lower() if m else None
        if sema not in (None, "http", "https"):
            continue
        govde = x[m.end():] if m else x
        yer = re.split(r"[/?#]", govde, maxsplit=1)[0]
        yol = govde[len(yer):]
        host = yer.rsplit("@", 1)[-1]
        ad, _, port = host.partition(":")
        if port and not port.isdigit():
            continue
        i, d = ipv4(ad), None
        if not i:
            d = alan_adi(ad)
            if not d:
                continue
        if yol in ("", "/") and not port:
            if i and i not in KORUNAN_IP and i not in istisna:
                ip.add(i)
            elif d and not korunuyor(d, istisna):
                dom.add(d)
            continue
        # Yol iceren kayit: alan adinin tamami degil yalnizca adres listelenir.
        if not yol.isascii():
            yol = urllib.parse.quote(yol, safe="/?#[]@!$&'()*+,;=%:~-._")
        tam = (i or d) + (":" + port if port else "") + (yol or "/")
        for s in ([sema] if sema else ["http", "https"]):
            url.add(f"{s}://{tam}")
    return ip, dom, url


def yaz(klasor, ad, satirlar, zorla):
    hedef = os.path.join(klasor, ad)
    eski = 0
    if os.path.exists(hedef):
        with open(hedef, encoding="ascii") as f:
            eski = sum(1 for _ in f)
    if not zorla and eski >= 50 and len(satirlar) < eski * 0.5:
        log(f"  UYARI {ad}: {eski} -> {len(satirlar)}; supheli dusus, eski dosya korundu")
        return False
    fd, gecici = tempfile.mkstemp(dir=klasor)
    with os.fdopen(fd, "w", encoding="ascii", newline="\n") as f:
        f.writelines(s + "\n" for s in sorted(satirlar))
    os.chmod(gecici, 0o644)
    os.replace(gecici, hedef)
    log(f"  {ad}: {len(satirlar)} kayit")
    return True


def main():
    a = argparse.ArgumentParser(description=__doc__)
    a.add_argument("--gun", type=int, default=90, help="son kac gun (0 = tum liste)")
    a.add_argument("--klasor", default="/var/www/usom")
    a.add_argument("--istisna", default="/etc/usom-sophos/istisna.txt")
    a.add_argument("--boyut", type=int, default=5000, help="sayfa boyutu, en fazla 9999")
    a.add_argument("--zorla", action="store_true", help="ani dusus korumasini atla")
    a.add_argument("--api", default=API, help=argparse.SUPPRESS)
    a.add_argument("--bekle", type=float, default=3.0, help=argparse.SUPPRESS)
    o = a.parse_args()
    if o.gun < 0 or not 1 <= o.boyut <= 9999:
        a.error("--gun negatif olamaz, --boyut 1-9999 arasinda olmali")

    istisna = set(KORUNAN)
    if os.path.exists(o.istisna):
        with open(o.istisna, encoding="utf-8") as f:
            for s in f:
                s = s.split("#")[0].strip().lower()
                if s:
                    istisna.add(s)
    try:
        ham = []
        for tur in ("ip", "domain", "url"):
            ham += tumunu_getir(o.api, tur, o.gun, o.boyut, o.bekle)
        ip, dom, url = ayikla(ham, istisna)
        if not dom:
            raise RuntimeError("alan adi listesi bos geldi")
        tamam = [yaz(o.klasor, "usom-ip.txt", ip, o.zorla),
                 yaz(o.klasor, "usom-domain.txt", dom, o.zorla),
                 yaz(o.klasor, "usom-url.txt", url, o.zorla)]
    except (RuntimeError, OSError) as e:
        log(f"HATA: {e}. Eski dosyalar korundu.")
        return 1
    return 0 if all(tamam) else 2


if __name__ == "__main__":
    sys.exit(main())
