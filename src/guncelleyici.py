# -*- coding: utf-8 -*-
"""
GitHub'dan otomatik güncelleme.
  * Listeler (listeler/*.txt, ozel.txt HARİÇ) depodaki main dalından güncellenir.
  * Program: en son GitHub Release'teki SwarmersDPI.zip indirilir, dosyalar yerine
    konur (çalışan exe .old olarak yeniden adlandırılır) ve yeni sürüm başlatılır.
"""
import json
import os
import re
import shutil
import ssl
import tempfile
import urllib.request
import zipfile

from surum import REPO, SURUM

API = f"https://api.github.com/repos/{REPO}"
ZIP_ADI = "SwarmersDPI.zip"
KORUNAN = {os.path.normcase(os.path.join("listeler", "ozel.txt"))}
_ctx = ssl.create_default_context()


def _al(url, timeout=20):
    istek = urllib.request.Request(url, headers={
        "User-Agent": "SwarmersDPI-guncelleyici",
        "Accept": "application/vnd.github+json"})
    with urllib.request.urlopen(istek, timeout=timeout, context=_ctx) as r:
        return r.read()


def surum_tuple(s):
    return tuple(int(x) for x in re.findall(r"\d+", s or "")[:3]) or (0,)


def son_surum():
    """(etiket, zip_indirme_url) ya da None."""
    j = json.loads(_al(API + "/releases/latest"))
    for a in j.get("assets", []):
        if a.get("name") == ZIP_ADI:
            return j.get("tag_name", ""), a["browser_download_url"]
    return None


def yeni_surum_var_mi():
    s = son_surum()
    if s and surum_tuple(s[0]) > surum_tuple(SURUM):
        return s
    return None


def listeleri_guncelle(klasor):
    """Depodaki listeleri indirir; değişen dosya sayısını döndürür."""
    liste_kl = os.path.join(klasor, "listeler")
    os.makedirs(liste_kl, exist_ok=True)
    ogeler = json.loads(_al(API + "/contents/listeler?ref=main"))
    degisen = 0
    for o in ogeler:
        ad = o.get("name", "")
        if o.get("type") != "file" or not ad.endswith(".txt") or ad == "ozel.txt":
            continue
        veri = _al(o["download_url"])
        if len(veri) > 2_000_000:
            continue
        hedef = os.path.join(liste_kl, ad)
        try:
            with open(hedef, "rb") as f:
                if f.read() == veri:
                    continue
        except OSError:
            pass
        gecici = hedef + ".yeni"
        with open(gecici, "wb") as f:
            f.write(veri)
        os.replace(gecici, hedef)
        degisen += 1
    return degisen


def _ayni_mi(a, b):
    try:
        if os.path.getsize(a) != os.path.getsize(b):
            return False
        with open(a, "rb") as fa, open(b, "rb") as fb:
            return fa.read() == fb.read()
    except OSError:
        return False


def guncelleme_kur(zip_url, klasor, exe_adi="SwarmersDPI.exe"):
    """Zip'i indirip klasöre kurar; yeni exe'nin yolunu döndürür."""
    gecici = tempfile.mkdtemp(prefix="swarmers_")
    zip_yol = os.path.join(gecici, ZIP_ADI)
    with open(zip_yol, "wb") as f:
        f.write(_al(zip_url, timeout=120))
    cikis = os.path.join(gecici, "x")
    with zipfile.ZipFile(zip_yol) as z:
        for ad in z.namelist():                      # zip içinden dışarı yazmayı engelle
            if ad.startswith(("/", "\\")) or ".." in ad.replace("\\", "/").split("/"):
                raise ValueError(f"Guvensiz zip yolu: {ad}")
        z.extractall(cikis)
    kok = os.path.join(cikis, "SwarmersDPI")
    if not os.path.isdir(kok):
        kok = cikis
    if not os.path.exists(os.path.join(kok, exe_adi)):
        raise FileNotFoundError("Zip icinde exe yok")

    for dizin, _, dosyalar in os.walk(kok):
        for d in dosyalar:
            kaynak = os.path.join(dizin, d)
            goreli = os.path.relpath(kaynak, kok)
            hedef = os.path.join(klasor, goreli)
            if os.path.normcase(goreli) in KORUNAN and os.path.exists(hedef):
                continue
            if os.path.exists(hedef) and _ayni_mi(kaynak, hedef):
                continue
            os.makedirs(os.path.dirname(hedef), exist_ok=True)
            try:
                shutil.copy2(kaynak, hedef)
            except PermissionError:                  # kullanımda (çalışan exe / dll)
                eski = hedef + ".old"
                if os.path.exists(eski):
                    os.remove(eski)
                os.replace(hedef, eski)
                shutil.copy2(kaynak, hedef)
    shutil.rmtree(gecici, ignore_errors=True)
    return os.path.join(klasor, exe_adi)


def eskileri_temizle(klasor):
    for dizin, _, dosyalar in os.walk(klasor):
        for d in dosyalar:
            if d.endswith(".old"):
                try:
                    os.remove(os.path.join(dizin, d))
                except OSError:
                    pass
