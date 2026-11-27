# -*- coding: utf-8 -*-
"""
SwarmersDPI tepsi (system tray) uygulaması - programın tek giriş noktası.
Arka planda çalışır; sağ alttaki simgeden Başlat / Durdur yapılır, GitHub'dan
kendini ve listeleri otomatik günceller.
Komut satırı seçenekleri (--log, --debug, --sure, --konsol) verilirse konsol modu çalışır.
"""
import ctypes
import os
import subprocess
import sys
import threading
import time

import guncelleyici as gun
import swarmers_dpi as dpi
from surum import SURUM

AD = "SwarmersDPI"
CLI_SECENEKLER = {"--log", "--debug", "--sure", "--konsol"}
NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0)
LOG_DOSYA = os.path.join(dpi.KLASOR, "log.txt")
DENETIM_ARALIGI = 6 * 3600       # saniye
_k32 = ctypes.WinDLL("kernel32", use_last_error=True)
_k32.CreateMutexW.restype = ctypes.c_void_p
_MUTEX = None


def mesaj(metin, hata=False):
    ctypes.windll.user32.MessageBoxW(None, metin, AD, 0x10 if hata else 0x40)


def exe_yolu():
    return sys.executable if getattr(sys, "frozen", False) else os.path.abspath(sys.argv[0])


# ----------------------------- Otomatik başlatma ---------------------------- #
def _ps(komut, **env):
    return subprocess.run(["powershell", "-NoProfile", "-NonInteractive", "-Command", komut],
                          capture_output=True, text=True, env=dict(os.environ, **env),
                          creationflags=NO_WINDOW)


def otobaslat_acik():
    return subprocess.run(["schtasks", "/query", "/tn", AD], capture_output=True,
                          creationflags=NO_WINDOW).returncode == 0


def otobaslat_ayarla(ac):
    if ac:
        # Yönetici olarak, oturum açılınca, pilde de çalışan zamanlanmış görev (UAC sormaz)
        r = _ps(
            "$a = New-ScheduledTaskAction -Execute $env:SDPI_EXE;"
            "$t = New-ScheduledTaskTrigger -AtLogOn -User $env:USERNAME;"
            "$p = New-ScheduledTaskPrincipal -UserId $env:USERNAME -RunLevel Highest -LogonType Interactive;"
            "$s = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries "
            "-ExecutionTimeLimit 0 -MultipleInstances IgnoreNew;"
            f"Register-ScheduledTask -TaskName '{AD}' -Action $a -Trigger $t -Principal $p "
            "-Settings $s -Force | Out-Null",
            SDPI_EXE=exe_yolu())
    else:
        r = subprocess.run(["schtasks", "/delete", "/tn", AD, "/f"], capture_output=True,
                           text=True, creationflags=NO_WINDOW)
    if r.returncode != 0:
        mesaj(f"Otomatik baslatma ayarlanamadi:\n{r.stderr or r.stdout}", hata=True)


# --------------------------------- Simge ------------------------------------ #
def simge_ciz(acik):
    from PIL import Image, ImageDraw
    img = Image.new("RGBA", (64, 64), (0, 0, 0, 0))
    d = ImageDraw.Draw(img)
    d.ellipse((2, 2, 62, 62), fill=(46, 204, 113, 255) if acik else (128, 128, 128, 255))
    d.rounded_rectangle((20, 28, 44, 48), radius=4, fill=(255, 255, 255, 255))
    d.arc((24, 14, 40, 36), start=180, end=360 if acik else 300,
          fill=(255, 255, 255, 255), width=5)
    return img


def goodbyedpi_acik_mi():
    r = subprocess.run(["tasklist", "/fi", "imagename eq goodbyedpi.exe", "/nh"],
                       capture_output=True, text=True, creationflags=NO_WINDOW)
    return "goodbyedpi.exe" in r.stdout.lower()


# --------------------------------- Uygulama --------------------------------- #
class Tepsi:
    def __init__(self):
        import pystray
        self.motor = dpi.Motor()
        self.kilit = threading.Lock()
        self.durum_metni = ""
        M, I = pystray.Menu, pystray.MenuItem
        self.icon = pystray.Icon(
            AD, simge_ciz(False), f"{AD} - Kapali",
            menu=M(
                I(lambda _: "Durum: ACIK" if self.motor.calisiyor else "Durum: KAPALI",
                  None, enabled=False),
                I(lambda _: f"Surum {SURUM}{self.durum_metni}", None, enabled=False),
                M.SEPARATOR,
                I("Ac/Kapat", self.ac_kapa, default=True, visible=False),
                I("Baslat", self.baslat, enabled=lambda _: not self.motor.calisiyor),
                I("Durdur", self.durdur, enabled=lambda _: self.motor.calisiyor),
                M.SEPARATOR,
                I("Windows acilisinda baslat", self.otobaslat_degistir,
                  checked=lambda _: self._oto),
                I("DNS icin DoH kullan (alternatif)", self.doh_degistir,
                  checked=lambda _: dpi.DNS_YONTEM == "doh"),
                M.SEPARATOR,
                I("Listeler klasorunu ac", lambda *_: os.startfile(dpi.LISTE_KLASORU)),
                I("Listeleri yeniden yukle", self.listeleri_yukle),
                I("Guncellemeleri denetle", lambda *_: threading.Thread(
                    target=self.guncelle_denetle, args=(True,), daemon=True).start()),
                I("Logu ac", lambda *_: os.startfile(LOG_DOSYA)),
                M.SEPARATOR,
                I("Cikis", self.cikis),
            ))
        self._oto = otobaslat_acik()

    # ---- durum ----
    def yenile(self):
        acik = self.motor.calisiyor
        self.icon.icon = simge_ciz(acik)
        self.icon.title = f"{AD} - " + ("Acik" if acik else "Kapali")
        self.icon.update_menu()

    def bildir(self, metin):
        try:
            self.icon.notify(metin, AD)
        except Exception:
            pass

    # ---- menü işlemleri ----
    def ac_kapa(self, *_):
        self.durdur() if self.motor.calisiyor else self.baslat()

    def baslat(self, *_):
        with self.kilit:
            if self.motor.calisiyor:
                return
            if goodbyedpi_acik_mi():
                self.bildir("GoodbyeDPI acik gorunuyor. Ikisi birlikte calismaz, "
                            "once GoodbyeDPI'i kapatin.")
            try:
                self.motor.baslat()
                self.bildir("Acik - engelli uygulamalari yeniden baslatin.")
            except Exception as e:
                dpi.log(f"[HATA] Baslatilamadi: {e}")
                mesaj(f"Baslatilamadi:\n{e}", hata=True)
            self.yenile()

    def durdur(self, *_):
        self.motor.durdur()
        self.yenile()

    def otobaslat_degistir(self, *_):
        otobaslat_ayarla(not self._oto)
        self._oto = otobaslat_acik()
        self.icon.update_menu()

    def doh_degistir(self, *_):
        dpi.DNS_YONTEM = "yonlendir" if dpi.DNS_YONTEM == "doh" else "doh"
        dpi._dns_takip.clear()
        dpi.dns_temizle()
        dpi.log(f"[*] DNS yontemi: {dpi.DNS_YONTEM}")
        self.icon.update_menu()

    def listeleri_yukle(self, *_):
        n = dpi.listeleri_yenile()
        dpi.dns_temizle()
        dpi.log(f"[*] Listeler yuklendi: {n} alan adi")
        self.bildir(f"Listeler yuklendi: {n} alan adi")

    def cikis(self, *_):
        self.motor.durdur()
        self.icon.stop()

    # ---- güncelleme ----
    def guncelle_denetle(self, elle=False):
        try:
            n = gun.listeleri_guncelle(dpi.KLASOR)
            if n:
                dpi.listeleri_yenile()
                dpi.dns_temizle()
                dpi.log(f"[*] {n} liste GitHub'dan guncellendi")
            yeni = gun.yeni_surum_var_mi()
            if not yeni:
                self.durum_metni = " (guncel)"
                self.icon.update_menu()
                if elle:
                    self.bildir(f"Guncel surumu kullaniyorsunuz ({SURUM}).")
                return
            etiket, url = yeni
            dpi.log(f"[*] Yeni surum {etiket} indiriliyor")
            self.bildir(f"Yeni surum {etiket} kuruluyor...")
            yeni_exe = gun.guncelleme_kur(url, dpi.KLASOR)
            self.yeniden_baslat(yeni_exe)
        except Exception as e:
            dpi.log(f"[!] Guncelleme denetimi basarisiz: {e}")
            self.durum_metni = " (denetlenemedi)"
            self.icon.update_menu()
            if elle:
                self.bildir(f"Guncelleme denetlenemedi: {e}")

    def yeniden_baslat(self, yeni_exe):
        acikti = self.motor.calisiyor
        self.motor.durdur()
        if _MUTEX:
            _k32.CloseHandle(ctypes.c_void_p(_MUTEX))
        arg = [yeni_exe, "--guncellendi"] + ([] if acikti else ["--kapali"])
        subprocess.Popen(arg, creationflags=0x00000008, close_fds=True)   # DETACHED_PROCESS
        self.icon.stop()
        os._exit(0)

    def denetim_dongusu(self):
        gun.eskileri_temizle(dpi.KLASOR)
        while True:
            self.guncelle_denetle()
            time.sleep(DENETIM_ARALIGI)

    def calistir(self, kapali=False, guncellendi=False):
        def hazir(icon):
            icon.visible = True
            if not kapali:
                self.baslat()
            if guncellendi:
                self.bildir(f"{SURUM} surumune guncellendi.")
            threading.Thread(target=self.denetim_dongusu, daemon=True).start()
        self.icon.run(setup=hazir)


def tek_kopya_al(bekle):
    """Tek kopya kilidi. Güncellemeden sonra eski kopyanın kapanmasını bekler."""
    global _MUTEX
    son = time.time() + (15 if bekle else 0)
    while True:
        h = _k32.CreateMutexW(None, False, "Global\\SwarmersDPI_Tepsi")
        if ctypes.get_last_error() != 183:
            _MUTEX = h
            return True
        _k32.CloseHandle(ctypes.c_void_p(h))
        if time.time() > son:
            return False
        time.sleep(0.5)


def main():
    args = sys.argv[1:]
    if CLI_SECENEKLER & set(args):
        return dpi.main()

    sys.stdout = open(LOG_DOSYA, "w", encoding="utf-8", buffering=1)
    sys.stderr = sys.stdout
    dpi.log(f"{AD} {SURUM} - {len(dpi.HEDEF_ALANLAR)} alan adi yuklendi")
    if "--doh" in args:
        dpi.DNS_YONTEM = "doh"

    if not tek_kopya_al(bekle="--guncellendi" in args):
        mesaj(f"{AD} zaten calisiyor. Sag alttaki simgeyi kullanin.")
        return
    if not dpi.yonetici_mi():
        mesaj(f"{AD} yonetici olarak calistirilmali.", hata=True)
        return
    Tepsi().calistir(kapali="--kapali" in args, guncellendi="--guncellendi" in args)


if __name__ == "__main__":
    main()
