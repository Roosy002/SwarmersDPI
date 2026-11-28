# -*- coding: utf-8 -*-
"""
SwarmersDPI motoru - sadece listedeki (engelli) sitelere dokunan DPI / DNS aşma aracı.

Nasıl çalışır:
  * WinDivert filtresi YALNIZCA şu paketleri yakalar:
      1) Dışarı giden TLS ClientHello paketleri (TCP 443, bağlantının ilk paketi)
      2) Dışarı giden DNS sorguları (UDP 53) ve yönlendirilen DNS cevapları
    Bunların dışındaki hiçbir paket (oyun trafiği, indirmeler, videolar...) programa
    hiç uğramaz; çekirdek seviyesinde olduğu gibi geçer. (GoodbyeDPI'dan farkı bu.)
  * Alan adı listeler/ klasöründeki listelerde DEĞİLSE paket hiç değiştirilmeden
    geri gönderilir.
  * Listede ise:
      - ClientHello, SNI (alan adı) ortadan bölünecek şekilde birkaç TCP parçasına
        ayrılır ve ters sırada gönderilir -> DPI alan adını okuyamaz.
      - DNS sorgusu Yandex 77.88.8.8:1253'e yönlendirilir (ya da DoH ile çözülür)
        -> ISS'nin DNS zehirlemesi aşılır.
  * Program kapandığında hiçbir ayar kalmaz (hosts, DNS ayarı, proxy değişmez).

Resmi WinDivert 2.2 (WinDivert.dll + WinDivert64.sys) doğrudan ctypes ile kullanılır.
Yönetici olarak çalıştırılmalıdır.
"""
import ctypes
import os
import shutil
import ssl
import struct
import subprocess
import sys
import threading
import urllib.request
from ctypes import wintypes

# --------------------------------------------------------------------------- #
#  AYARLAR
# --------------------------------------------------------------------------- #
def uygulama_klasoru():
    """Exe'nin (ya da kaynak kodda depo kökünün) bulunduğu klasör."""
    if getattr(sys, "frozen", False):
        return os.path.dirname(os.path.abspath(sys.executable))
    return os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


KLASOR = uygulama_klasoru()
LISTE_KLASORU = os.path.join(KLASOR, "listeler")
BIN_KLASORU = os.path.join(KLASOR, "bin")

# Liste dosyası bulunamazsa kullanılacak yedek
_YEDEK_ALANLAR = ["discord.com", "discord.gg", "discordapp.com", "discordapp.net",
                  "discord.media", "roblox.com", "rbxcdn.com"]


def listeleri_oku(klasor=None):
    """listeler/*.txt içindeki alan adlarını okur (# ile başlayan satırlar yorum)."""
    klasor = klasor or LISTE_KLASORU
    alanlar = []
    try:
        for ad in sorted(os.listdir(klasor)):
            if not ad.lower().endswith(".txt"):
                continue
            with open(os.path.join(klasor, ad), encoding="utf-8-sig") as f:
                for satir in f:
                    satir = satir.split("#", 1)[0].strip().lower().lstrip("*.").rstrip(".")
                    if satir and "." in satir and " " not in satir:
                        alanlar.append(satir)
    except OSError:
        pass
    return list(dict.fromkeys(alanlar)) or list(_YEDEK_ALANLAR)


HEDEF_ALANLAR = listeleri_oku()

DOH_SUNUCULARI = [
    "https://1.1.1.1/dns-query",   # Cloudflare
    "https://8.8.8.8/dns-query",   # Google
    "https://9.9.9.9/dns-query",   # Quad9
]

TERS_SIRA = True     # Parçaları ters sırada gönder (GoodbyeDPI --reverse-frag gibi)
ILK_KESIM = 2        # İlk parça kaç byte olsun (GoodbyeDPI -e 2 gibi)
# Sahte paket (GoodbyeDPI --set-ttl 5 gibi): gerçek ClientHello'dan önce, TTL'i
# düşük, zararsız bir alan adı taşıyan sahte bir ClientHello gönderilir. Operatörün
# filtresi bunu görür, sunucuya ulaşmadan yolda düşer. 0 = kapalı.
SAHTE_TTL = 5
SAHTE_SNI = "www.w3.org"

# DNS yöntemi: "yonlendir" (varsayilan, GoodbyeDPI --dns-addr gibi) ya da "doh" (--doh)
YON_DNS4 = "77.88.8.8"          # Yandex DNS, standart olmayan port -> ISS araya giremez
YON_DNS6 = "2a02:6b8::feed:0ff"
YON_PORT = 1253

WINDIVERT_FILTRE = (
    "!loopback and ("
    "(outbound and tcp.DstPort == 443 and tcp.PayloadLength > 5 "
    " and tcp.Payload[0] == 0x16 and tcp.Payload[5] == 0x01)"
    " or (outbound and udp.DstPort == 53 and udp.PayloadLength > 12)"
    f" or (inbound and udp.SrcPort == {YON_PORT} and "
    f"     (ip.SrcAddr == {YON_DNS4} or ipv6.SrcAddr == {YON_DNS6}))"
    ")"
)

# --------------------------------------------------------------------------- #
_HEDEF_SET = set(HEDEF_ALANLAR)
_HEDEF_BYTES = [d.encode() for d in HEDEF_ALANLAR]
_gorulen = set()


def listeleri_yenile():
    """Listeleri diskten yeniden yükler (çalışırken de güvenli)."""
    global HEDEF_ALANLAR, _HEDEF_SET, _HEDEF_BYTES
    yeni = listeleri_oku()
    HEDEF_ALANLAR, _HEDEF_SET, _HEDEF_BYTES = yeni, set(yeni), [d.encode() for d in yeni]
    return len(yeni)
_ssl_ctx = ssl.create_default_context()
DEBUG = False


def log(msg):
    print(msg, flush=True)


def log_bir_kez(tur, ad):
    if (tur, ad) not in _gorulen:
        _gorulen.add((tur, ad))
        log(f"  [{tur}] {ad}")


def hedef_mi(ad):
    if not ad:
        return False
    parcalar = ad.lower().rstrip(".").split(".")
    hedef = _HEDEF_SET
    # "cdn.discordapp.com" -> "cdn.discordapp.com", "discordapp.com", "com"
    return any(".".join(parcalar[i:]) in hedef for i in range(len(parcalar)))


# ----------------------------- Ayrıştırıcılar ------------------------------ #
def ip_bilgi(raw):
    """(ip_versiyonu, ip_baslik_uzunlugu, protokol) ya da None"""
    if not raw:
        return None
    v = raw[0] >> 4
    if v == 4 and len(raw) >= 20:
        return 4, (raw[0] & 0x0F) * 4, raw[9]
    if v == 6 and len(raw) >= 40:
        return 6, 40, raw[6]
    return None


def sni_bul(p):
    """TLS ClientHello içinden (sni, payload_icindeki_baslangic) döndürür."""
    try:
        if len(p) < 44 or p[0] != 0x16 or p[5] != 0x01:
            return None
        i = 43                                   # record(5)+hs(4)+ver(2)+random(32)
        i += 1 + p[i]                            # session id
        i += 2 + struct.unpack_from("!H", p, i)[0]   # cipher suites
        i += 1 + p[i]                            # compression
        ext_toplam = struct.unpack_from("!H", p, i)[0]
        i += 2
        son = min(len(p), i + ext_toplam)
        while i + 4 <= son:
            tip, uzn = struct.unpack_from("!HH", p, i)
            i += 4
            if tip == 0:                          # server_name
                ad_uzn = struct.unpack_from("!H", p, i + 3)[0]
                bas = i + 5
                if bas + ad_uzn > len(p):
                    return None
                return p[bas:bas + ad_uzn].decode("ascii", "ignore"), bas
            i += uzn
    except (IndexError, struct.error):
        pass
    return None


def sni_yedek_ara(p):
    """ClientHello parçalı/bozuksa alan adını ham byte'larda ara."""
    for d, db in zip(HEDEF_ALANLAR, _HEDEF_BYTES):
        idx = p.find(db)
        if idx > 0:
            return d, idx
    return None


def dns_sorgu_adi(data):
    try:
        if len(data) < 17 or data[2] & 0x80:      # cevap paketi ise geç
            return None
        if struct.unpack_from("!H", data, 4)[0] != 1:
            return None
        i, parcalar = 12, []
        while True:
            l = data[i]
            if l == 0:
                break
            if l & 0xC0 or len(parcalar) > 127:
                return None
            parcalar.append(data[i + 1:i + 1 + l].decode("ascii", "ignore"))
            i += 1 + l
        return ".".join(parcalar)
    except IndexError:
        return None


# ------------------------------- TCP / SNI ---------------------------------- #
def tcp_parca_olustur(raw, v, ihl, tcp_hl, veri, ofset, seq0, id_ek):
    bas = bytearray(raw[:ihl + tcp_hl])
    toplam = len(bas) + len(veri)
    if v == 4:
        struct.pack_into("!H", bas, 2, toplam)
        ip_id = (struct.unpack_from("!H", bas, 4)[0] + id_ek) & 0xFFFF
        struct.pack_into("!H", bas, 4, ip_id)
    else:
        struct.pack_into("!H", bas, 4, toplam - 40)
    struct.pack_into("!I", bas, ihl + 4, (seq0 + ofset) & 0xFFFFFFFF)
    return bytes(bas) + veri


def kesim_noktalari(uzunluk, sni_bas, sni_uzn):
    orta = sni_bas + max(1, sni_uzn // 2)
    return sorted({c for c in (ILK_KESIM, orta) if 0 < c < uzunluk})


def tcp_parcala(raw, ad, sni_bas):
    """Ham paketi parçalara ayırır; byte listesi döndürür (gönderim sırasında)."""
    v, ihl, _ = ip_bilgi(raw)
    tcp_hl = (raw[ihl + 12] >> 4) * 4
    veri = raw[ihl + tcp_hl:]
    seq0 = struct.unpack_from("!I", raw, ihl + 4)[0]
    kesimler = [0] + kesim_noktalari(len(veri), sni_bas, len(ad)) + [len(veri)]
    paketler = []
    for n, (a, b) in enumerate(zip(kesimler, kesimler[1:])):
        paketler.append(tcp_parca_olustur(raw, v, ihl, tcp_hl, veri[a:b], a, seq0, n))
    if TERS_SIRA:
        paketler.reverse()
    return paketler


def sahte_client_hello(sni=SAHTE_SNI, boyut=517):
    """Geçerli görünen, sabit uzunlukta bir TLS ClientHello üretir."""
    ad = sni.encode()
    sni_ext = struct.pack("!HHHBH", 0, len(ad) + 5, len(ad) + 3, 0, len(ad)) + ad
    gruplar = struct.pack("!HHHHH", 10, 6, 4, 0x001d, 0x0017)
    imzalar = struct.pack("!HHHHHH", 13, 8, 6, 0x0403, 0x0804, 0x0401)
    surumler = struct.pack("!HHBHH", 43, 5, 4, 0x0304, 0x0303)
    anahtar = struct.pack("!HHHHH", 51, 38, 36, 0x001d, 32) + os.urandom(32)
    sifreler = bytes.fromhex("130113021303c02bc02fc02cc030cca9cca8c013c014009c009d002f0035")
    govde = (b"\x03\x03" + os.urandom(32) + b"\x20" + os.urandom(32)
             + struct.pack("!H", len(sifreler)) + sifreler + b"\x01\x00")
    ext = sni_ext + gruplar + imzalar + surumler + anahtar
    dolgu = boyut - (5 + 4 + len(govde) + 2 + len(ext)) - 4
    if dolgu >= 0:
        ext += struct.pack("!HH", 21, dolgu) + bytes(dolgu)
    govde += struct.pack("!H", len(ext)) + ext
    hs = b"\x01" + len(govde).to_bytes(3, "big") + govde
    return b"\x16\x03\x01" + struct.pack("!H", len(hs)) + hs


def sahte_paket(raw, ttl=None):
    """Gerçek paketin başlığıyla, düşük TTL'li sahte ClientHello paketi."""
    v, ihl, _ = ip_bilgi(raw)
    tcp_hl = (raw[ihl + 12] >> 4) * 4
    seq0 = struct.unpack_from("!I", raw, ihl + 4)[0]
    p = bytearray(tcp_parca_olustur(raw, v, ihl, tcp_hl, sahte_client_hello(), 0, seq0, 0xFFFF))
    p[8 if v == 4 else 7] = ttl or SAHTE_TTL     # IPv4 TTL / IPv6 Hop Limit
    return bytes(p)


def dns_cevap_paketi(raw, v, ihl, cevap):
    sport, dport = struct.unpack_from("!HH", raw, ihl)
    udp = struct.pack("!HHHH", dport, sport, 8 + len(cevap), 0)
    if v == 4:
        kaynak, hedef = raw[12:16], raw[16:20]
        ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 28 + len(cevap), 0, 0,
                         64, 17, 0, hedef, kaynak)
    else:
        kaynak, hedef = raw[8:24], raw[24:40]
        ip = struct.pack("!IHBB16s16s", 0x60000000, 8 + len(cevap), 17, 64,
                         hedef, kaynak)
    return ip + udp + cevap


def doh_sor(sorgu):
    for url in DOH_SUNUCULARI:
        try:
            istek = urllib.request.Request(
                url, data=sorgu,
                headers={"Content-Type": "application/dns-message",
                         "Accept": "application/dns-message"})
            with urllib.request.urlopen(istek, timeout=4, context=_ssl_ctx) as r:
                cevap = r.read()
            if len(cevap) >= 12:
                return sorgu[:2] + cevap[2:]    # Transaction ID'yi koru
        except Exception as e:
            if DEBUG:
                log(f"  [debug] DoH {url} hata: {e}")
    return None


# ------------------------------ WinDivert ----------------------------------- #
ADDR_BOYUT = 80          # sizeof(WINDIVERT_ADDRESS)
_BIT_OUTBOUND = 1 << 17  # WINDIVERT_ADDRESS bit alanı (ofset 8)


def windivert_dosyalari():
    """WinDivert.dll + WinDivert64.sys, exe'nin yanındaki bin/ klasöründe durur."""
    for f in ("WinDivert.dll", "WinDivert64.sys"):
        if not os.path.exists(os.path.join(BIN_KLASORU, f)):
            raise OSError(2, f"bin\\{f} bulunamadi - zip'i tamamen cikartin")
    return BIN_KLASORU


class WinDivert:
    def __init__(self, filtre, oncelik=0, bayrak=0):
        klasor = windivert_dosyalari()
        self.dll = ctypes.WinDLL(os.path.join(klasor, "WinDivert.dll"), use_last_error=True)
        d = self.dll
        d.WinDivertOpen.restype = wintypes.HANDLE
        d.WinDivertOpen.argtypes = [ctypes.c_char_p, ctypes.c_int, ctypes.c_int16, ctypes.c_uint64]
        d.WinDivertRecv.restype = wintypes.BOOL
        d.WinDivertRecv.argtypes = [wintypes.HANDLE, ctypes.c_void_p, ctypes.c_uint,
                                    ctypes.POINTER(ctypes.c_uint), ctypes.c_void_p]
        d.WinDivertSend.restype = wintypes.BOOL
        d.WinDivertSend.argtypes = [wintypes.HANDLE, ctypes.c_void_p, ctypes.c_uint,
                                    ctypes.POINTER(ctypes.c_uint), ctypes.c_void_p]
        d.WinDivertHelperCalcChecksums.restype = wintypes.BOOL
        d.WinDivertHelperCalcChecksums.argtypes = [ctypes.c_void_p, ctypes.c_uint,
                                                   ctypes.c_void_p, ctypes.c_uint64]
        d.WinDivertClose.restype = wintypes.BOOL
        d.WinDivertClose.argtypes = [wintypes.HANDLE]

        h = d.WinDivertOpen(filtre.encode(), 0, oncelik, bayrak)
        if not h or h == ctypes.c_void_p(-1).value:
            raise OSError(ctypes.get_last_error(), "WinDivertOpen basarisiz")
        self.h = h
        self._buf = ctypes.create_string_buffer(65535)
        self._kilit = threading.Lock()

    def recv(self):
        addr = ctypes.create_string_buffer(ADDR_BOYUT)
        n = ctypes.c_uint(0)
        if not self.dll.WinDivertRecv(self.h, self._buf, len(self._buf), ctypes.byref(n), addr):
            raise OSError(ctypes.get_last_error(), "WinDivertRecv basarisiz")
        return self._buf.raw[:n.value], addr.raw

    def send(self, raw, addr, checksum=True):
        buf = ctypes.create_string_buffer(raw, len(raw))
        a = ctypes.create_string_buffer(addr, ADDR_BOYUT)
        if checksum:
            self.dll.WinDivertHelperCalcChecksums(buf, len(raw), a, 0)
        with self._kilit:
            ok = self.dll.WinDivertSend(self.h, buf, len(raw), None, a)
        if not ok and DEBUG:
            log(f"  [debug] WinDivertSend hata {ctypes.get_last_error()}")
        return ok

    def shutdown(self):
        try:
            f = self.dll.WinDivertShutdown
            f.restype = wintypes.BOOL
            f.argtypes = [wintypes.HANDLE, ctypes.c_int]
            f(self.h, 3)                      # WINDIVERT_SHUTDOWN_BOTH
        except AttributeError:
            pass

    def close(self):
        self.dll.WinDivertClose(self.h)


def paket_ozet(raw, addr):
    import ipaddress
    v, ihl, pr = ip_bilgi(raw) or (0, 0, 0)
    if v == 4:
        s, d = ipaddress.ip_address(raw[12:16]), ipaddress.ip_address(raw[16:20])
    elif v == 6:
        s, d = ipaddress.ip_address(raw[8:24]), ipaddress.ip_address(raw[24:40])
    else:
        return "?"
    sp, dp = struct.unpack_from("!HH", raw, ihl)
    bits = struct.unpack_from("<I", addr, 8)[0]
    ifidx, sub = struct.unpack_from("<II", addr, 16)
    return (f"{s}:{sp} -> {d}:{dp} len={len(raw)} bits={bits:#010x} if={ifidx}/{sub} "
            f"id={raw[ihl + 8:ihl + 10].hex()}")


def sniff_dns(w):
    while True:
        try:
            raw, addr = w.recv()
            log(f"  [sniff] {paket_ozet(raw, addr)}")
        except Exception as e:
            log(f"  [sniff] hata {e}")
            return


def addr_yon(addr, outbound, ipv6):
    b = bytearray(addr)
    bits = struct.unpack_from("<I", b, 8)[0]
    bits = (bits | _BIT_OUTBOUND) if outbound else (bits & ~_BIT_OUTBOUND)
    bits = (bits | (1 << 20)) if ipv6 else (bits & ~(1 << 20))
    struct.pack_into("<I", b, 8, bits)
    return bytes(b)


# ------------------------------- İşleyiciler -------------------------------- #
def tcp_isle(w, raw, addr, v, ihl):
    veri = raw[ihl + (raw[ihl + 12] >> 4) * 4:]
    sonuc = sni_bul(veri) or sni_yedek_ara(veri)
    if not sonuc or not hedef_mi(sonuc[0]):
        if DEBUG and sonuc:
            log(f"  [debug] dokunulmadi SNI {sonuc[0]}")
        return w.send(raw, addr, checksum=False)    # Hedef değil -> dokunma
    ad, sni_bas = sonuc
    log_bir_kez("SNI", ad)
    if SAHTE_TTL:
        w.send(sahte_paket(raw), addr)
    for b in tcp_parcala(raw, ad, sni_bas):
        w.send(b, addr)


def dns_cevapla(w, raw, addr, v, ihl, sorgu, ad):
    try:
        cevap = doh_sor(sorgu)
        if cevap is None:
            log(f"  [DNS] DoH basarisiz, normal DNS kullaniliyor: {ad}")
            return w.send(raw, addr, checksum=False)
        log_bir_kez("DNS", ad)
        paket = dns_cevap_paketi(raw, v, ihl, cevap)
        yeni_addr = addr_yon(addr, outbound=False, ipv6=(v == 6))
        ok = w.send(paket, yeni_addr)
        if DEBUG:
            log(f"  [debug] sorgu  {paket_ozet(raw, addr)}  {ad}")
            log(f"  [debug] enjekte ok={bool(ok)} {paket_ozet(paket, yeni_addr)}")
    except Exception as e:
        log(f"  [!] DNS hata ({ad}): {e}")


DNS_YONTEM = "yonlendir"
_dns_takip = {}          # (v, yerel_ip, yerel_port, dns_id) -> orijinal DNS sunucu IP
_YON_IP = {4: bytes(map(int, YON_DNS4.split("."))), 6: None}


def _ip6_bytes(s):
    import ipaddress
    return ipaddress.IPv6Address(s).packed


_YON_IP[6] = _ip6_bytes(YON_DNS6)


def _ip_ofset(v):
    return (12, 16, 4) if v == 4 else (8, 24, 16)   # src_ofs, dst_ofs, boyut


def dns_yonlendir_giden(raw, v, ihl):
    """Giden sorgunun hedefini Yandex:1253 yapar; yeni paket byte'larini doner."""
    so, do, n = _ip_ofset(v)
    b = bytearray(raw)
    anahtar = (v, bytes(b[so:so + n]), struct.unpack_from("!H", b, ihl)[0],
               bytes(b[ihl + 8:ihl + 10]))
    _dns_takip[anahtar] = bytes(b[do:do + n])
    if len(_dns_takip) > 4096:
        _dns_takip.pop(next(iter(_dns_takip)))
    b[do:do + n] = _YON_IP[v]
    struct.pack_into("!H", b, ihl + 2, YON_PORT)
    return bytes(b)


def dns_yonlendir_gelen(raw, v, ihl):
    """Yandex'ten gelen cevabin kaynagini orijinal DNS:53 yapar; takipte yoksa None."""
    so, do, n = _ip_ofset(v)
    b = bytearray(raw)
    anahtar = (v, bytes(b[do:do + n]), struct.unpack_from("!H", b, ihl + 2)[0],
               bytes(b[ihl + 8:ihl + 10]))
    asil = _dns_takip.pop(anahtar, None)
    if asil is None:
        return None
    b[so:so + n] = asil
    struct.pack_into("!H", b, ihl, 53)
    return bytes(b)


def dns_isle(w, raw, addr, v, ihl):
    giden = bool(struct.unpack_from("<I", addr, 8)[0] & _BIT_OUTBOUND)
    if not giden:                                   # Yandex'ten gelen cevap
        yeni = dns_yonlendir_gelen(raw, v, ihl)
        if DEBUG:
            log(f"  [debug] gelen {paket_ozet(raw, addr)} eslesti={yeni is not None}")
        return w.send(yeni or raw, addr, checksum=yeni is not None)
    sorgu = raw[ihl + 8:]
    ad = dns_sorgu_adi(sorgu)
    if not hedef_mi(ad):
        return w.send(raw, addr, checksum=False)    # Hedef değil -> dokunma
    if DNS_YONTEM == "yonlendir":
        log_bir_kez("DNS", ad)
        yeni = dns_yonlendir_giden(raw, v, ihl)
        if DEBUG:
            log(f"  [debug] yonlendir {ad}: {paket_ozet(yeni, addr)}")
        return w.send(yeni, addr)
    # DoH yontemi: orijinal sorgu düşürülür; cevap ayrı thread'de enjekte edilir.
    threading.Thread(target=dns_cevapla, args=(w, raw, addr, v, ihl, sorgu, ad),
                     daemon=True).start()


# ------------------------------- Motor -------------------------------------- #
def dns_temizle():
    subprocess.run(["ipconfig", "/flushdns"], capture_output=True,
                   creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))


class Motor:
    """Başlatılıp durdurulabilen paket işleme döngüsü (tepsi uygulaması kullanır)."""

    def __init__(self):
        self.w = None
        self.t = None

    @property
    def calisiyor(self):
        return self.t is not None and self.t.is_alive()

    def baslat(self):
        if self.calisiyor:
            return
        self.w = WinDivert(WINDIVERT_FILTRE)
        dns_temizle()
        self.t = threading.Thread(target=self._dongu, args=(self.w,), daemon=True)
        self.t.start()
        log("[+] Baslatildi")

    def durdur(self):
        if self.w is None:
            return
        w, self.w = self.w, None
        w.shutdown()
        if self.t:
            self.t.join(3)
        w.close()
        _dns_takip.clear()
        dns_temizle()
        log("[-] Durduruldu - internet normal")

    @staticmethod
    def _dongu(w):
        while True:
            try:
                raw, addr = w.recv()
            except OSError:
                return                      # shutdown/close -> döngü biter
            try:
                bilgi = ip_bilgi(raw)
                if bilgi and bilgi[2] == 6:
                    tcp_isle(w, raw, addr, bilgi[0], bilgi[1])
                elif bilgi and bilgi[2] == 17:
                    dns_isle(w, raw, addr, bilgi[0], bilgi[1])
                else:
                    w.send(raw, addr, checksum=False)
            except Exception as e:
                log(f"  [!] Hata: {e} - paket oldugu gibi gonderildi")
                try:
                    w.send(raw, addr, checksum=False)
                except Exception:
                    pass


# --------------------------------------------------------------------------- #
def yonetici_mi():
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


def bekle_ve_cik():
    if sys.stdin and sys.stdin.isatty():
        input("Cikmak icin Enter...")


def main():
    global DEBUG, DNS_YONTEM, SAHTE_TTL
    # Ek secenekler: --log <dosya>, --sure <saniye> (otomatik kapan), --debug, --doh,
    #                --ttl <n> (sahte paket TTL'i, 0 = kapali)
    sure = None
    args = sys.argv[1:]
    if "--log" in args:
        sys.stdout = open(args[args.index("--log") + 1], "w", encoding="utf-8", buffering=1)
        sys.stderr = sys.stdout
    if "--sure" in args:
        sure = float(args[args.index("--sure") + 1])
    DEBUG = "--debug" in args
    if "--doh" in args:
        DNS_YONTEM = "doh"
    if "--ttl" in args:
        SAHTE_TTL = int(args[args.index("--ttl") + 1])

    if os.name != "nt":
        log("Bu program sadece Windows'ta calisir.")
        return
    if not yonetici_mi():
        log("[HATA] Yonetici olarak calistirin (sag tik > Yonetici olarak calistir).")
        bekle_ve_cik()
        return

    try:
        w = WinDivert(WINDIVERT_FILTRE)
    except OSError as e:
        log(f"[HATA] WinDivert acilamadi: {e}")
        bekle_ve_cik()
        return

    if DEBUG:   # gelen DNS cevaplarini sadece izle (SNIFF bayragi = 1)
        s = WinDivert("inbound and udp.SrcPort == 53", oncelik=-100, bayrak=1)
        threading.Thread(target=sniff_dns, args=(s,), daemon=True).start()

    w.close()
    motor = Motor()
    motor.baslat()
    log("=" * 56)
    log(f" SwarmersDPI calisiyor - sadece listedeki {len(HEDEF_ALANLAR)} alan adi etkilenir")
    log(" Kapatmak icin bu pencereyi kapatin ya da Ctrl+C")
    log("=" * 56)
    log(" Islenen alan adlari:")

    if sure:
        def bitir():
            motor.durdur()
            log("Sure doldu, kapatildi.")
            os._exit(0)
        threading.Timer(sure, bitir).start()

    try:
        while motor.calisiyor:
            motor.t.join(0.5)
    except KeyboardInterrupt:
        pass
    finally:
        motor.durdur()
        log("Kapatildi. Internet normal haline dondu.")


if __name__ == "__main__":
    main()
