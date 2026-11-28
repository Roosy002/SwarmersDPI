# Yerel test: gercek bir ClientHello uretip ayristiricilari ve parcalamayi dener.
import ssl, struct

import swarmers_dpi as s


def client_hello(host):
    ctx = ssl.create_default_context()
    a, b = ssl.MemoryBIO(), ssl.MemoryBIO()
    obj = ctx.wrap_bio(a, b, server_hostname=host)
    try:
        obj.do_handshake()
    except ssl.SSLWantReadError:
        pass
    return b.read()


def sahte_ipv4_tcp(payload):
    ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 40 + len(payload), 1234, 0, 64, 6, 0,
                     bytes([10, 0, 0, 2]), bytes([162, 159, 1, 1]))
    tcp = struct.pack("!HHIIBBHHH", 50000, 443, 1000, 0, 5 << 4, 0x18, 65535, 0, 0)
    return ip + tcp + payload


for host in ["discord.com", "gateway.discord.gg", "www.roblox.com", "google.com"]:
    ch = client_hello(host)
    ad, bas = s.sni_bul(ch)
    assert ad == host and ch[bas:bas + len(ad)] == host.encode(), (ad, host)
    raw = sahte_ipv4_tcp(ch)
    parcalar = s.tcp_parcala(raw, ad, bas)
    # Parcalari seq'e gore birlestir, orijinalle ayni olmali
    birlesik = {}
    for p in parcalar:
        seq = struct.unpack_from("!I", p, 24)[0]
        assert struct.unpack_from("!H", p, 2)[0] == len(p)
        birlesik[seq] = p[40:]
    veri = b"".join(birlesik[k] for k in sorted(birlesik))
    assert veri == ch
    # Hicbir parca alan adinin tamamini icermemeli
    assert all(host.encode() not in p for p in parcalar)
    print(f"OK  {host:22s} hedef={s.hedef_mi(ad)!s:5s} parca={len(parcalar)} boyut={len(ch)}")

# DNS sorgu adi
q = struct.pack("!HHHHHH", 0xabcd, 0x0100, 1, 0, 0, 0)
q += b"".join(bytes([len(x)]) + x.encode() for x in "cdn.discordapp.com".split(".")) + b"\x00\x00\x01\x00\x01"
assert s.dns_sorgu_adi(q) == "cdn.discordapp.com" and s.hedef_mi("cdn.discordapp.com")
assert not s.hedef_mi("notdiscord.com") and not s.hedef_mi("youtube.com")
print("OK  DNS ayristirma + eslesme")

# Gercek DoH denemesi
cevap = s.doh_sor(q)
assert cevap and cevap[:2] == q[:2] and cevap[2] & 0x80
print("OK  DoH cevabi alindi:", len(cevap), "byte")
pk = s.dns_cevap_paketi(sahte_ipv4_tcp(b"")[:20] + struct.pack("!HHHH", 55555, 53, 8 + len(q), 0) + q, 4, 20, cevap)
assert struct.unpack_from("!HH", pk, 20) == (53, 55555) and pk[12:16] == bytes([162, 159, 1, 1])
print("OK  DNS cevap paketi olusturuldu")

# Yonlendirme: giden sorgu -> Yandex:1253, gelen cevap -> orijinal DNS:53
yerel, router = bytes([192, 168, 1, 5]), bytes([192, 168, 1, 1])
ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 28 + len(q), 1, 0, 64, 17, 0, yerel, router)
giden = ip + struct.pack("!HHHH", 50123, 53, 8 + len(q), 0) + q
y = s.dns_yonlendir_giden(giden, 4, 20)
assert y[16:20] == bytes([77, 88, 8, 8]) and struct.unpack_from("!H", y, 22)[0] == 1253
ip2 = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 28 + len(cevap), 1, 0, 64, 17, 0, bytes([77, 88, 8, 8]), yerel)
gelen = ip2 + struct.pack("!HHHH", 1253, 50123, 8 + len(cevap), 0) + cevap
g = s.dns_yonlendir_gelen(gelen, 4, 20)
assert g[12:16] == router and struct.unpack_from("!H", g, 20)[0] == 53 and g[20 + 8:] == cevap
assert s.dns_yonlendir_gelen(gelen, 4, 20) is None   # ikinci kez eslesmemeli
print("OK  DNS yonlendirme gidis/donus")

# Yandex 77.88.8.8:1253 gercekten cevap veriyor mu?
import socket
so = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); so.settimeout(4)
so.sendto(q, ("77.88.8.8", 1253))
d, _ = so.recvfrom(2048)
an = struct.unpack_from("!H", d, 6)[0]
assert d[:2] == q[:2] and an > 0
print(f"OK  Yandex:1253 cevap verdi ({an} kayit)")


# Liste okuma ve alt alan eslesmesi
assert "discord.com" in s.HEDEF_ALANLAR and "wattpad.com" in s.HEDEF_ALANLAR
assert s.hedef_mi("cdn.discordapp.com") and s.hedef_mi("WWW.Roblox.COM.") and s.hedef_mi("wattpad.com")
assert not s.hedef_mi("com") and not s.hedef_mi("mydiscord.com") and not s.hedef_mi("google.com")
print(f"OK  listeler: {len(s.HEDEF_ALANLAR)} alan adi")

# Guncelleyici: surum karsilastirma + sahte zip kurulumu
import guncelleyici as g, tempfile, zipfile, os
assert g.surum_tuple("v1.2.10") > g.surum_tuple("1.2.9") and g.surum_tuple("v1.0.0") == (1, 0, 0)
kl = tempfile.mkdtemp(); os.makedirs(os.path.join(kl, "listeler"))
open(os.path.join(kl, "SwarmersDPI.exe"), "wb").write(b"eski")
open(os.path.join(kl, "listeler", "ozel.txt"), "w").write("benim.com\n")
zp = os.path.join(tempfile.mkdtemp(), "SwarmersDPI.zip")
with zipfile.ZipFile(zp, "w") as z:
    z.writestr("SwarmersDPI/SwarmersDPI.exe", b"yeni")
    z.writestr("SwarmersDPI/listeler/ozel.txt", "ornek\n")
    z.writestr("SwarmersDPI/listeler/discord.txt", "discord.com\n")
    z.writestr("SwarmersDPI/bin/WinDivert.dll", b"dll")
g._al = lambda url, timeout=20: open(zp, "rb").read()
yeni = g.guncelleme_kur("file://x", kl)
assert open(yeni, "rb").read() == b"yeni"
assert open(os.path.join(kl, "listeler", "ozel.txt")).read() == "benim.com\n"   # korundu
assert os.path.exists(os.path.join(kl, "bin", "WinDivert.dll"))
print("OK  guncelleme kurulumu (ozel.txt korundu)")

# Sahte paket: gecerli ClientHello, w3.org SNI, dusuk TTL, ayni seq
ch = s.sahte_client_hello()
assert len(ch) == 517 and s.sni_bul(ch)[0] == "www.w3.org"
import struct as _st
ip4 = bytearray(_st.pack("!BBHHHBBH4s4s", 0x45, 0, 40 + 50, 7, 0, 128, 6, 0, bytes([10,0,0,1]), bytes([1,2,3,4])))
tcp = _st.pack("!HHIIBBHHH", 5555, 443, 1000, 0, 0x50, 0x18, 64000, 0, 0)
sp = s.sahte_paket(bytes(ip4) + tcp + b"\x16\x03\x01" + bytes(47))
assert sp[8] == s.SAHTE_TTL and _st.unpack_from("!I", sp, 24)[0] == 1000
assert _st.unpack_from("!H", sp, 2)[0] == len(sp) == 40 + 517
assert s.sni_bul(sp[40:])[0] == "www.w3.org"
print("OK  sahte paket (TTL 5, ayni seq, 517 byte ClientHello)")
