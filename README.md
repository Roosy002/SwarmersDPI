# SwarmersDPI

A lightweight DPI/DNS bypass for Windows that **only touches the domains you list**.
Unlike GoodbyeDPI, the rest of your internet traffic never passes through it.

> 🇹🇷 Türkçe kullanım: [OKUBENI.txt](OKUBENI.txt)

## How it works

- A WinDivert filter captures **only** outgoing TLS ClientHello packets (TCP 443,
  the first packet of a connection) and DNS queries. Everything else (games, downloads,
  video) stays in the kernel and never reaches the program.
- If the domain is **not** in `listeler/`, the packet goes back out unchanged.
- If it **is** listed:
  - The ClientHello is split through the middle of the SNI and sent in reverse order,
    so DPI cannot read the domain.
  - The DNS query is redirected to Yandex DNS `77.88.8.8:1253` (a non-standard port
    the ISP cannot hijack), or resolved over DoH, and the answer is rewritten back in place.
- Stopping the program leaves nothing behind (hosts, DNS settings and proxy are never changed).

## Download

Download `SwarmersDPI.zip` from the [Releases](../../releases/latest) page, extract it and run `SwarmersDPI.exe`.

```
SwarmersDPI/
├─ SwarmersDPI.exe     the only file you run (tray app)
├─ bin/                WinDivert 2.2 driver (official, Cloudveil-signed)
├─ listeler/           domain lists (ozel.txt = your own, never overwritten)
└─ araclar/            troubleshooting (Test_Log_Al.bat)
```

## Auto-update

On startup and every 6 hours the app checks this repo:
- `listeler/*.txt` (except `ozel.txt`) is updated from the `main` branch.
- When a new Release appears, `SwarmersDPI.zip` is downloaded and installed, and the app restarts.

## Development

```powershell
python -m pip install pyinstaller pystray pillow
.\build.ps1                      # -> dist\SwarmersDPI.zip
python src\test_motor.py         # parser / update tests
```

To ship a new version: bump `SURUM` in `src/surum.py`, then build and publish a release
with the same tag (e.g. `v1.0.1`) that has `SwarmersDPI.zip` attached.
Adding a domain to a list only takes a commit to `main` — no release needed.

## License

WinDivert is licensed under LGPL-3.0 / GPL-2.0 (`bin/WinDivert-LICENSE.txt`).
