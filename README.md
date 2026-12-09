<h1 align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/logo/gommage-wordmark-dark.svg">
    <img src="assets/logo/gommage-wordmark-light.svg" width="360" alt="Gommage">
  </picture>
</h1>

<p align="center"><b>Free, open-source Tor VPN for Windows, Linux and Android (phones and Android TV).</b><br>
One tap finds a working Tor bridge (obfs4, webtunnel, Snowflake, meek) for people behind heavy censorship, such as in Iran.</p>

<p align="center" dir="rtl">فیلترشکن رایگان و متن‌باز بر پایۀ Tor برای ویندوز، لینوکس، اندروید و اندروید تی‌وی · <a href="#فارسی">راهنمای فارسی</a></p>

<p align="center"><img src="docs/demo.gif" width="800" alt="Gommage: swipe to connect, it tests bridges and connects through Tor"></p>

<p align="center"><img src="docs/screenshot.png" width="320" alt="Gommage main screen"></p>

## What it does

Gommage connects you to the Tor network through **bridges**, which are relays that help when Tor itself is blocked. It sets up the connection for you:

- **One tap to connect.** It tries your bridges fastest-first, then public bridge lists, then Tor's built-in bridges.
- **It remembers what worked.** The bridge that connected last time is tried first, and every bridge builds up a success record that decides the order.
- **Fresh bridges.** It pulls community bridge lists from GitHub (with a jsDelivr mirror), checks they are well-formed, tests them in parallel and keeps the fastest. Bridges listed by more than one source rank higher.
- **Whole-system mode (VPN).** Routes every app, including Telegram and games, through Tor using [sing-box](https://github.com/SagerNet/sing-box). Advanced split tunnelling lets you pick per-app actions (`Tor Strict`, `Tor`, `Direct`, `Block`) by executable path, folder, or name, add domain/IP/port rules, inspect live connections, and run a 4-point Leak Audit.
- **OS-level Kill Switch (Windows & Linux).** Fail-closed Windows Filtering Platform (WFP) and Linux `nftables` + `cgroup v2` firewall rules lock selected sensitive apps (`Strict Apps Only`) or the entire PC (`Whole System`) so zero traffic or DNS leaks if Tor or the tunnel drops. Optional **Persistent Lock** survives disconnects and reboots until you click **Unlock** or run `gommage --unlock-killswitch`.
- **Proxy mode.** A system HTTP proxy plus SOCKS5. You can share it with phones on your Wi-Fi.
- **"Can't open Gemini?" button** (Windows and Linux). Google blocks many Tor exits for Gemini and NotebookLM. One tap searches for an exit Google accepts and pins it, and the button shows the progress and "Gemini unblocked ✓". *New identity* undoes it.
- **Tray (Windows).** The close button hides Gommage to the tray and keeps the connection up. Right-click the tray icon for *Open*, *Unlock Kill Switch*, or *Quit*.
- **Exit country**, live speed, new identity, IPv6 leak blocking and connection history.

## Split tunnelling & Kill Switch

- **Per-app actions (`Tor Strict 🔒`, `Tor`, `Direct`, `Block`).** Match apps by exact executable path, folder, or process name using the built-in **App Picker** (scans live running processes and installed apps on both Windows and Linux).
- **Domain, IP/CIDR & port rules.** Add domain suffixes, exact domains, keywords, CIDR subnets, ports/port ranges, or bulk direct lists, combine them with built-in **Presets** (`Bypass Iran (.ir)`, `Anti-Leak Shield` blocking WebRTC/STUN/mDNS/DoT leaks, and `Block Telemetry`), save/switch **Profiles**, Import/Export JSON, and verify precedence before connecting with the **Rule Tester**.
- **Live Monitor & Leak Audit.** Inspect real-time per-app connections over the authenticated loopback `clash_api`, switch an app's route or click **Kill Connection** immediately, reload rules without tearing down Tor via **Apply Live**, and run the 4-point **Leak Audit** across firewall, tunnel isolation, DNS/IPv6/WebRTC seal, and Strict App Jail integrity.
- **OS-level Fail-Closed Kill Switch (network blocking only).** Choose `Strict Apps Only` (locks `Tor Strict` apps at the OS kernel level) or `Whole System` (locks all non-Tor/non-TUN traffic). Powered by **Windows Filtering Platform (WFP)** dual-handle rules on Windows and **`nftables` (`table inet gommage_ks`) + `skgid` + `cgroup v2` (`gommage_jail` + ▶ Launch Protected)** on Linux, with no forced app termination.
- **Unlocking Persistent Lock.** When **Persistent Lock** is enabled, the firewall stays locked across disconnects and reboots until you unlock it via:
  1. The red **Unlock** banner on the Home screen or the **Kill Switch** toggle in Settings,
  2. *Unlock Kill Switch* in the Windows tray menu,
  3. Headless CLI recovery: `Gommage.exe --unlock-killswitch` (Windows) or `sudo gommage --unlock-killswitch` (Linux), or the raw OS commands documented in the auto-generated `UNLOCK-KILLSWITCH.txt` recovery guide.

## Download

Get `Gommage-windows.zip` from [Releases](../../releases), unzip it, and run `Gommage.exe`. It starts without administrator rights (proxy mode). Turning on whole-system mode, the Kill Switch, or the IPv6 block asks for them at that moment.

On first connect it downloads the Tor Expert Bundle and, if you use whole-system mode, sing-box. **Both are checked against a SHA-256 hash before they run.** If the download is blocked, the app tells you the exact file to fetch another way and where to put it.

> **Windows SmartScreen / antivirus:** the exe isn't code-signed, so Windows may warn "Windows protected your PC". Click *More info → Run anyway*. Some antivirus tools flag any Tor or VPN tool. Microsoft Defender may block it as `Behavior:Win32/Impact.A!ml`: that's a machine-learning guess, set off by an unsigned exe that can ask for admin and changes proxy and firewall settings. It's a false positive. If you'd rather not trust a binary, run it from source (below). It's four readable files (`gommage.py`, `split_engine.py`, `killswitch.py`, `ui.html`).

## How it compares

| | Gommage | Tor Browser | Psiphon | Lantern | Snowflake |
|---|---|---|---|---|---|
| What it is | Tor client with automatic bridge finding | Hardened browser over Tor | Circumvention VPN/proxy network | Circumvention VPN/proxy network | Proxy that donates bandwidth to Tor users |
| Covers the whole system | Yes (VPN mode) or system proxy | Browser traffic only | Yes | Yes | Bridge transport only (used by Gommage too) |
| Network | Tor (3 hops) | Tor (3 hops) | Psiphon servers | Lantern servers | Tor, via volunteers |
| Needs bridge setup by hand | No, tries bridges for you | Yes, in Connection settings | No | No | Built in as a bridge type, also tried by Gommage |
| Open source | Yes | Yes | Yes | Yes | Yes |

Gommage isn't a replacement for Tor Browser's anti-fingerprinting. Use Tor Browser for sensitive browsing and Gommage when you need Telegram, other apps or the whole PC to get through. It uses obfs4, webtunnel, Snowflake and meek bridges, so Snowflake is one of the transports it tries rather than an alternative to it.

## Privacy

- Gommage collects **nothing**. It has no analytics, no telemetry and no account.
- Settings, history and logs stay on your PC in `%APPDATA%\Gommage` (Linux: `~/.config/Gommage`).
- Network requests go only to: Tor Project (Tor download, bridge API), GitHub/jsDelivr (sing-box download, public bridge lists), and Cloudflare (speed test, through Tor). After you connect, the bridge refresh goes through Tor.

### About public bridges

Anyone can run a bridge, and anyone can add one to a public list. A hostile bridge can see that **your IP uses Tor**. It cannot see what you do, because Tor encrypts your traffic in three layers and the bridge is only the first hop. Public bridges are also blocked faster. This is fine for getting around filtering. If being identified as a Tor user is dangerous for you, turn off **Settings → Bridges → Use public bridge lists** and use private bridges from someone you trust.

## Run from source

```bash
pip install -r requirements.txt
python gommage.py
```

Requires Windows 10/11 with the WebView2 runtime (preinstalled on Windows 11). Running `gommage.py` also runs its built-in self-checks first.

## Linux (experimental)

> Linux support is new and hasn't been tested on many systems yet. Bug reports are very welcome.

**Debian / Ubuntu (22.04 or newer):** download `gommage_*_amd64.deb` from [Releases](../../releases) and install it:

```bash
sudo apt install ./gommage_1.2.0_amd64.deb
```

Then open **Gommage** from your app menu, or run `gommage`. Remove it with `sudo apt remove gommage`. On first connect it downloads Tor's own bundle (hash-checked), which includes webtunnel and Tor's built-in bridges.

**Other distros, or from source:**

```bash
sudo apt install python3-venv python3-gi gir1.2-webkit2-4.1
sh run.sh
```

(Fedora: `sudo dnf install python3-gobject webkit2gtk4.1 tor obfs4`; Arch: `sudo pacman -S python-gobject webkit2gtk-4.1 tor obfs4proxy`.) `run.sh` makes a `.venv` with pywebview on first run, then starts the app. pywebview's Qt backend works too if you prefer it (`pip install pywebview[qt]`).

- **Tor:** if `tor` and `lyrebird` (or `obfs4proxy`) are installed, Gommage uses them. Otherwise it downloads the Linux Tor Expert Bundle and checks it against Tor Project's published SHA-256 list. The bundle also brings Tor's built-in bridges; distro packages don't have them, so with system Tor use your own or the public bridge lists. obfs4proxy only speaks obfs4; for webtunnel install `lyrebird`.
- **Port clash:** a running `tor` service already holds port 9050. Stop it (`sudo systemctl disable --now tor`) or pick another SOCKS port in Settings.
- **Proxy mode** sets the GNOME system proxy (`gsettings`), which GNOME apps, Chrome and Firefox (with "Use system proxy settings") follow. On other desktops point your apps at the HTTP proxy `127.0.0.1:8118` or SOCKS5 `127.0.0.1:9050` yourself.
- **Whole-system mode, Kill Switch, and the IPv6 block need root.** When you turn them on, Gommage asks for your password (pkexec) and reopens as root; or start it with `sudo -E sh run.sh`. sing-box is downloaded through Tor and checked against its SHA-256. Per-app Kill Switch uses `nftables` + `cgroup v2` (**▶ Launch Protected** to start apps directly inside `gommage_jail`) and falls back to `iptables` for whole-system mode; `sudo apt remove gommage` automatically removes any active Kill Switch firewall rules and systemd unit.
- **Split tunnelling** discovers Linux applications from `.desktop` launchers and `/proc` (flagging Flatpak/Snap sandboxed apps) and matches by executable path, folder, or process name (e.g. `telegram-desktop` or `firefox`, not `.exe` names).

### Build the exe

Before a release, set `VERSION` in `gommage.py` to the new tag's version (tag `v1.1.0` → `"1.1.0"`). Running copies check the latest release through Tor after connecting and offer the download when it's newer.

```bash
pip install pyinstaller
pyinstaller --onedir --noupx --noconsole --name Gommage --icon assets/icon.ico --hidden-import pystray._win32 --hidden-import split_engine --hidden-import killswitch --add-data "ui.html;." --add-data "fonts;fonts" --add-data "assets;assets" gommage.py
```

Zip the `dist/Gommage` folder as `Gommage-windows.zip` for the release. `--onedir` and `--noupx` are on purpose: single-file and UPX-packed exes get flagged by antivirus far more often. For the fewest false positives, also build PyInstaller's bootloader yourself (`pip install pyinstaller --no-binary pyinstaller`, needs a C compiler) and submit each release to Microsoft as a false positive.

## Android (phones and TVs)

Download `Gommage.apk` from the `android-v…` release in [Releases](../../releases). One APK works on phones and on Android TV / Google TV, in the same look as the desktop app. On a TV, everything works with the remote: OK on the switch connects, and Up reaches the flags, where left and right change the country.

It's a whole-device VPN: every app goes through Tor, including YouTube and streaming apps on a TV, with DNS through Tor and IPv6 captured so it can't leak. Bridges are tried in the same order as on desktop: yours and the last ones that worked, then the public lists (tested, fastest 15), then Tor's built-in obfs4, then Snowflake. Exit country and New identity are there too.

- **Phone:** open the APK and allow installs from unknown sources if Android asks.
- **TV:** copy the APK to a USB stick (or use *Send Files to TV*), allow unknown sources for your file manager (Settings → Device Preferences → Security & restrictions), then open and install it.

The first connect asks you to allow the VPN. Android 10 or newer is recommended. It installs from Android 7, but the tunnel library is built for 10. Source and build steps are in [android/](android/README.md).

## Project layout

| File | What it is |
|---|---|
| `gommage.py` | Tor control, bridge discovery and ranking, tunnel lifecycle, window |
| `split_engine.py` | Split tunnelling schema, app discovery, sing-box 1.11 rule/DNS compiler, live monitor client |
| `killswitch.py` | Windows WFP & Linux nftables/cgroup v2 fail-closed Kill Switch and `--unlock-killswitch` CLI |
| `ui.html` | The whole interface (HTML/CSS/JS, no framework) |
| `run.sh` | Linux launcher: sets up a venv with pywebview, then runs the app |
| `packaging/linux/build-deb.sh` | Builds the `.deb` (GitHub Actions runs it and test-starts the app on every release) |
| `android/` | The Android app for phones and TVs (Java, Gradle) |
| `assets/` | Icon and donation QR codes |
| `fonts/` | Red Hat Display (SIL OFL 1.1) |

## Support

Gommage is free and built in spare time. If it got you connected, you can help keep it going:

| | Address |
|---|---|
| Bitcoin | `bc1qzlv8u8cc5205kwlk8s95xsz7eusl946hvze0uk` |
| Solana | `AZW2vYQEMj1Cuw5tpGTJ3gPkQ2sDKMrxSoDKwFQGJx8M` |
| BNB Chain (BEP-20) | `0xbC32f485567755977DDd13937534E72eD117B38E` |

QR codes are on the **Support** page inside the app.

## License

[GPL-3.0](LICENSE). The bundled font is under the [SIL Open Font License](fonts/OFL.txt). Gommage isn't affiliated with or endorsed by the Tor Project. "Tor" is a trademark of The Tor Project, Inc.

---

<div dir="rtl" id="فارسی">

## فارسی

‏**Gommage** فیلترشکنی (VPN) رایگان و متن‌باز بر پایۀ شبکۀ Tor برای ویندوز، لینوکس و اندروید (گوشی و اندروید تی‌وی) است که برای کشورهایی با فیلترینگ شدید، مانند ایران، ساخته شده است. این برنامه با یک لمس، پل‌های (bridge) سالم obfs4، webtunnel و Snowflake را پیدا می‌کند و اتصال را برقرار می‌کند.

### امکانات

- **اتصال با یک لمس.** ابتدا پل‌های خود شما به ترتیب سرعت آزموده می‌شوند، سپس فهرست‌های عمومی و در پایان، پل‌های داخلی Tor.
- **به خاطر سپردن پل‌های موفق.** پلی که در اتصال قبلی کار کرده است، نخست آزموده می‌شود. هر پل سابقۀ موفقیتی دارد که ترتیب آزمودن پل‌ها را تعیین می‌کند.
- **پل‌های تازه.** فهرست‌های عمومی پل‌ها از GitHub دریافت می‌شوند (و در صورت مسدود بودن، از نسخۀ جایگزین jsDelivr). فقط سطرهای معتبر پذیرفته می‌شوند، همۀ پل‌ها هم‌زمان آزموده می‌شوند و سریع‌ترین آن‌ها نگه داشته می‌شوند.
- **حالت کل سیستم (VPN) و تقسیم پیشرفتۀ ترافیک.** ترافیک همۀ برنامه‌ها از Tor عبور می‌کند و در بخش Split می‌توانید برای هر برنامه (`Tor Strict` ضدنشت، `Tor`، `Direct` یا `Block`) براساسِ مسیر فایل، پوشه یا نام تصمیم بگیرید، قاعدۀ دامنه، IP و درگاه تعریف کنید، اتصال‌های زنده را ببینید و آزمون نشت (`Leak Audit`) انجام دهید.
- **کلید قطع اضطراری سخت‌گیرانه در سطح سیستم‌عامل (ویندوز و لینوکس).** در ویندوز با WFP و در لینوکس با `nftables` و `cgroup v2`، هنگام قطع تونل از هرگونه نشت IP، IPv6 و DNS جلوگیری می‌کند. در حالت **Persistent Lock**، قفل حتی پس‌از قطع اتصال یا راه‌اندازی دوبارۀ سیستم باقی می‌ماند تا خودتان آن را با دکمۀ **Unlock** یا فرمان `--unlock-killswitch` باز کنید.
- **حالت پراکسی.** پراکسی HTTP سیستم و SOCKS5، که گوشی‌های متصل به همان شبکۀ Wi-Fi نیز می‌توانند از آن استفاده کنند.
- **دکمۀ «Can't open Gemini?»** (ویندوز و لینوکس). گوگل بسیاری از خروجی‌های Tor را برای Gemini و NotebookLM مسدود می‌کند. این دکمه با یک لمس خروجی‌ای را جست‌وجو می‌کند که گوگل آن را بپذیرد و همان را ثابت نگه می‌دارد. پیشرفت جست‌وجو و سپس عبارت «Gemini unblocked ✓» روی خود دکمه نمایش داده می‌شود. با «New identity» وضعیت به حالت قبل بازمی‌گردد.
- **سینی سیستم (ویندوز).** دکمۀ بستن، برنامه را به سینی سیستم می‌برد و اتصال حفظ می‌شود. برای باز کردن دوبارۀ برنامه، باز کردن قفل کلید قطع اضطراری یا خروج کامل، روی نماد برنامه کلیک راست کنید (*Open*، *Unlock Kill Switch* یا *Quit*).
- **امکانات دیگر:** انتخاب کشور خروجی، نمایش سرعت لحظه‌ای، تغییر هویت، جلوگیری از نشت IPv6 و تاریخچۀ اتصال.

### تقسیم ترافیک (Split) و کلید قطع اضطراری (Kill Switch)

- **قواعد چهارحالتی برای هر برنامه (`Tor Strict 🔒`، `Tor`، `Direct`، `Block`).** انتخابگر خودکار **App Picker** برنامه‌های در حال اجرا و نصب‌شده را (در ویندوز و لینوکس) پیدا می‌کند تا براساسِ مسیر دقیق فایل، پوشه یا نام برنامه قاعده تعریف کنید.
- **قواعد دامنه، IP/CIDR و درگاه، همراه با پیش‌تنظیم‌ها و نمایه‌ها.** امکان افزودن پسوند دامنه، دامنۀ دقیق، کلیدواژه، بازۀ IP و درگاه (یا فهرست گروهی)، همراه با پیش‌تنظیم‌های آماده (`Bypass Iran`، `Anti-Leak Shield` برای جلوگیری از نشت WebRTC/STUN/mDNS/DoT و `Block Telemetry`)، نمایه‌ها، ورود و خروج JSON و شبیه‌ساز تصمیم مسیر (**Rule Tester**).
- **پایش زنده (`Live Monitor`) و ممیزی نشت (`Leak Audit`).** مشاهدۀ اتصال‌های زندۀ هر برنامه ازطریقِ API داخلی و امن `clash_api`، تغییر مسیر یا قطع بی‌درنگ اتصال (**Kill Connection**)، اعمال بی‌درنگ تغییرات (**Apply Live**) بدون قطع Tor، و بررسی چهارمرحله‌ای نشت (دیوار آتش، جداسازی تونل، قفل DNS/IPv6/WebRTC و وضعیت App Jail).
- **کلید قطع اضطراری سخت‌گیرانه در سطح سیستم‌عامل (فقط مسدودسازی شبکه).** دو حالت `Strict Apps Only` (قفل برنامه‌های `Tor Strict` در سطح هسته) و `Whole System` (قفل کل سیستم)، با **WFP در ویندوز** و **`nftables`، `cgroup v2` و دکمۀ `▶ Launch Protected` در لینوکس**، بدون بستن اجباری برنامه‌ها.
- **باز کردن قفل ماندگار (Persistent Lock):** وقتی حالت ماندگار روشن باشد، شبکه حتی پس‌از قطع اتصال یا راه‌اندازی دوبارۀ سیستم قفل می‌ماند تا زمانی که با یکی از روش‌های زیر قفل را باز کنید:
  1. زدن دکمۀ قرمز **Unlock** در نوار بالای صفحۀ اصلی یا خاموش کردن کلید **Kill Switch** در تنظیمات؛
  2. گزینۀ *Unlock Kill Switch* در منوی سینی سیستم (Tray) در ویندوز؛
  3. فرمان `Gommage.exe --unlock-killswitch` (ویندوز) یا `sudo gommage --unlock-killswitch` (لینوکس)، و راهنمای خودکار `UNLOCK-KILLSWITCH.txt`.

### دریافت و اجرا

فایل `Gommage-windows.zip` را از بخش [Releases](../../releases) دریافت کنید، آن را از حالت فشرده خارج کنید و `Gommage.exe` را اجرا کنید. برنامه ابتدا بدون دسترسی مدیر (در حالت پراکسی) باز می‌شود و فقط هنگامی که حالت کل سیستم، Kill Switch یا مسدودسازی IPv6 را روشن کنید، دسترسی مدیر درخواست می‌کند.

در نخستین اجرا، Tor و برای حالت VPN برنامۀ sing-box دریافت می‌شوند. **درستی هر دو پیش‌از اجرا با هش SHA-256 وارسی می‌شود.** اگر دریافت فیلتر شده باشد، برنامه دقیقاً اعلام می‌کند کدام فایل را از راه دیگری دریافت کنید و در کجا قرار دهید.

> **هشدار ویندوز یا ضدویروس:** فایل امضای دیجیتال ندارد؛ به همین دلیل ممکن است ویندوز پیام «Windows protected your PC» را نشان دهد. در این صورت *More info ← Run anyway* را بزنید. برخی ضدویروس‌ها نیز ابزارهای Tor و VPN را مشکوک تشخیص می‌دهند. ممکن است Microsoft Defender نیز برنامه را با عنوان `Behavior:Win32/Impact.A!ml` مسدود کند. این تشخیص حدسِ مدل یادگیری ماشینی Defender است، زیرا فایل امضا ندارد، ممکن است دسترسی مدیر بخواهد و تنظیمات پراکسی و دیوار آتش را تغییر می‌دهد. این هشدار نادرست است. اگر به فایل exe اعتماد ندارید، برنامه را از کد منبع اجرا کنید؛ کل برنامه چهار فایل خواناست (`gommage.py`، `split_engine.py`، `killswitch.py` و `ui.html`).

### حریم خصوصی

- برنامه **هیچ داده‌ای جمع‌آوری نمی‌کند**: آماری ارسال نمی‌کند و به حساب کاربری نیاز ندارد.
- تنظیمات، تاریخچه و گزارش رویدادها فقط روی رایانۀ خودتان در `%APPDATA%\Gommage` (در لینوکس: `~/.config/Gommage`) نگه داشته می‌شوند.

### لینوکس (آزمایشی)

> پشتیبانی از لینوکس تازه است و هنوز روی سیستم‌های زیادی آزموده نشده است. اگر با مشکلی روبه‌رو شدید، آن را گزارش دهید.

**دبیان و اوبونتو (۲۲.۰۴ به بعد):** فایل `gommage_*_amd64.deb` را از بخش [Releases](../../releases) دریافت و نصب کنید:

<div dir="ltr">

```bash
sudo apt install ./gommage_1.2.0_amd64.deb
```

</div>

سپس **Gommage** را از منوی برنامه‌ها باز کنید یا فرمان `gommage` را اجرا کنید. برای حذف: `sudo apt remove gommage`.

**توزیع‌های دیگر یا اجرا از کد منبع:**

<div dir="ltr">

```bash
sudo apt install python3-venv python3-gi gir1.2-webkit2-4.1
sh run.sh
```

</div>

- اگر `tor` و `lyrebird` (یا `obfs4proxy`) نصب باشند، برنامه از همان‌ها استفاده می‌کند؛ در غیر این صورت، بستۀ Tor لینوکس را دریافت و با هش SHA-256 وارسی می‌کند. پل‌های داخلی Tor فقط در همین بسته وجود دارند؛ با Tor سیستم، از پل‌های خودتان یا فهرست‌های عمومی استفاده کنید. obfs4proxy فقط از obfs4 پشتیبانی می‌کند؛ برای webtunnel باید `lyrebird` را نصب کنید.
- اگر سرویس tor روشن باشد، درگاه 9050 را اشغال کرده است. آن را خاموش کنید (`sudo systemctl disable --now tor`) یا در Settings درگاه SOCKS را تغییر دهید.
- حالت پراکسی، پراکسی سیستم GNOME را تنظیم می‌کند. در میزکارهای دیگر، برنامه‌ها را خودتان روی `127.0.0.1:8118` (HTTP) یا `127.0.0.1:9050` (SOCKS5) تنظیم کنید.
- **حالت کل سیستم، Kill Switch و مسدودسازی IPv6 به دسترسی root نیاز دارند.** هنگام روشن کردن آن‌ها، برنامه گذرواژۀ شما را می‌پرسد (pkexec) و با دسترسی root دوباره باز می‌شود؛ همچنین می‌توانید برنامه را از ابتدا با `sudo -E sh run.sh` اجرا کنید. کلید قطع اضطراری برنامه‌ها با `nftables` و `cgroup v2` (و دکمۀ **▶ Launch Protected** برای اجرای برنامه درون `gommage_jail`) کار می‌کند و با حذف بسته ازطریقِ `apt remove gommage`، قواعد دیوار آتش و سرویس systemd آن نیز به‌طور خودکار پاک می‌شوند.
- در فهرست برنامه‌ها و انتخابگر **App Picker** لینوکس، برنامه‌ها براساسِ مسیر فایل، پوشه یا نام برنامۀ لینوکسی (مثلاً `telegram-desktop` یا `firefox`، همراه با تشخیص برنامه‌های Flatpak و Snap) تطبیق داده می‌شوند، نه نام فایل exe.

### اندروید (گوشی و تلویزیون)

فایل `Gommage.apk` را از انتشار `android-v…` در بخش [Releases](../../releases) دریافت کنید. همین یک فایل هم روی گوشی و هم روی Android TV / Google TV کار می‌کند و ظاهر آن همانند نسخۀ دسکتاپ است. روی تلویزیون، همۀ امکانات با کنترل از راه دور در دسترس است: دکمۀ OK روی کلید، اتصال را برقرار می‌کند و با دکمۀ بالا به پرچم‌ها می‌رسید که با دکمه‌های چپ و راست، کشور خروجی را تغییر می‌دهند.

ترافیک کل دستگاه، حتی یوتیوب و برنامه‌های پخش فیلم روی تلویزیون، از Tor عبور می‌کند. DNS نیز از Tor عبور می‌کند و IPv6 مسدود می‌شود تا نشتی رخ ندهد. ترتیب آزمودن پل‌ها همانند نسخۀ دسکتاپ است: ابتدا پل‌های خودتان و پل‌هایی که در اتصال قبلی کار کرده‌اند، سپس فهرست‌های عمومی (که آزموده می‌شوند و ۱۵ پل سریع‌تر انتخاب می‌شوند)، سپس پل‌های obfs4 داخلی Tor و در پایان Snowflake. انتخاب کشور خروجی و New identity نیز در دسترس است.

- **گوشی:** فایل را باز و نصب کنید. در صورت درخواست، اجازۀ نصب از منبع ناشناس را بدهید.
- **تلویزیون:** فایل را با حافظۀ USB (یا برنامه‌ای مانند *Send Files to TV*) به تلویزیون منتقل کنید. در تنظیمات (Device Preferences ← Security & restrictions)، اجازۀ نصب از منبع ناشناس را برای برنامۀ مدیریت فایل بدهید، سپس فایل را باز و نصب کنید.

در نخستین اتصال، اندروید برای VPN اجازه می‌خواهد. اندروید ۱۰ یا جدیدتر توصیه می‌شود. برنامه از اندروید ۷ به بعد نصب می‌شود، اما کتابخانۀ تونل برای اندروید ۱۰ ساخته شده است. کد منبع و روش ساخت آن در پوشۀ [android/](android/README.md) آمده است.

### دربارۀ پل‌های عمومی

هر کسی می‌تواند پل راه‌اندازی کند یا آن را در فهرست عمومی قرار دهد. یک پل مخرب فقط می‌تواند ببیند که **IP شما از Tor استفاده می‌کند**؛ نمی‌تواند ببیند چه می‌کنید، زیرا ترافیک سه لایه رمزگذاری می‌شود و پل فقط نخستین گره است. برای دور زدن فیلترینگ، این موضوع مشکلی ایجاد نمی‌کند. اما اگر شناخته شدن به‌عنوان کاربر Tor برای شما خطرناک است، گزینۀ **Settings ← Bridges ← Use public bridge lists** را خاموش کنید و از پل خصوصی یک منبع مطمئن استفاده کنید.

### حمایت

این برنامه رایگان است و در وقت آزاد ساخته شده است. اگر برایتان مفید بوده است، می‌توانید ازطریقِ نشانی‌های بالا یا صفحۀ **Support** درون برنامه از آن حمایت کنید. 💛

</div>
