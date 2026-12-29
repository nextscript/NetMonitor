# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

NetMonitor is a native Windows desktop app (C++20, Qt 6 Widgets): per-process connection view, firewall, proxy routing, adapter settings, line monitoring, diagnostics and bandwidth control. Source UI texts, comments and script output are German; translations live in `lang/`. By the user's decision there is no web GUI and no 3D globe.

## Commands

Run from the project root. Toolchain paths (Qt 6.10.3 in `C:\Qt`, VS 2022 BuildTools, NSIS) are hard-coded in the scripts; `build.bat` accepts `QT_DIR` and `VCVARS`, `package.bat` also `VCREDIST`, and `QT_DIR` takes effect only while `build/build.ninja` does not exist yet.

```bash
nice -n 19 cmd //c ".\\build.bat"                      # default targets (app + tests), 4 jobs
nice -n 19 cmd //c ".\\build.bat tests NetMonitorDev"  # specific targets
bash check.sh                                          # build tests, run all groups in parallel at low priority
bash check.sh all NetMonitorDev                        # also build the apps
```

Output: `build.log` for the build, `build/t<group>.txt` per test group.

Single test (Qt DLLs must be on PATH; the test function name is the argument):

```bash
export PATH="/c/Qt/6.10.3/msvc2022_64/bin:$PATH"
nice -n 19 build/tests.exe shaperQueues -o build/one.txt,txt; cat build/one.txt
```

Screenshots of all pages: `SHOT="C:/some/dir/s" bash check.sh all NetMonitorDev` writes `s0.png`, `s1.png`, … (about 40 s). `python shots.py <prefix> 13 17` stacks pairs into one image. The page order is defined at the end of `src/main.cpp`. These runs leave settings in `%APPDATA%\NetMonitorDev`. The line, stability, bandwidth, speed test, DNS test and WLAN pages show sample data from the `demo()` functions; the network, adapter, firewall and route pages show the user's real programs, addresses and paths.

The installer runs `setup/npcap.ps1`, which downloads the current Npcap, checks its signature and starts its installer visibly (the free licence allows neither bundling nor silent installation). `-Look` only reports versions, `-Dry` downloads without starting.

Releases: `.github/workflows/release.yml` builds, runs the tests that need no real network, and publishes a GitHub release when a tag `v<version>` is pushed. The tag must match `VERSION` in `setup/setup.nsi`.

Packaging: `package.bat` → `dist\NetMonitor\`; `setup.bat` → package plus `dist\NetMonitor-Setup.exe`. The installer can be tried without admin rights by calling makensis with `/DTEST /DOUT=<exe> /DLIST=<absolute path of build\files.nsh>`.

`docs/SHOWCASE.<lang>.md` (13 languages) are the user-facing description (features, system requirements), each with its own pictures in `docs/img/<lang>/`. They are generated: edit `docs/src/<lang>.txt` (one text per line, filled in order into the `§` marks of `template.md`), then run `python docs/src/make.py docs [folder with new pictures]`, which also writes `README.md` (the English version); it refuses if a language has a different number of lines. Take the pictures with `build/NetMonitorDev.exe --showcase <folder>/<lang> --lang <lang>` (about 18 s each, hidden windows, up to 4 at once). This mode never starts the real engine: `Engine::demo` invents the traffic, using well-known program names and public servers, so no private data gets in. The user wants real program names and icons there, no "example 1".

### Tests that do not run by default

- `firewall` skips its main part without admin rights.
- `speedReal` needs `NM_SPEED`; it transfers a lot of real data.
- `dnsTestReal` needs `NM_DNSTEST`; it asks dnscheck.tools and ipify.org.
- `driverReal` and `driverFull` need admin rights and `NM_DRIVER`; they throttle the whole PC's internet traffic for a few seconds. `driver-test.cmd` runs them (choose with `NM_TESTS`, results in `build/driver.txt`, finished when `build/driver.done` exists). The driver stays loaded afterwards (`sc stop WinDivert`).

A new test function in `tests/tests.cpp` must also be added to a group in `check.sh`, otherwise it never runs there. New source files must be listed in `CMakeLists.txt` (`core` for logic, `APP` for UI).

## Architecture

**Targets.** `core` is a static library with everything except UI (no Gui/Widgets), and `tests` links only that. `NetMonitor` (manifest `requireAdministrator`) and `NetMonitorDev` (`NM_DEV`, no elevation, `--shot`, separate application name and therefore separate settings) are built from the same UI sources. Without admin rights the firewall and driver report an error and the rest works.

**Engine is the hub.** The UI talks only to `Engine` (`src/engine.*`), which owns `Config`, `FlowTable`, `Capture`, `Firewall`, `Router`, `History`, the pingers and the bandwidth driver, and reports through signals (`updated` once per second, `packets`, `message`, …). Data flow:

1. `Capture` (Npcap, own thread) parses packets with `packet.*` and queues them; the engine drains them into `FlowTable`.
2. `poll()` reads the Windows connection tables (`winsys::connections()`), which attribute flows to processes. The same rows feed the port → program map of the bandwidth control.
3. `tick()` computes rates, writes history and emits `updated`.

**Firewall** (`firewall.*`) uses a *dynamic* WFP session, so Windows removes all filters when the process ends or crashes. With `ask` on, programs without permission are blocked; the drop event triggers the prompt (`permissionWanted`).

**Router** (`router.*`) is a local HTTP/SOCKS5 proxy on 127.0.0.1:8766 plus a PAC file set as the Windows proxy. It identifies the calling program by its client port and registers itself with `FlowTable::setOwner`, so tunnelled connections are shown under the real program. The previous Windows proxy is kept in `Config::savedProxy`.

**Bandwidth control** (`shaper.*`) has three layers: `shape::Queue` (one per direction: weighted fairness between programs, FQ-CoDel inside, limits and guarantees) and `RateControl` (lowers the rate when latency rises under load, and goes back up when throttling did not lower the latency; delays above 40 ms are never tolerated this way) are pure logic with the time passed in, so they are tested by simulation. `shape::Driver` connects them to WinDivert with a receive and a send thread. Only internet addresses pass the filter; the home network is never touched. The DLL is loaded at runtime from `windivert/` beside the exe, falling back to `third_party/windivert` in development.

**Line and diagnostics.** `line.*` holds ping statistics, MTU search and the Bufferbloat/speed test (`BloatTest`; connections are spread over several servers and move on when one refuses, because Cloudflare answers large downloads with 429 after a few tests and Hetzner allows two connections per site); `diag.*` traceroute, DNS, WLAN and outage detection. `History` stores internet traffic only, in SQLite.

**Stability test** (`stability.*`): `stab::Session` is pure logic (metrics, outage detection, export), `stab::Prober` sends ICMP and HTTPS on its own thread, `Stability` controls the run. Its load test uses `BloatTest` with `ownPing` off, and only one load test may run at a time (`LinePage`).

**DNS test** (`dnstest.*`): `dnst::` holds configuration, parser, evaluation and masked export; `DnsTest` runs the queries through the Windows resolver (`DnsQueryEx`). `ask`, `local` and `fetch` are replaceable for tests. A timeout never counts as DNSSEC success, and nothing is sent in local mode or when opening the tab.

**Adapter and TCP settings** are read and applied by the PowerShell scripts in `res/` (embedded through `app.qrc`, UTF-8 with BOM), run by `netcfg::run`. `netcfg::diff(from, to)` produces the steps, and swapping the arguments produces the undo. `validate` complains only about values that changed, because drivers may already hold odd ones.

**Languages** (`lang.*`). The German `tr()` texts are the keys; `lang/<id>.json` holds one pack per language, copied beside the exe by `package.bat`. Users can add their own packs (`lang/README.txt`). Missing texts fall back to English, then German. The language is applied at startup, so changing it needs a restart (`MainWindow::restart`). After adding or changing a visible text run `python langcheck.py` (it lists missing, obsolete and mismatched texts; `--write` adds empty entries) and translate it in all 12 packs. In code outside QObject classes use `QObject::tr`. `NetMonitorDev --lang <id>` overrides the setting, also together with `--shot`; run only one instance at a time. Translations are longer than German, so avoid fixed widths; `MainWindow::fitTexts` widens table columns.

**Settings** live in `%APPDATA%\<application name>\config.json`, with `history.db` beside it. Program paths are compared through `Config::key` (lower case).

## UI conventions

- Animated views on the line and diagnostics pages derive from `AnimView` (`linepage.h`) and implement `step(dt)`; `netview`, `adapterview` and `widget` run their own animation. In all of them `m_calm` is set when Windows animations are switched off; then nothing may move.
- Anything that looks like traffic must follow measured values. Where nothing is measured, use a separate animation that cannot be mistaken for traffic. The user asked for both.
- The glass widget (`widget.*`) must always stay behind all other app windows.
- `LinePage` and `DiagPage` address their tabs by index. In `LinePage`, "Bandbreite" is index 4 although it is shown second, and "Stabilitätstest" is index 5 although it follows "Bufferbloat-Test". In `DiagPage`, "DNS-Test" is index 6 although it follows "DNS".

## Pitfalls

- Many lines hold several statements, so a `//` comment inserted mid-line silently disables the rest.
- `near` and `far` are Windows macros.
- Non-const `QJsonObject::operator[]` inserts null for missing keys; read with `value()`.
