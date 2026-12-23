# DOS-EE-4Player-Dialogue-Listen-Fix
**English** | [Русский](README.ru.md)

# Divinity: Original Sin Enhanced Edition — Co-op & 4-Player Dialogue Listen Fix

A lightweight runtime patch (`winmm.dll` proxy) for **Divinity: Original Sin Enhanced Edition** (`v2.0.119.430`) that fixes two vanilla engine bugs affecting co-op and 4-player sessions:

1. **Companions cannot listen to dialogues:** 3rd and 4th players playing as companions (Madora, Jahan, Bairdotr, Wolgraff) or henchmen cannot click to listen to another player's dialogue, and the *Listen* option is missing from the context menu.
2. **Broken UI / missing text for 2nd+ listeners:** When more than one player listens to the same dialogue, additional listeners fail to receive the dialogue history and current dialogue node (showing an empty/red dialogue box).

> **Prerequisite (3–4 Player Co-op):** This mod does **not** unlock 3–4 player slots on its own — it is a companion fix meant to be installed **after** setting up 4-player co-op. Follow the [Divinity Original Sin Enhanced Edition - 4 Player Mod](https://steamcommunity.com/sharedfiles/filedetails/?id=548760493) Steam guide first, then add `winmm.dll` from this repository to your `Shipping` folder.

---

## Compatibility

* **Game version:** Divinity: Original Sin Enhanced Edition `v2.0.119.430` (tested on Steam; uses masked signatures for GOG compatibility).
* **Runtime patch:** Patches 13 bytes in memory at startup via `winmm.dll` and leaves `EoCApp.exe` untouched on disk.
* **Save games:** Safe to install or uninstall at any time — does not modify save files or game `.pak` archives.

## Installation

### Windows (Steam / GOG)
1. Download `DOS-EE-Dialogue-Listen-Fix.zip` from the [Releases](https://github.com/ChopX4/DOS-EE-4Player-Dialogue-Listen-Fix/releases/tag/v1.0.0) page.
2. Extract `winmm.dll` into the game's `Shipping` folder next to `EoCApp.exe`, for example:
   ```text
   ...\SteamLibrary\steamapps\common\Divinity Original Sin Enhanced Edition\Shipping\winmm.dll
   ```
3. Launch the game normally.

### Steam Deck / Linux (Proton)
1. Extract `winmm.dll` into the `Shipping` folder next to `EoCApp.exe`.
2. In Steam, open **Properties → General → Launch Options** and set:
   ```text
   WINEDLLOVERRIDES="winmm=n,b" %command%
   ```

### Who needs it in Co-op?
* **Host** needs the mod for the server-side multi-listener fix.
* **3rd and 4th players (controlling companions)** need the mod for the client-side *Listen* cursor and context menu.
* **Recommended:** Have **every player** install `winmm.dll` so everything works regardless of who hosts or which character anyone controls.

## Verification

After launching the game once, a log file `dos_listen_fix.log` is created in the `Shipping` folder. A working installation looks like this:

```text
DOS:EE Co-op Dialogue Listen Fix v1.0.0 (winmm.dll proxy)
[OK] [Server] Multi-listener dialog sync (history & current node) (RVA +0xc16a37)
[OK] [Client] Companion context-menu Listen action (RVA +0xa15434)
[OK] [Client] Companion hover/LMB Listen cursor (RVA +0xa68a97)
```

To uninstall, simply delete `winmm.dll` (and `dos_listen_fix.log`) from the `Shipping` folder.

---

## Technical Details

The proxy scans executable sections of `EoCApp.exe` using masked byte patterns and applies 3 runtime patches (13 bytes total):

| Scope | Function (Steam v2.0.119.430) | Patch | Effect |
| :--- | :--- | :--- | :--- |
| Server | `FUN_140c16400` (`+0xc16a37`) | `75` (`JNZ`) → `72` (`JB`) | Sends dialogue history/current node when listener count `>= 1` instead of strictly `== 1` |
| Client | `FUN_140a15180` (`+0xa15434`) | 6× `90` (`NOP`) | Bypasses `HasFlag(0x1000)` (`Avatar`) check for the context-menu *Listen* action |
| Client | `FUN_140a689b0` (`+0xa68a97`) | 6× `90` (`NOP`) | Bypasses `HasFlag(0x1000)` (`Avatar`) check for the hover/LMB *Listen* cursor |

Exports for `winmm.dll` are generated automatically from `System32\winmm.dll` at build time by `gen_proxy.py` and forwarded lazily outside `DllMain` via `InitOnceExecuteOnce`.

## Building from Source

Requires **MSVC x64 Build Tools** (`ml64`, `cl`) and **Python 3** (automatically built via GitHub Actions on `windows-latest`):

```cmd
python gen_proxy.py
ml64 /nologo /c /Foproxy.obj proxy.asm
cl /nologo /O2 /MT /W4 /EHsc /LD dllmain.cpp proxy.obj /Fe:winmm.dll /link /DEF:winmm.def /OPT:REF /OPT:ICF
```
