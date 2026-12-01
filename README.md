# SmartDiff for IDA Pro

High-speed C++23 cascade binary differ, automatic DLL/binary update & threshold symbol/type migrator, Hex-Rays microcode deobfuscator, VMPLift CFG bridge, and instant hybrid semantic + RTTI/Schema/offset search for IDA Pro 9.4–9.5+.

## Overview

When reverse-engineering binaries that receive frequent updates, re-migrating function names, prototypes, local types, comments, and structure offsets across builds is slow and error-prone. **SmartDiff** solves this natively in C++23 with an embedded SQLite3 (WAL + FTS5) `.sdiff` snapshot store, a 5-stage parallel cascade matcher, and instant hybrid search directly inside IDA Pro.

## Key Features

- **5-Stage Parallel C++23 Cascade Matcher (`CascadeMatcher`):**
  - Exact relocation-masked PIC hash matching, unique string-reference anchors, RTTI/vtable slot anchors, structural mutated-function normalized hashes, 2-hop Weisfeiler–Lehman CFG hashes, and SDR/PTN semantic similarity scoring.
  - Diffs **5,000 functions in ~68 ms** in host benchmarks.
- **Threshold-Based Symbol & Type Migrator (`Migrator`):**
  - Automatically migrates types, function names, prototypes, comments, local variables, globals, and bookmarks above configurable confidence thresholds (`auto_apply_threshold >= 0.90`, `review_threshold >= 0.70`), with an interactive review chooser for borderline matches and full IDA Undo (`Ctrl+Z`) support.
- **Automatic Binary Update Interceptor (`UpdateInterceptor`):**
  - Detects when an underlying binary on disk has changed relative to an existing `.i64`, safely archives the previous `.i64` with timestamped backups, exports a donor `.sdiff` snapshot, and triggers automatic symbol/type migration after auto-analysis completes.
- **Instant Hybrid Semantic + Schema + Offset Search (`SearchEngine`):**
  - SQLite FTS5 full-text + structured query syntax supporting semantic/idiom search, RTTI/Schema class lookup (`schema:ClassName`, `rtti:ClassName`, `field:memberName`), and immediate offset queries (`offset:+0x148`).
- **Hex-Rays Microcode Deobfuscator (`MicrocodeDeobfManager`):**
  - Optional Hex-Rays microcode optimization hook targeting identity/self-cancellation obfuscation patterns across IDA 9.3–9.5+ ABI bridges.
- **VMPLift CFG Bridge (`VmpBridge`):**
  - Imports recovered CFG blocks/edges and pseudo-C summaries from external devirtualizer `devirt.json` reports into IDA comments, bookmarks, custom viewers, and Hex-Rays pseudocode output.
- **Optional On-Demand LLM Advisor (`LlmAdvisor`):**
  - Disabled by default; optionally invoked manually from the Review UI to assist on ambiguous borderline matches via any OpenAI-compatible chat completions endpoint.
- **Headless CLI (`smartdiff_cli`):**
  - Standalone `idalib`-backed CLI utility for exporting `.i64` databases to `.sdiff` snapshots outside the GUI.

## Installation

### Via Hex-Rays Plugin Manager (`hcli`)

```bash
hcli plugin install smartdiff
```

Or directly from a release archive:

```bash
hcli plugin install https://github.com/ccsimplyspolit/ida-smartdiff/releases/latest/download/smartdiff-1.0.1-windows-x86_64.zip
```

### Manual Installation (Windows x64, IDA Pro 9.4–9.5+)

1. Download `smartdiff-1.0.1-windows-x86_64.zip` from [GitHub Releases](https://github.com/ccsimplyspolit/ida-smartdiff/releases).
2. Extract `smartdiff.dll`, `smartdiff_cli.exe`, and `ida-plugin.json` into your IDA user plugins directory:
   - `%APPDATA%\Hex-Rays\IDA Pro\plugins\SmartDiff\` (or `$IDAUSR/plugins/SmartDiff/`).
3. Restart IDA Pro. You should see `[SmartDiff 1.0] Initialized` in the Output window.

## Usage & Shortcuts

All actions are available under the **SmartDiff** context menu (Disassembly & Pseudocode views), **File → Open**, **Search**, and **Edit → Plugins**:

| Action | Shortcut | Description |
| :--- | :--- | :--- |
| Hybrid Search (Semantic + Schema + Offset) | `Ctrl+Shift+F` | Search functions, idioms, RTTI/Schema types, or `+0xOffset` |
| Smart Open / Update Binary | `Ctrl+Shift+U` | Open an updated binary, archive old `.i64`, and migrate symbols |
| Find Similar Functions (SDR + PTN) | `Ctrl+Shift+S` | Find structurally/semantically similar functions in the current DB |
| Diff & Migrate from Donor (`.i64` / `.sdiff`) | `Ctrl+Alt+D` | Run 5-stage cascade diff and threshold migration against a donor DB |
| Run VMPLift CFG Lift on Current Function | `Ctrl+Shift+V` | Invoke configured external devirtualizer and import CFG report |
| Default Plugin Trigger | `Alt+Shift+D` | Open Hybrid Search & Updater |

Configuration is stored in `smartdiff_config.json` inside your IDA user plugins folder and can be edited via **Edit → Plugins → SmartDiff: Threshold & Profile Settings**.

## Building from Source

### Host Unit & Benchmark Tests (Zero IDA SDK Dependency)

```bash
cmake -B build/host-tests -DSMARTDIFF_BUILD_TESTS=ON -DSMARTDIFF_BUILD_IDA=OFF
cmake --build build/host-tests --config Release
ctest --test-dir build/host-tests -C Release --output-on-failure
```

### Native IDA 9.5 Plugin & `idalib` CLI (Windows x64, Visual Studio 2022)

```bash
cmake -B build/ida95-win64 -G "Visual Studio 17 2022" -A x64 ^
  -DSMARTDIFF_BUILD_TESTS=ON ^
  -DSMARTDIFF_BUILD_IDA=ON ^
  -DSMARTDIFF_IDASDK_TAG=v9.5.0-release ^
  -DIDAX_VALIDATE_SDK95=ON
cmake --build build/ida95-win64 --config Release
```

If `IDASDK` is not set in the environment, CMake fetches [HexRaysSA/ida-sdk](https://github.com/HexRaysSA/ida-sdk) (`v9.5.0-release`) and the [19h/idax](https://github.com/19h/idax) C++23 wrapper automatically.

## Credits & Third-Party Components

- **Author:** Serhii Shunko ([github.com/ccsimplyspolit](https://github.com/ccsimplyspolit) · [ccsimplyspolit.github.io](https://ccsimplyspolit.github.io))
- **IDA SDK:** [HexRaysSA/ida-sdk](https://github.com/HexRaysSA/ida-sdk)
- **C++23 IDA Wrapper:** [19h/idax](https://github.com/19h/idax)
- **Embedded Database Engine:** SQLite3 (public domain amalgamation, FTS5 + WAL + JSON1)

## License

Released under the [MIT License](LICENSE).
