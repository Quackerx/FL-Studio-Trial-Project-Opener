# FL-Studio-Trial-Project-Opener

DISCORD: https://discord.gg/tchc7vfqUH

FL Studio in trial mode saves your project and then refuses to reopen it (trial). This launcher fixes that.

It spawns FL Studio under Frida and flips one byte in FLEngine_x64.dll in memory,
before FL runs its own check. Projects saved in trial mode open normally. Such as channels, playlist, mixer, audio and all.

Your installed files are never modified. A SHA-256 guard aborts the patch and lets FL open unpatched if the build isn't recognised.

This is not a licence bypass. It doesn't unlock FL Studio. It only makes trial-saved projects openable.

## Requirements

- FL Studio 2026, 64-bit
- Python 3.10+
- `pip install frida`

The `.py` and `.js` files must stay in the same folder.

## Usage

```bat
python launch.py "C:\path\to\project.flp"
```

Or with no arguments to start FL normally with the patch active.

Launch FL through this every time. If you open FL normally, the patch isn't applied
and trial projects won't load.

## Supported builds

The guard keys on the SHA-256 of FLEngine_x64.dll. Currently supported:

| FL Studio version | Engine SHA-256 (first 16) |
| --- | --- |
| 26.2.2.5885 | `33A88CE6E6E2ABD8` |
| 26.2.3.5893 | `A770843747185088` |

**A FL Studio update will break this until the new build is added.** That's by design. The guard refuses rather than writing a byte into the wrong place.
(New build may not be added, I may be too lazy ;) )

## When it aborts

You'll see `!!! PATCH ABORTED` and FL will open unpatched. That means your engine
build isn't in the table. The launcher still works, it just doesn't patch.

## Files

| File | Purpose |
| --- | --- |
| `launch.py` | Entry point. Hashes the engine, looks up the build, spawns FL under Frida, verifies the patch from outside the process, releases FL's load gate. |
| `hook_forcebranch.js` | The Frida agent. Hooks `LoadLibraryW`/`LoadLibraryExW`, patches the engine the moment it maps, holds FL at the gate until the launcher confirms. |
| `apply.py` | Optional. Patches a *copy* of `FLEngine_x64.dll` on disk. Needs `pefile`. |

## Why not just patch the DLL on disk?

You can, and `apply.py` will do it but FL verifies its own binaries at startup, so a
patched DLL on disk makes it show "The validity of the program could not be verified."
The in-memory route avoids that entirely because the file on disk stays original.

`apply.py` is still useful for analysis or if you want a patched copy to diff against.

## Caveats

- 32-bit `FL.exe` is not patched. Projects needing it stay blocked.
- The title bar and project label still say `(Trial)`. That's just cosmetic.
- Only 64-bit FL Studio 2026 is targeted. Other versions will/should abort.
- Unofficial. FL Studio is a trademark of Image-Line. Their EULA prohibits reverse engineering. In the EU the statutory decompilation right (Software Directive2009/24/EC, Art. 6) is why this is basically fine.

## Logs

`launch.log` is written next to the scripts and appended every run. Include it if you
open an issue. It records the guard verdict, the build hash, and the patch bytes

### See `ADDING-A-BUILD.md` if you want to find a correct patch for your FL studio version
