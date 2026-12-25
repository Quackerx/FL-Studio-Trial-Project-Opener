# Adding a build

FL Studio updates move the patch site. When the guard aborts on a new build, this
re-derives it.

You need x64dbg, a text editor, and patience. If the structure doesn't match what's below, just stop.

## 0. What you're looking for

Inside `FLEngine_x64.dll`, a small helper decides whether the FLP's licence flag is
set. It looks like this:

```asm
test rdx, rdx
jne  short <epilogue>        ; taken when the file is licensed
mov  dword [rax+0x4868], 1   ; err = 1  (fall-through = trial)
```

Its caller reads the flag and calls it:

```asm
mov  rdx, [rax+0x10002C]     ; 1 = licensed file, 0 = trial-saved
call <helper>
cmp  dword [rax+0x4868], 1   ; err == 1 -> error path, else licensed path
```

`err = 1` eventually produces a status-10 bail in the containing validation function,
which is what opens the shop instead of loading.

The patch is one byte: the `jne` (`75 xx`) becomes `jmp` (`EB xx`), same displacement.
That skips the `err = 1` store and lands on the helper's epilogue.

## 1. Record the build

```powershell
Get-FileHash "C:\Program Files\Image-Line\FL Studio 2026\FLEngine_x64.dll" -Algorithm SHA256
```

Note the version string from the DLL properties as well. Both go in the table.

## 2. Anchor on the store, not the branch

`test rdx,rdx / jne` is everywhere (161 hits in 26.2.3). The store is not:

```
C7 80 68 48 00 00 01 00 00 00
```

Search that. Expect **one** hit. If you get zero, try the `C7 85` form
(`C7 85 68 48 00 00 01 00 00 00`). If you still get zero, the frame offsets moved

## 3. Cross-reference up to the caller

From the store, find the helper's start (it's short, ~0x58 bytes; the store sits near
its end). Then find every call to that helper and pick the one preceded by:

```asm
mov  rdx, [reg+0x10002C]
```

There should be exactly one.

## 4. Confirm before you trust it

- The branch immediately before the store is `test rdx,rdx` / `jne`.
- The `jne`'s displacement lands on the helper's epilogue (`mov rsp,rbp; pop rbp; ret`).
- The caller checks `[reg+0x4868] == 1` after the call.
- Status-10 stores (`mov dword [reg], 0xA`) exist in the same caller.

All four or stop.

## 5. Convert RVA to file offset

`launch.py` uses RVAs because it patches in memory. `apply.py` needs a file offset:

```
file offset = RVA - section VirtualAddress + section RawOffset
```

Get both from the section header. The delta is small but not zero.

## 6. If the frame offsets moved

`+0x4868` and `+0x10002C` were stable across 26.2.2 and 26.2.3. If they change, search
for the *shape* instead: a `mov dword [reg+disp], 1` where `disp` is small, followed
within ~0x20 bytes by a `jne` to the epilogue, and called from a function containing a
`mov reg, [reg+disp]` with a `0x10xxxx` displacement. Slower, but it doesn't depend on
the constants.

## 7. Test

Add the row to `BUILD_TABLE` in `launch.py`:

```python
"<sha256>": Build(rva=0x..., expect=b"\x75\x27", note="FL Studio 26.x.y.z"),
```

The guard is fail-safe. A wrong RVA or byte pair aborts and FL opens unpatched

Test against a copy so you don't need to touch your install:

```powershell
$env:FL_ENGINE_PATH = "C:\work\builds\new\FLEngine_x64.dll"
python launch.py "<a trial-saved project>"
```

You want `PATCH CONFIRMED BEFORE FL RELEASE` and a project that renders with channels,
playlist and mixer populated.

## 8. Submit

You can submit it on my discord (if you want ofc) or open an issue.
The more patches we get for more versions, the better.
