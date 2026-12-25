#!/usr/bin/env python3
import ctypes
import ctypes.wintypes as wt
import datetime
import hashlib
import json
import os
import sys
import threading

import frida

EXE = os.environ.get("FL_STUDIO_EXE", r"C:\Program Files\Image-Line\FL Studio 2026\FL64.exe")
ENGINE_PATH = os.environ.get("FL_ENGINE_PATH") or os.path.join(os.path.dirname(EXE), "FLEngine_x64.dll")
HERE = os.path.dirname(os.path.abspath(__file__))
HOOK = os.path.join(HERE, "hook_forcebranch.js")
LOGFILE = os.path.join(HERE, "launch.log")

BUILD_TABLE = { "33A88CE6E6E2ABD8F0229CBED45FAC2CA5322117C82FC37424BDACB2FBCF846A": (
        0xAFDDDA,
        bytes([0x75, 0x27]),
        "FL Studio 26.2.2.5885",
    ), "A7708437471850888B86BEE3F6A4261640D6A477B61B62C6BD1E1B597976704A": (
        0xB0369A,
        bytes([0x75, 0x27]),
        "FL Studio 26.2.3.5893",
    ),
}

PROJECT_PROBES_BY_SHA256 = {
    "33A88CE6E6E2ABD8F0229CBED45FAC2CA5322117C82FC37424BDACB2FBCF846A": {
        "openLeaveRva": 0xB0F7E0,
        "dc0300Rva": 0xDC0300,
    },
}

PROCESS_VM_READ = 0x0010
PROCESS_VM_WRITE = 0x0020
PROCESS_VM_OPERATION = 0x0008

kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
kernel32.OpenProcess.argtypes = [wt.DWORD, wt.BOOL, wt.DWORD]
kernel32.OpenProcess.restype = wt.HANDLE
kernel32.ReadProcessMemory.argtypes = [wt.HANDLE, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t, ctypes.POINTER(ctypes.c_size_t)]
kernel32.ReadProcessMemory.restype = wt.BOOL
kernel32.WriteProcessMemory.argtypes = [wt.HANDLE, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t, ctypes.POINTER(ctypes.c_size_t)]
kernel32.WriteProcessMemory.restype = wt.BOOL
kernel32.CloseHandle.argtypes = [wt.HANDLE]
kernel32.CloseHandle.restype = wt.BOOL


def log(msg):
    line = f"{datetime.datetime.now().isoformat(timespec='seconds')} {msg}"
    try:
        print(line, flush=True)
    except Exception:
        pass
    try:
        with open(LOGFILE, "a", encoding="utf-8") as f:
            f.write(line + "\n")
    except Exception:
        pass


def describe_args(args):
    return " ".join(json.dumps(a) for a in args)


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest().upper()


def read_remote(handle, addr, n):
    buf = ctypes.create_string_buffer(n)
    got = ctypes.c_size_t(0)
    ok = kernel32.ReadProcessMemory(handle, ctypes.c_void_p(addr), buf, n, ctypes.byref(got))
    if not ok or got.value != n:
        raise OSError(f"ReadProcessMemory failed at {addr:#x} (err={ctypes.get_last_error()}, got={got.value})")
    return buf.raw


def write_remote_u32(handle, addr, value):
    data = int(value).to_bytes(4, "little", signed=False)
    wrote = ctypes.c_size_t(0)
    ok = kernel32.WriteProcessMemory(handle, ctypes.c_void_p(addr), data, len(data), ctypes.byref(wrote))
    if not ok or wrote.value != len(data):
        raise OSError(f"WriteProcessMemory failed at {addr:#x} (err={ctypes.get_last_error()}, wrote={wrote.value})")


def resolve_build(engine_sha256):
    entry = BUILD_TABLE.get(engine_sha256)
    if entry is None:
        return None
    rva, expected_bytes, note = entry
    return {"rva": rva, "expected_bytes": expected_bytes, "note": note}


def parse_expected_bytes(default_bytes):
    raw = os.environ.get("FL_EXPECTED_PATCH_BYTES")
    if raw is None:
        return bytes(default_bytes), None
    raw = raw.strip()
    cleaned = raw.replace("0x", "").replace(" ", "").replace(":", "").replace("-", "")
    try:
        value = bytes.fromhex(cleaned)
    except ValueError:
        return None, raw
    return value, raw


def main():
    args = sys.argv[1:]
    if not os.path.isfile(EXE):
        log(f"ERROR: FL64.exe not found: {EXE}")
        return 2
    if not os.path.isfile(HOOK):
        log(f"ERROR: hook script not found: {HOOK}")
        return 2
    if not os.path.isfile(ENGINE_PATH):
        log(f"ERROR: FLEngine_x64.dll not found: {ENGINE_PATH}")
        return 2

    actual_sha = sha256_file(ENGINE_PATH)
    resolved = resolve_build(actual_sha)
    build_known = resolved is not None
    if build_known:
        patch_rva = resolved["rva"]
        table_expected_bytes = resolved["expected_bytes"]
        build_note = resolved["note"]
        probes = PROJECT_PROBES_BY_SHA256.get(actual_sha, {})
    else:
        patch_rva = None
        table_expected_bytes = b""
        build_note = None
        probes = {}

    expected_sha = os.environ.get("FL_EXPECTED_ENGINE_SHA256", "").strip().upper()
    if not expected_sha:
        expected_sha = actual_sha if build_known else ("0" * 64)
    hash_ok = build_known and actual_sha == expected_sha
    expected_bytes, raw_expected_bytes = parse_expected_bytes(table_expected_bytes)
    bytes_config_ok = expected_bytes is not None and len(expected_bytes) == 2
    if not bytes_config_ok:
        # Configure a deliberately impossible pair so the hook's byte guard fails.
        expected_bytes = bytes([0x00, 0x00])

    rva_text = f"0x{patch_rva:X}" if patch_rva is not None else None
    log(f"BUILD TABLE: entries={len(BUILD_TABLE)} resolved={build_known} rva={rva_text} note={build_note!r}")
    log(
        f"GUARD CONFIG: engine={ENGINE_PATH} actualSha256={actual_sha} "
        f"expectedSha256={expected_sha} hashOk={hash_ok} buildKnown={build_known} rva={rva_text} "
        f"expectedBytes={expected_bytes.hex()} rawExpected={raw_expected_bytes!r} bytesConfigOk={bytes_config_ok}"
    )

    try:
        script_text = open(HOOK, "r", encoding="utf-8").read()
    except Exception as e:
        log(f"ERROR: cannot read hook script: {e}")
        return 2

    log(f"launching {EXE} args=[{describe_args(args)}] via frida spawn")
    try:
        pid = frida.spawn([EXE] + args, cwd=os.path.dirname(EXE))
    except Exception as e:
        log(f"ERROR: frida.spawn failed: {e}")
        return 1
    log(f"spawned pid={pid} (suspended)")

    session = None
    script = None
    proc = None
    try:
        proc = kernel32.OpenProcess(PROCESS_VM_READ | PROCESS_VM_WRITE | PROCESS_VM_OPERATION, False, pid)
        if not proc:
            log(f"ERROR: OpenProcess failed (err={ctypes.get_last_error()})")
            try:
                frida.kill(pid)
            except Exception:
                pass
            return 1

        session = frida.attach(pid)
        script = session.create_script(script_text)
        gate_state = {"verified": False, "released": False, "addr": None, "aborted": False, "abort_reasons": None}
        gate_lock = threading.Lock()

        def handle_patch_message(payload):
            base = int(payload["moduleBase"], 16)
            rva = payload.get("rva")
            if isinstance(rva, str):
                rva = int(rva, 16)
            else:
                rva = int(rva)
            patched_expected = bytes(payload.get("patchedBytes") or [0xEB, 0x27])
            addr = base + rva
            gate_addr = int(payload["gate"], 16)
            actual = read_remote(proc, addr, 2)
            gate_state["addr"] = gate_addr
            log(
                f"EXTERNAL VERIFY: pid={pid} base={payload['moduleBase']} rva=0x{rva:X} addr={addr:#x} "
                f"bytes={actual.hex()} expected={patched_expected.hex()} match={actual == patched_expected}"
            )
            if actual != patched_expected:
                log(f"ERROR: external verification failed; killing pid={pid} without releasing loader gate")
                try:
                    frida.kill(pid)
                except Exception:
                    pass
                return
            with gate_lock:
                if gate_state["verified"]:
                    return
                gate_state["verified"] = True
                log(
                    f"PATCH CONFIRMED BEFORE FL RELEASE: pid={pid} RVA=0x{rva:X} "
                    f"bytes={actual.hex()} moduleBase={payload['moduleBase']} "
                    f"loadedVia={payload.get('api')} hooks={payload.get('hooks')} "
                    f"engineSha256={payload.get('actualSha256')} note={payload.get('note')!r}"
                )
                write_remote_u32(proc, gate_addr, 1)
                gate_state["released"] = True
                log(f"GATE RELEASED: wrote 1 at {gate_addr:#x}")

        def handle_guard_failure(payload):
            with gate_lock:
                if gate_state["aborted"]:
                    return
                gate_state["aborted"] = True
                gate_state["abort_reasons"] = payload.get("reasons")
            msg = (
                "PATCH ABORTED: guard rejected the engine; launching FL unpatched. "
                f"reasons={json.dumps(payload.get('reasons'), default=str)} "
                f"buildKnown={payload.get('buildKnown')} rva={payload.get('rva')} "
                f"expectedSha256={payload.get('expectedSha256')} actualSha256={payload.get('actualSha256')} "
                f"expectedBytes={payload.get('expectedBytes')} actualBytes={payload.get('actualBytes')} "
                f"moduleBase={payload.get('moduleBase')} note={payload.get('note')!r}"
            )
            log("!!! " + msg)
            try:
                print("!!! " + msg, file=sys.stderr, flush=True)
            except Exception:
                pass

        def on_message(message, data=None):
            try:
                log("hook: " + json.dumps(message, default=str))
            except Exception as e:
                log(f"hook: <unserializable message: {e}>")
            if isinstance(message, dict) and message.get("type") == "send":
                payload = message.get("payload")
                if isinstance(payload, dict):
                    if payload.get("type") == "patchAtLoad":
                        try:
                            handle_patch_message(payload)
                        except Exception as e:
                            log(f"ERROR: patch verification/gate handling failed: {e}")
                            try:
                                frida.kill(pid)
                            except Exception:
                                pass
                    elif payload.get("type") == "guardFailed":
                        handle_guard_failure(payload)

        script.on("message", on_message)
        try:
            script.load()
        except Exception as e:
            log(f"ERROR: script load failed: {e}")
            try:
                frida.kill(pid)
            except Exception:
                pass
            return 1

        try:
            configured = script.exports.configure_guard({
                "expectedSha256": expected_sha,
                "actualSha256": actual_sha,
                "expectedBytes": list(expected_bytes),
                "rva": patch_rva,
                "buildKnown": build_known,
                "note": build_note,
                "probes": probes,
            })
        except Exception as e:
            log(f"ERROR: configure_guard RPC failed: {e}")
            try:
                frida.kill(pid)
            except Exception:
                pass
            return 1
        log("guard_status: " + json.dumps(configured, default=str))

        try:
            status = script.exports.status()
        except Exception as e:
            log(f"ERROR: status RPC failed: {e}")
            try:
                frida.kill(pid)
            except Exception:
                pass
            return 1
        log("arm_status: " + json.dumps(status, default=str))
        if not isinstance(status, dict) or not status.get("ok") or not status.get("loadHooksInstalled") or not status.get("guardConfigured"):
            log(f"ERROR: launcher hooks/guard not armed; killing pid={pid}")
            try:
                frida.kill(pid)
            except Exception:
                pass
            return 1
        if status.get("engineLoaded") or status.get("patched"):
            log("ERROR: engine already loaded/patched before spawn-gate arming; unexpected initial state")
            try:
                frida.kill(pid)
            except Exception:
                pass
            return 1
        log(
            f"ARMED: pid={pid} LoadLibraryW/LoadLibraryExW hooks installed; "
            f"FLEngine_x64.dll not loaded yet; loader gate={status.get('gate')} "
            f"buildKnown={status.get('buildKnown')} rva={status.get('rva')} "
            f"hashOk={status.get('hashOk')} expectedBytes={status.get('expectedBytes')} note={status.get('buildNote')!r}"
        )

        detached = threading.Event()

        def on_detached(reason, crash=None):
            log(f"session detached: reason={reason} crash={crash}")
            detached.set()

        session.on("detached", on_detached)
        frida.resume(pid)
        log(f"RESUMED pid={pid}; waiting for FL64 to load engine through gated hook")
        while not detached.is_set():
            detached.wait(0.5)
        if gate_state["aborted"]:
            log("RESULT: FL ran unpatched after guard abort (process exited)")
            return 3
        if not gate_state["verified"] or not gate_state["released"]:
            log("ERROR: launcher exited without verifying the in-memory patch")
            return 1
        return 0
    except KeyboardInterrupt:
        log("launcher interrupted")
        return 130
    except Exception as e:
        log(f"ERROR: launcher failure: {e}")
        try:
            if session is not None:
                session.detach()
        except Exception:
            pass
        return 1
    finally:
        if proc:
            kernel32.CloseHandle(proc)


if __name__ == "__main__":
    sys.exit(main())
