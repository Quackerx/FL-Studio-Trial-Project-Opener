'use strict';

const ENGINE_NAME = 'FLEngine_x64.dll';
const GATE_TIMEOUT_MS = 15000;
const DEFAULT_PATCH_RVA = 0xAFDDDA;

let patchRva = DEFAULT_PATCH_RVA;
let expectedSha256 = null;
let expectedBytes = [];
let actualSha256 = null;
let hashOk = false;
let buildKnown = false;
let buildNote = null;
let probes = {};
let guardConfigured = false;
let guardFailed = false;
let patched = false;
let hooksInstalled = false;
let loadHooksInstalled = false;
let engineHookSeen = false;
let patchInfo = null;
let initError = null;
const gate = Memory.alloc(4);
gate.writeU32(0);

function bytesAt(addr, n) {
  return Array.from(new Uint8Array(addr.readByteArray(n)));
}

function hexBytes(bytes) {
  return bytes.map(x => x.toString(16).padStart(2, '0')).join(' ');
}

function sameBytes(a, b) {
  if (!a || !b || a.length !== b.length) return false;
  for (let i = 0; i < a.length; i++) if (a[i] !== b[i]) return false;
  return true;
}

function ustr(p) {
  try {
    if (p.isNull()) return null;
    const n = p.sub(4).readU32();
    if (n === 0) return '';
    if (n > 4000) return '<len ' + n + '>';
    return p.readUtf16String(n);
  } catch (e) { return '<err>'; }
}

function installProjectHooks(mod) {
  if (hooksInstalled) return;
  const b = mod.base;
  if (probes && typeof probes.openLeaveRva === 'number' && probes.openLeaveRva > 0) {
    Interceptor.attach(b.add(probes.openLeaveRva), {
      onEnter: function () { try { this.path = ustr(this.context.rcx); } catch (e) {} },
      onLeave: function (rv) { try { send({ type: 'OpenLeave', path: this.path, eax32: rv.toInt32() }); } catch (e) {} }
    });
  }
  if (probes && typeof probes.dc0300Rva === 'number' && probes.dc0300Rva > 0) {
    Interceptor.attach(b.add(probes.dc0300Rva), {
      onEnter: function () { try { send({ type: 'dc0300', r8: ustr(this.context.r8), r9b: this.context.r9.and(0xff).toInt32() }); } catch (e) {} }
    });
  }
  hooksInstalled = true;
}

function guardFailedPayload(m, api, loadPath, before, reasons) {
  return {
    type: 'guardFailed',
    api: api,
    loadPath: loadPath,
    moduleBase: m ? m.base.toString() : null,
    modulePath: m ? (m.path || m.name) : null,
    buildKnown: buildKnown,
    rva: (patchRva !== null && patchRva !== undefined) ? '0x' + Number(patchRva).toString(16) : null,
    expectedSha256: expectedSha256,
    actualSha256: actualSha256,
    hashOk: hashOk,
    expectedBytes: expectedBytes,
    actualBytes: before,
    reasons: reasons,
    note: buildNote
  };
}

function patchLoadedEngine(api, loadPath) {
  if (patched) return patchInfo;
  if (guardFailed) return { aborted: true };
  const m = Process.findModuleByName(ENGINE_NAME);
  if (!m) throw new Error('FLEngine_x64.dll not found after ' + api + '(' + loadPath + ')');
  const reasons = [];
  let addr = null;
  let before = null;

  if (!guardConfigured) {
    reasons.push('guard was not configured before LoadLibrary');
  }
  if (!buildKnown) {
    reasons.push('engine SHA-256 ' + String(actualSha256) + ' is not in launch.py BUILD_TABLE');
  } else if (!hashOk) {
    reasons.push('SHA-256 mismatch: expected ' + expectedSha256 + ', actual ' + String(actualSha256));
  }
  if (buildKnown) {
    if (!Number.isInteger(Number(patchRva)) || Number(patchRva) <= 0) {
      reasons.push('invalid patch RVA: ' + String(patchRva));
    } else {
      addr = m.base.add(Number(patchRva));
      before = bytesAt(addr, 2);
      if (!sameBytes(before, expectedBytes)) {
        reasons.push(
          'byte pair mismatch at RVA 0x' + Number(patchRva).toString(16) + ': expected ' +
          hexBytes(expectedBytes) + ', actual ' + hexBytes(before)
        );
      }
      if (!(before[0] === 0x75 && before[1] === 0x27)) {
        reasons.push('actual bytes are not the patchable original 75 27: ' + hexBytes(before));
      }
    }
  }

  if (reasons.length > 0) {
    guardFailed = true;
    send(guardFailedPayload(m, api, loadPath, before, reasons));
    return { aborted: true, reasons: reasons };
  }

  const patchedBytes = [0xEB, before[1]];
  Memory.patchCode(addr, 2, function (code) { code.writeByteArray(patchedBytes); });
  const after = bytesAt(addr, 2);
  if (!sameBytes(after, patchedBytes)) {
    throw new Error('post-patch readback mismatch: ' + hexBytes(after) + ' expected ' + hexBytes(patchedBytes));
  }
  installProjectHooks(m);
  patched = true;
  patchInfo = {
    type: 'patchAtLoad',
    api: api,
    loadPath: loadPath,
    addr: addr.toString(),
    rva: '0x' + Number(patchRva).toString(16),
    before: before,
    after: after,
    expectedBytes: expectedBytes,
    patchedBytes: patchedBytes,
    moduleBase: m.base.toString(),
    modulePath: m.path || m.name,
    hooks: hooksInstalled,
    gate: gate.toString(),
    expectedSha256: expectedSha256,
    actualSha256: actualSha256,
    buildKnown: buildKnown,
    note: buildNote
  };
  send(patchInfo);

  const deadline = Date.now() + GATE_TIMEOUT_MS;
  while (gate.readU32() === 0) {
    if (Date.now() > deadline) {
      send({ type: 'gateTimeout', gate: gate.toString(), bytes: bytesAt(addr, 2) });
      break;
    }
    Thread.sleep(0.01);
  }
  send({ type: 'gateReleased', gateValue: gate.readU32(), bytes: bytesAt(addr, 2) });
  return patchInfo;
}

function hookLoaderExport(name) {
  try {
    const addr = Module.getGlobalExportByName(name);
    Interceptor.attach(addr, {
      onEnter: function (args) {
        this.isEngine = false;
        let p = null;
        try { p = ustr(args[0]); } catch (e) {}
        if (p && p.toLowerCase().indexOf(ENGINE_NAME.toLowerCase()) >= 0) {
          this.isEngine = true;
          this.apiName = name;
          this.loadPath = p;
          engineHookSeen = true;
          send({ type: 'loadlibEnter', api: name, path: p });
        }
      },
      onLeave: function (rv) {
        if (!this.isEngine) return;
        try {
          if (!patched && !guardFailed) {
            this.outcome = patchLoadedEngine(this.apiName, this.loadPath);
          } else if (patched) {
            const m = Process.findModuleByName(ENGINE_NAME);
            send({ type: 'loadlibLeaveAlreadyPatched', api: this.apiName, path: this.loadPath, retval: rv.toString(), moduleBase: m ? m.base.toString() : null });
          } else {
            send({ type: 'loadlibLeaveAfterGuardFailure', api: this.apiName, path: this.loadPath, retval: rv.toString() });
          }
        } catch (e) {
          send({ type: 'err', w: 'patchAtLoad', msg: String(e), stack: e && e.stack ? String(e.stack) : null, api: this.apiName, path: this.loadPath });
        }
      }
    });
    return { name: name, addr: addr.toString() };
  } catch (e) {
    initError = 'hook ' + name + ' failed: ' + e;
    send({ type: 'err', w: 'hook', msg: initError });
    return { name: name, error: String(e) };
  }
}

const hooked = [hookLoaderExport('LoadLibraryW'), hookLoaderExport('LoadLibraryExW')];
loadHooksInstalled = hooked.every(h => !h.error);

function collectStatus() {
  const m = Process.findModuleByName(ENGINE_NAME);
  return {
    ok: initError === null,
    loadHooksInstalled: loadHooksInstalled,
    hooked: hooked,
    engineLoaded: !!m,
    engineBase: m ? m.base.toString() : null,
    patched: patched,
    guardConfigured: guardConfigured,
    guardFailed: guardFailed,
    buildKnown: buildKnown,
    buildNote: buildNote,
    rva: (patchRva !== null && patchRva !== undefined) ? '0x' + Number(patchRva).toString(16) : null,
    probes: probes,
    expectedSha256: expectedSha256,
    actualSha256: actualSha256,
    hashOk: hashOk,
    expectedBytes: expectedBytes,
    hooksInstalled: hooksInstalled,
    engineHookSeen: engineHookSeen,
    gate: gate.toString(),
    gateValue: gate.readU32(),
    initError: initError
  };
}

rpc.exports = {
  configureGuard: function (cfg) {
    try {
      guardConfigured = true;
      expectedSha256 = (cfg && cfg.expectedSha256) ? String(cfg.expectedSha256).toUpperCase() : null;
      actualSha256 = (cfg && cfg.actualSha256) ? String(cfg.actualSha256).toUpperCase() : null;
      buildKnown = !!(cfg && cfg.buildKnown);
      if (cfg && cfg.rva !== null && cfg.rva !== undefined) {
        const r = Number(cfg.rva);
        patchRva = Number.isFinite(r) ? r : null;
      } else {
        patchRva = null;
      }
      const eb = (cfg && Array.isArray(cfg.expectedBytes)) ? cfg.expectedBytes : [];
      expectedBytes = eb.map(function (x) { return Number(x) & 0xff; });
      buildNote = (cfg && cfg.note !== null && cfg.note !== undefined) ? String(cfg.note) : null;
      probes = (cfg && cfg.probes && typeof cfg.probes === 'object' && !Array.isArray(cfg.probes)) ? cfg.probes : {};
      hashOk = buildKnown && actualSha256 !== null && actualSha256 === expectedSha256;
      return collectStatus();
    } catch (e) {
      return { ok: false, error: String(e) };
    }
  },
  status: function () {
    return collectStatus();
  },
  verifyPatch: function () {
    const m = Process.findModuleByName(ENGINE_NAME);
    if (!m) return { ok: false, error: 'FLEngine_x64.dll not loaded' };
    if (patchRva === null || patchRva === undefined || !Number.isFinite(Number(patchRva))) {
      return { ok: false, error: 'no patch RVA configured', patched: patched, guardFailed: guardFailed };
    }
    const rva = Number(patchRva);
    const addr = m.base.add(rva);
    const bytes = bytesAt(addr, 2);
    const want = (patchInfo && patchInfo.patchedBytes) ? patchInfo.patchedBytes : null;
    return {
      ok: patched && want !== null && sameBytes(bytes, want) && hooksInstalled,
      rva: '0x' + rva.toString(16),
      bytes: bytes,
      patchedBytes: want,
      moduleBase: m.base.toString(),
      patched: patched,
      guardFailed: guardFailed,
      hooksInstalled: hooksInstalled,
      gateValue: gate.readU32(),
      engineHookSeen: engineHookSeen
    };
  }
};

send({
  type: 'armed',
  loaderHooks: hooked,
  gate: gate.toString(),
  engineLoaded: !!Process.findModuleByName(ENGINE_NAME),
  initError: initError
});
