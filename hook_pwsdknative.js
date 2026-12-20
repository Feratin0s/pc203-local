'use strict';
// IPC360 Home (triple-lens, com.ipc360home) — captures the video key's "rawcode".
//
// The video DES key is derived INSIDE the lib, in:
//   PW_PASS_STREAM_SECURITY::ResetCodeOri(this, const char* rawcode, const char* codetype)
//   _ZN23PW_PASS_STREAM_SECURITY12ResetCodeOriEPKcS1_   (libpwsdknative.so, arm64)
// From rawcode + codetype, the chain is:
//   k1 = pw_seEncryption(rawcode, "default_ori", 32)
//   k2 = pw_seEncryption(k1,      "pro_final",   32)
//   k3 = pw_seEncryption(k2,      "extention",   24)
// -> installs 8 DES subkeys in the slot (codetype "default" -> slot 1).
//
// With the (rawcode, codetype) pair printed here, this repo's Unicorn emulator
// reproduces the derivation and decrypts the WHOLE stream offline, no app or cloud.
//
// NO root needed: bundle it as a frida-gadget, or use `frida -U -f com.ipc360home`.

var LIB = 'libpwsdknative.so';
var SYMS = [
  '_ZN23PW_PASS_STREAM_SECURITY12ResetCodeOriEPKcS1_', // ResetCodeOri(this, rawcode, codetype)
  '_ZN10PDS_DESECU9ResetPswdEPcS0_'                    // ResetPswd(this, rawcode, codetype)  (forwards to ResetCodeOri)
];
// backup: pw_seEncryption, in case you want to see each derivation stage
var SE = '_Z15pw_seEncryptionPcS_S_i';

function attachAt(addr, label) {
  console.log('[+] ' + label + ' @ ' + addr);
  Interceptor.attach(addr, {
    onEnter: function (a) {
      var raw = '<?>', code = '<?>';
      try { raw  = a[1].readCString(); } catch (e) {}
      try { code = a[2].readCString(); } catch (e) {}
      console.log('\n==================  KEY FOUND  ==================');
      console.log(label);
      console.log('  rawcode  = ' + JSON.stringify(raw));
      console.log('  codetype = ' + JSON.stringify(code));
      console.log('  >> paste this:  KS=' + JSON.stringify(raw) + '  CODE=' + JSON.stringify(code));
      console.log('================================================\n');
    }
  });
}

function install() {
  var m;
  try { m = Process.getModuleByName(LIB); } catch (e) { return false; }
  var done = false;
  SYMS.forEach(function (s) {
    var addr = null;
    try { addr = Module.findExportByName(LIB, s); } catch (e) {}
    if (!addr) { try { addr = m.getExportByName(s); } catch (e) {} }
    if (addr) { attachAt(addr, s); done = true; }
  });
  // derivation stages (optional, noisy)
  try {
    var se = Module.findExportByName(LIB, SE);
    if (se) Interceptor.attach(se, { onEnter: function (a) {
      var i1='<?>',i2='<?>'; try{i1=a[0].readCString();}catch(e){} try{i2=a[1].readCString();}catch(e){}
      console.log('  [se] in1=' + JSON.stringify(i1) + ' in2=' + JSON.stringify(i2));
    }});
  } catch (e) {}
  return done;
}

if (!install()) {
  console.log('[.] ' + LIB + ' not loaded yet; waiting for the video to play...');
  var iv = setInterval(function () { if (install()) { clearInterval(iv); } }, 300);
}
