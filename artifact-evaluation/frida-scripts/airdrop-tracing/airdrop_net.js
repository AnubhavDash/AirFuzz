// ─────────────────────────────────────────────────────────────── //
//  File: airdrop_net.js        (attach to sharingd)              //
//        shows: AWDL socket open + payload size (send/recv)      //
//  Usage:                                                         //
//      sudo frida -n sharingd -l airdrop_net.js                  //
// ─────────────────────────────────────────────────────────────── //

'use strict';

const libc = 'libsystem_kernel.dylib';
const ntohs = n => ((n & 0xff) << 8) | (n >> 8 & 0xff);

['connect','sendto','recvfrom'].forEach(name => {
  const f = Module.getExportByName(libc, name);
  Interceptor.attach(f, {
    onEnter(a) {
      if (name === 'connect') {
        const sa = a[1]; const fam = Memory.readU16(sa);
        const port = ntohs(Memory.readU16(sa.add(2)));
        if (fam === 30 && (port === 40000 || port === 20045))
          console.log('🌐  AWDL connect → port', port);
      } else {
        const len = a[2].toInt32();
        console.log(`[NET] ${name} ${len} bytes`);
      }
    }
  });
});

console.log('▶  sharingd socket hook ready.');
