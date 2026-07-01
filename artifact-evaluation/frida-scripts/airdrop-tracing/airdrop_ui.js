// ──────────────────────────────────────────────────────────────── //
//  File: airdrop_ui.js        (attach to Finder)                  //
//        shows: peer chosen / files / progress / result           //
//  Usage:                                                          //
//      sudo frida -f /System/Library/CoreServices/Finder.app/Contents/MacOS/Finder \
//                --no-pause -l airdrop_ui.js                      //
// ──────────────────────────────────────────────────────────────── //

'use strict';

Module.ensureInitialized('Sharing');
if (!ObjC.available) throw new Error('ObjC runtime missing');

/* 1. pick the class that owns -beginTransfer: (Finder on macOS 15) */
let Begin = null, Done = null;
for (const n in ObjC.classes) {
  const C = ObjC.classes[n];
  if (C['- beginTransfer:'] && C['- _finishedTransfer:withError:']) {
    Begin = C['- beginTransfer:'];
    Done  = C['- _finishedTransfer:withError:'];
    console.log('◆ Using', n, 'for transfer hooks');
    break;
  }
}
if (!Begin) throw new Error('beginTransfer: selector not found');

/* 2. optional: who accepted which peer? */
const Browser = ObjC.classes.SFAirDropBrowser ||
                ObjC.classes.SFAirDropDiscoveryController;
if (Browser && Browser['- acceptPeer:']) {
  Interceptor.attach(Browser['- acceptPeer:'].implementation, {
    onEnter(a) {
      const peer = ObjC.Object(a[2]);
      console.log('\n📡  PEER →', peer.name().toString(),
                  peer.modelID ? peer.modelID().toString() : '');
    }
  });
}

/* 3. transfer start, file list, per-item progress */
Interceptor.attach(Begin.implementation, {
  onEnter(a) {
    const T = ObjC.Object(a[2]);
    console.log('\n🚀  BEGIN to', T.recipientName().toString());
    /* list items */
    const items = T._items ? T._items() : [];
    items.enumerateObjectsUsingBlock_(new ObjC.Block({
      retType: 'void',
      argTypes: ['object','object','pointer'],
      implementation(item) {
        console.log('   •', item.filename().toString(),
                    item.fileSize().toString(),'bytes');
      }
    }));
    /* progress */
    const Item = ObjC.classes.SFAirDropTransferItem;
    if (Item && Item['- updateProgress:']) {
      Interceptor.attach(Item['- updateProgress:'].implementation,{
        onEnter(x){
          console.log('     ↳', (x[2].toDouble()*100).toFixed(1), '%');
        }
      });
    }
  }
});

/* 4. finished */
Interceptor.attach(Done.implementation, {
  onEnter(a){
    const err = ObjC.Object(a[3]);
    console.log(err.isNull() ? '✅  OK\n' :
                               '❌  FAIL → '+err.localizedDescription());
  }
});

console.log('\n▶  Finder hook armed – share a file from iPhone.');
