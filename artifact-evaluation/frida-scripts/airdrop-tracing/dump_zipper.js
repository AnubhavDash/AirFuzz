// Dump SDAirDropFileZipper and SDAirDropCompressor internals
if (ObjC.available) {
    var Zipper = ObjC.classes.SDAirDropFileZipper;
    var Compressor = ObjC.classes.SDAirDropCompressor;

    console.log("=== SDAirDropFileZipper Methods ===");
    Zipper.$ownMethods.forEach(function(m) { console.log(m); });

    console.log("\n=== SDAirDropCompressor Methods ===");
    Compressor.$ownMethods.forEach(function(m) { console.log(m); });

    // Hook zip to trace the full flow
    Interceptor.attach(Zipper["- zip"].implementation, {
        onEnter: function(args) {
            this.self = new ObjC.Object(args[0]);
            console.log("\n[ZIP] === Starting zip ===");
            // Dump instance vars
            try {
                if (this.self._sourceFiles) console.log("sourceFiles: " + this.self._sourceFiles());
                if (this.self._useZip) console.log("useZip: " + this.self._useZip());
                if (this.self._bomPath) console.log("bomPath: " + this.self._bomPath());
            } catch(e) {}
        }
    });

    // Hook initBomWithFiles to see BOM creation
    Interceptor.attach(Zipper["- initBomWithFiles"].implementation, {
        onEnter: function(args) {
            console.log("\n[BOM] initBomWithFiles");
        },
        onLeave: function(ret) {
            console.log("[BOM] result: " + ret);
        }
    });

    // Hook startBomCopy
    Interceptor.attach(Zipper["- startBomCopy:destination:options:"].implementation, {
        onEnter: function(args) {
            console.log("\n[BOM] startBomCopy");
            console.log("      dest: " + args[3]);
            console.log("      options: " + args[4]);
        }
    });

    // Hook bomCopierCopy  
    Interceptor.attach(Zipper["- bomCopierCopy:destination:options:"].implementation, {
        onEnter: function(args) {
            console.log("[BOM] bomCopierCopy called");
        }
    });

    // Compressor - track chunk sending
    Interceptor.attach(Compressor["- sendOutgoingChunk:length:compressed:"].implementation, {
        onEnter: function(args) {
            var data = args[2];
            var len = args[3].toInt32();
            var compressed = args[4].toInt32();
            console.log("[CHUNK] sendOutgoing: " + len + " bytes, compressed=" + compressed);
            
            // Dump first 64 bytes
            if (len > 0 && len < 0x10000) {
                try {
                    var bytes = Memory.readByteArray(data, Math.min(len, 64));
                    console.log("        " + hexdump(bytes, {length: Math.min(len, 64), header: false}));
                } catch(e) {}
            }
        }
    });

    // Track stream writes
    Interceptor.attach(Compressor["- writeData:length:toStream:"].implementation, {
        onEnter: function(args) {
            var len = args[3].toInt32();
            console.log("[WRITE] " + len + " bytes to stream");
        }
    });

    console.log("\n[*] Ready - trigger AirDrop send");
}
