/**
 * Dump all AirDrop-related symbols and find the HTTP server
 */

console.log("=== AirDrop Symbol Dump ===\n");

var sharingd = Process.getModuleByName("sharingd");

// Get all symbols
var symbols = sharingd.enumerateSymbols();

// Find receive/request related
console.log("=== RECEIVE/REQUEST SYMBOLS ===");
symbols.forEach(function(s) {
    if (s.name.indexOf("AirDrop") !== -1 && 
        (s.name.indexOf("eceive") !== -1 || 
         s.name.indexOf("equest") !== -1)) {
        console.log(s.type + ": " + s.name.substring(0, 120));
    }
});

console.log("\n=== UPLOAD/DISCOVER/ASK SYMBOLS ===");
symbols.forEach(function(s) {
    if (s.name.indexOf("AirDrop") !== -1 && 
        (s.name.indexOf("pload") !== -1 || 
         s.name.indexOf("iscover") !== -1 ||
         s.name.indexOf("Ask") !== -1)) {
        console.log(s.type + ": " + s.name.substring(0, 120));
    }
});

console.log("\n=== HTTP/WEB SERVER SYMBOLS ===");
symbols.forEach(function(s) {
    if (s.name.indexOf("HTTP") !== -1 || 
        s.name.indexOf("http") !== -1 ||
        s.name.indexOf("WebServer") !== -1 ||
        s.name.indexOf("Server") !== -1 && s.name.indexOf("handle") !== -1) {
        console.log(s.type + ": " + s.name.substring(0, 120));
    }
});

// Look in Sharing framework too
try {
    var sharing = Process.getModuleByName("Sharing");
    console.log("\n=== SHARING FRAMEWORK SYMBOLS ===");
    var sharingSymbols = sharing.enumerateSymbols();
    sharingSymbols.forEach(function(s) {
        if (s.name.indexOf("AirDrop") !== -1 && 
            (s.name.indexOf("eceive") !== -1 || 
             s.name.indexOf("equest") !== -1 ||
             s.name.indexOf("andl") !== -1)) {
            console.log(s.type + ": " + s.name.substring(0, 120));
        }
    });
} catch(e) {
    console.log("Sharing framework not found directly");
}

// Also check ObjC classes for ADM prefix
if (ObjC.available) {
    console.log("\n=== ADM CLASSES ===");
    for (var cls in ObjC.classes) {
        if (cls.indexOf("ADM") !== -1 || cls.indexOf("ADWeb") !== -1) {
            console.log(cls);
        }
    }
}
