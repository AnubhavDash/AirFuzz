/*
 * AirDrop Method Discovery
 * Run: sudo frida -n sharingd -l discover_methods.js
 */

console.log("=== AirDrop Class Methods ===\n");

// SFAirDropDiscoveryController methods
if (ObjC.classes.SFAirDropDiscoveryController) {
    console.log("\n=== SFAirDropDiscoveryController ===");
    ObjC.classes.SFAirDropDiscoveryController.$ownMethods.forEach(function(m) {
        console.log("  " + m);
    });
}

// SDAirDropClient methods
if (ObjC.classes.SDAirDropClient) {
    console.log("\n=== SDAirDropClient ===");
    ObjC.classes.SDAirDropClient.$ownMethods.forEach(function(m) {
        console.log("  " + m);
    });
}

// SDAirDropConnection methods
if (ObjC.classes.SDAirDropConnection) {
    console.log("\n=== SDAirDropConnection ===");
    ObjC.classes.SDAirDropConnection.$ownMethods.forEach(function(m) {
        console.log("  " + m);
    });
}

// SFAirDropBrowser methods
if (ObjC.classes.SFAirDropBrowser) {
    console.log("\n=== SFAirDropBrowser ===");
    ObjC.classes.SFAirDropBrowser.$ownMethods.forEach(function(m) {
        console.log("  " + m);
    });
}

// SDAirDropServer methods
if (ObjC.classes.SDAirDropServer) {
    console.log("\n=== SDAirDropServer ===");
    ObjC.classes.SDAirDropServer.$ownMethods.forEach(function(m) {
        console.log("  " + m);
    });
}

console.log("\n=== Done ===");
