// Enumerate AirDrop-related classes
if (ObjC.available) {
    var targets = ["SDAirDropClient", "SFAirDropOperation", "SFAirDropTransfer", 
                   "SFAirDropSendOperation", "SFAirDropSession", "SFOperation"];
    
    targets.forEach(function(cn) {
        var c = ObjC.classes[cn];
        if (c) {
            console.log("\n=== " + cn + " ===");
            c.$ownMethods.forEach(function(m) { console.log(m); });
        } else {
            console.log(cn + ": NOT FOUND");
        }
    });
    
    // Also search for any class with AirDrop in name
    console.log("\n=== Classes containing 'AirDrop' ===");
    for (var cn in ObjC.classes) {
        if (cn.indexOf("AirDrop") !== -1) {
            console.log(cn);
        }
    }
}
console.log("\nDone.");
