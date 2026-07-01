// foundation_crash_decoder.swift
// Tests PropertyListDecoder (Swift path) vs PropertyListSerialization (ObjC path)
// On a thread with reduced stack size.

import Foundation

func generateNestedPlist(depth: Int) -> Data {
    var parts = [String]()
    parts.append("<?xml version=\"1.0\" encoding=\"UTF-8\"?>")
    parts.append("<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">")
    parts.append("<plist version=\"1.0\">")
    for i in 0..<depth {
        parts.append("<dict><key>k\(i)</key>")
    }
    parts.append("<string>trigger</string>")
    for _ in 0..<depth {
        parts.append("</dict>")
    }
    parts.append("</plist>")
    return parts.joined(separator: "\n").data(using: .utf8)!
}

// A minimal Codable struct to force PropertyListDecoder path
struct Wrapper: Codable {
    // Dynamic coding keys to handle arbitrary dict keys
}

let depth = CommandLine.arguments.count > 1
    ? Int(CommandLine.arguments[1]) ?? 200
    : 200
let stackKB = CommandLine.arguments.count > 2
    ? Int(CommandLine.arguments[2]) ?? 512
    : 512

print("Foundation XMLPlistScanner Test (PropertyListDecoder path)")
print("==========================================================")
print("Depth: \(depth), Thread stack: \(stackKB) KB")
print("macOS: \(ProcessInfo.processInfo.operatingSystemVersionString)")
print()

let data = generateNestedPlist(depth: depth)

// Test: PropertyListDecoder on limited-stack thread
print("--- PropertyListDecoder on \(stackKB)KB-stack thread ---")
fflush(stdout)

let semaphore = DispatchSemaphore(value: 0)

let thread = Thread {
    print("  Thread started, stack size: \(Thread.current.stackSize) bytes (\(Thread.current.stackSize / 1024) KB)")
    fflush(stdout)
    
    // Use PropertyListDecoder — this goes through XMLPlistScanner (Swift path)
    let decoder = PropertyListDecoder()
    do {
        // Try to decode as [String: Any] — this will fail type-wise but
        // the crash happens during XML parsing BEFORE type matching
        let _ = try decoder.decode([String: String].self, from: data)
        print("  PropertyListDecoder: OK (decoded successfully)")
    } catch {
        let desc = "\(error)"
        if desc.contains("recursion") || desc.contains("stack") {
            print("  PropertyListDecoder: ERROR related to recursion: \(desc)")
        } else {
            print("  PropertyListDecoder: Parse error (no crash): \(desc.prefix(200))")
        }
    }
    fflush(stdout)
    semaphore.signal()
}
thread.stackSize = stackKB * 1024
thread.start()

let result = semaphore.wait(timeout: .now() + 15)
if result == .timedOut {
    print("  [!!!] Thread timed out — likely crashed (SIGBUS)")
} else {
    print("  Thread completed normally.")
}
