import CryptoKit
import Darwin
import Foundation

/// Private storage location for one independently enrolled device/group. The Rust
/// host opens SqliteStore inside this directory and uses AppleKeychain for its keys.
/// Keep the namespace stable across restarts; generate a new one for a new device.
@available(iOS 13.0, *)
public enum CoppiceStorage {
    public enum StorageError: Error { case invalidNamespace, symbolicLink, unavailable }

    /// Call before opening the engine, while protected data is available. Existing
    /// files are protected too; this never replaces a missing independent witness.
    public static func directory(namespace: String, within root: URL? = nil) throws -> URL {
        guard !namespace.isEmpty, namespace.utf8.count <= 1024, !namespace.contains("\0") else {
            throw StorageError.invalidNamespace
        }
        let manager = FileManager.default
        // An application may put the SDK under its own reset-managed private
        // root. The caller must create it first and keep it out of exports.
        let base = try root ?? manager.url(for: .applicationSupportDirectory, in: .userDomainMask,
                                          appropriateFor: nil, create: true)
        // Foundation's resolvingSymlinksInPath can abbreviate /private/var back
        // to /var on Apple platforms. Rust's exclusive lease requires realpath.
        guard let canonical = realpath(base.path,nil) else { throw StorageError.unavailable }
        defer { free(canonical) }
        let support = URL(fileURLWithPath:String(cString:canonical),isDirectory:true)
        let name = SHA256.hash(data: Data(namespace.utf8)).map { String(format: "%02x", $0) }.joined()
        var directory = support.appendingPathComponent("coppice-state", isDirectory: true)
            .appendingPathComponent(name, isDirectory: true)
        try manager.createDirectory(at: directory, withIntermediateDirectories: true,
                                    attributes: [.protectionKey: FileProtectionType.complete,.posixPermissions:0o700])
        var excluded = URLResourceValues()
        excluded.isExcludedFromBackup = true
        try directory.setResourceValues(excluded)
        try protect(directory, manager: manager)
        // Includes SQLite WAL, journal and sidecars from an interrupted prior run.
        var enumerationError: Error?
        if let entries = manager.enumerator(at: directory, includingPropertiesForKeys: [.isSymbolicLinkKey],
                                             errorHandler: { _, error in enumerationError = error; return false }) {
            for case let file as URL in entries { try protect(file, manager: manager) }
        }
        if let error = enumerationError { throw error }
        return directory
    }

    private static func protect(_ url: URL, manager: FileManager) throws {
        let attributes=try url.resourceValues(forKeys:[.isSymbolicLinkKey,.isDirectoryKey])
        guard attributes.isSymbolicLink != true else {
            throw StorageError.symbolicLink
        }
        try manager.setAttributes([.protectionKey: FileProtectionType.complete,.posixPermissions:attributes.isDirectory==true ? 0o700:0o600], ofItemAtPath: url.path)
    }
}
