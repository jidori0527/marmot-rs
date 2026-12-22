import Foundation
import Security

/// Fallback channel for re-signed builds where `sendProviderMessage` does
/// not reach the tunnel extension (a known issue with profiles that grant
/// different App Groups). The extension writes stats/logs into the first
/// App Group this process can actually open; the app reads them if provider
/// messages return nothing.
///
/// Both processes derive the same group order from the host app's embedded
/// profile, so they land on the same container.
enum SharedStore {
  static let ownGroup = "group.com.marmotrs.app"

  static let groupID: String? = {
    let fm = FileManager.default
    for g in candidates() where fm.containerURL(forSecurityApplicationGroupIdentifier: g) != nil {
      return g
    }
    return nil
  }()

  /// Groups from the hosting app's embedded.mobileprovision, sorted. An
  /// appex must look at the containing app's profile, not its own.
  static var profileGroups: [String] {
    var bundle = Bundle.main.bundleURL
    if bundle.pathExtension == "appex" {
      bundle = bundle.deletingLastPathComponent().deletingLastPathComponent()
    }
    let url = bundle.appendingPathComponent("embedded.mobileprovision")
    guard let raw = try? Data(contentsOf: url),
          let s = raw.range(of: Data("<?xml".utf8)),
          let e = raw.range(of: Data("</plist>".utf8), options: [], in: s.lowerBound..<raw.count),
          let plist = try? PropertyListSerialization.propertyList(
            from: raw[s.lowerBound..<e.upperBound], format: nil) as? [String: Any],
          let ent = plist["Entitlements"] as? [String: Any]
    else { return [] }
    return (ent["com.apple.security.application-groups"] as? [String] ?? []).sorted()
  }

  static func candidates() -> [String] {
    var out = [ownGroup]
    for g in profileGroups where !out.contains(g) { out.append(g) }
    return out
  }

  static var container: URL? {
    guard let id = groupID else { return nil }
    return FileManager.default.containerURL(forSecurityApplicationGroupIdentifier: id)
  }

  static func file(_ name: String) -> URL? {
    container?.appendingPathComponent(name)
  }

  static func write(_ name: String, _ text: String) {
    guard let url = file(name) else { return }
    try? Data(text.utf8).write(to: url, options: .atomic)
  }

  static func read(_ name: String) -> String {
    guard let url = file(name), let d = try? Data(contentsOf: url) else { return "" }
    return String(data: d, encoding: .utf8) ?? ""
  }

  private static let logLock = NSLock()

  static func appendLog(_ line: String) {
    guard let url = file("tunnel.log") else { return }
    logLock.lock()
    defer { logLock.unlock() }
    var current = (try? String(contentsOf: url, encoding: .utf8)) ?? ""
    current += line + "\n"
    if current.count > 14000 { current = String(current.suffix(14000)) }
    try? Data(current.utf8).write(to: url, options: .atomic)
  }
}
