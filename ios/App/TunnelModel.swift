import Foundation
import NetworkExtension
import SwiftUI

@MainActor
final class TunnelModel: ObservableObject {
  @Published var server: String = ""
  @Published var password: String = ""
  @Published var sni: String = "www.cloudflare.com"
  @Published var rules: String = ""
  @Published private(set) var status: NEVPNStatus = .invalid
  @Published private(set) var busy = false
  @Published var problem: String?
  @Published private(set) var stats: String = ""
  @Published private(set) var log: String = ""
  private var manager: NETunnelProviderManager?
  private var observer: NSObjectProtocol?
  private var poll: Task<Void, Never>?
  var connected: Bool { status == .connected }
  var version: String { RustCore.version }

  func load() async {
    let d = UserDefaults.standard
    if let s = d.string(forKey: "server") { server = s }
    if let p = d.string(forKey: "password") { password = p }
    if let n = d.string(forKey: "sni"), !n.isEmpty { sni = n }
    if let r = d.string(forKey: "rules") { rules = r }
    do {
      let all = try await NETunnelProviderManager.loadAllFromPreferences()
      manager = all.first
      if let manager { follow(manager) }
    } catch { problem = error.localizedDescription }
  }
  func save() {
    let d = UserDefaults.standard
    d.set(server, forKey: "server"); d.set(password, forKey: "password")
    d.set(sni, forKey: "sni"); d.set(rules, forKey: "rules")
  }
  private func follow(_ manager: NETunnelProviderManager) {
    status = manager.connection.status
    if let observer { NotificationCenter.default.removeObserver(observer) }
    observer = NotificationCenter.default.addObserver(forName: .NEVPNStatusDidChange, object: manager.connection, queue: .main) { [weak self] _ in
      Task { @MainActor in self?.statusChanged() }
    }
    statusChanged()
  }
  private func statusChanged() {
    guard let manager else { return }
    status = manager.connection.status
    poll?.cancel(); poll = nil
    if status == .connected {
      poll = Task { [weak self] in
        while !Task.isCancelled { await self?.refresh(); try? await Task.sleep(nanoseconds: 2_000_000_000) }
      }
    } else if status == .disconnected || status == .invalid { stats = "" }
  }
  func connect() async {
    guard !busy else { return }
    busy = true; defer { busy = false }; problem = nil; save()
    guard !server.isEmpty, !password.isEmpty else { problem = "服务器和密钥不能为空"; return }
    do {
      let manager = self.manager ?? NETunnelProviderManager()
      let proto = NETunnelProviderProtocol()
      proto.providerBundleIdentifier = (Bundle.main.bundleIdentifier ?? "") + ".tunnel"
      proto.serverAddress = "Marmot"
      proto.providerConfiguration = ["server": server, "password": password, "sni": sni, "rules": rules]
      manager.protocolConfiguration = proto
      manager.localizedDescription = "Marmot"
      manager.isEnabled = true
      try await manager.saveToPreferences()
      try await manager.loadFromPreferences()
      self.manager = manager
      follow(manager)
      try manager.connection.startVPNTunnel()
    } catch { problem = error.localizedDescription }
  }
  func disconnect() { manager?.connection.stopVPNTunnel() }
  private func send(_ text: String) async -> String? {
    guard let session = manager?.connection as? NETunnelProviderSession else { return nil }
    return await withCheckedContinuation { cont in
      do {
        try session.sendProviderMessage(text.data(using: .utf8)!) { data in
          cont.resume(returning: data.flatMap { String(data: $0, encoding: .utf8) })
        }
      } catch { cont.resume(returning: nil) }
    }
  }
  func refresh() async {
    if let s = await send("stats") { stats = s }
    if let l = await send("logs"), !l.isEmpty { log = l }
  }
}
