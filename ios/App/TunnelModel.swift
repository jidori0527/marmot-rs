import Foundation
import NetworkExtension
import SwiftUI

struct NodeConfig: Codable, Identifiable, Equatable {
  var id = UUID()
  var name: String = ""
  var server: String = ""
  var password: String = ""
  var sni: String = "www.cloudflare.com"
  var paths: Int = 4
}

struct LaneConfig: Codable, Identifiable, Equatable {
  var id = UUID()
  var name: String = ""
  var server: String = ""
  var password: String = ""
  var sni: String = "www.cloudflare.com"
  var paths: Int = 2
}

@MainActor
final class TunnelModel: ObservableObject {
  @Published var nodes: [NodeConfig] = []
  @Published var selectedID: UUID?
  @Published var lanes: [LaneConfig] = []
  @Published var rules: String = ""
  @Published var domestic: String = "cn"
  @Published private(set) var status: NEVPNStatus = .invalid
  @Published private(set) var busy = false
  @Published var problem: String?
  @Published private(set) var statsText: String = ""
  @Published private(set) var log: String = ""
  private var manager: NETunnelProviderManager?
  private var observer: NSObjectProtocol?
  private var poll: Task<Void, Never>?

  var connected: Bool { status == .connected }
  var version: String { RustCore.version }
  var activeNode: NodeConfig? { nodes.first { $0.id == selectedID } ?? nodes.first }

  func load() async {
    let d = UserDefaults.standard
    if let data = d.data(forKey: "nodes"), let list = try? JSONDecoder().decode([NodeConfig].self, from: data) {
      nodes = list
    }
    if let data = d.data(forKey: "lanes"), let list = try? JSONDecoder().decode([LaneConfig].self, from: data) {
      lanes = list
    }
    if let id = d.string(forKey: "selected"), let uuid = UUID(uuidString: id) { selectedID = uuid }
    rules = d.string(forKey: "rules") ?? ""
    domestic = d.string(forKey: "domestic") ?? "cn"
    if nodes.isEmpty, let s = d.string(forKey: "server"), !s.isEmpty {
      let n = NodeConfig(name: "节点", server: s, password: d.string(forKey: "password") ?? "",
                         sni: d.string(forKey: "sni") ?? "www.cloudflare.com", paths: 4)
      nodes = [n]; selectedID = n.id
    }
    if selectedID == nil { selectedID = nodes.first?.id }
    do {
      let all = try await NETunnelProviderManager.loadAllFromPreferences()
      manager = all.first
      if let manager { follow(manager) }
    } catch { problem = error.localizedDescription }
  }

  func save() {
    let d = UserDefaults.standard
    if let data = try? JSONEncoder().encode(nodes) { d.set(data, forKey: "nodes") }
    if let data = try? JSONEncoder().encode(lanes) { d.set(data, forKey: "lanes") }
    d.set(selectedID?.uuidString ?? "", forKey: "selected")
    d.set(rules, forKey: "rules")
    d.set(domestic, forKey: "domestic")
  }

  func addOrUpdate(_ n: NodeConfig) {
    if let i = nodes.firstIndex(where: { $0.id == n.id }) { nodes[i] = n } else { nodes.append(n) }
    if selectedID == nil { selectedID = n.id }
    save()
  }

  func delete(_ n: NodeConfig) {
    nodes.removeAll { $0.id == n.id }
    if selectedID == n.id { selectedID = nodes.first?.id }
    save()
  }

  func addLane(_ lane: LaneConfig) { lanes.append(lane); save() }
  func deleteLane(_ lane: LaneConfig) { lanes.removeAll { $0.id == lane.id }; save() }

  /// Parse `tsubasa://password@host:port?sni=...#name`.
  func importLink(_ raw: String) -> Bool {
    var s = raw.trimmingCharacters(in: .whitespacesAndNewlines)
    guard let r = s.range(of: "tsubasa://", options: [.anchored, .caseInsensitive]) else { return false }
    s.removeSubrange(r)
    var name = ""
    if let h = s.firstIndex(of: "#") {
      name = String(s[s.index(after: h)...]).removingPercentEncoding ?? ""
      s = String(s[..<h])
    }
    var sni = "www.cloudflare.com"
    if let q = s.firstIndex(of: "?") {
      let query = String(s[s.index(after: q)...])
      for part in query.split(separator: "&") {
        let kv = part.split(separator: "=", maxSplits: 1).map(String.init)
        if kv.count == 2, kv[0] == "sni", !kv[1].isEmpty {
          sni = kv[1].removingPercentEncoding ?? kv[1]
        }
      }
      s = String(s[..<q])
    }
    guard let at = s.lastIndex(of: "@") else { return false }
    let pw = String(s[..<at])
    let hp = String(s[s.index(after: at)...])
    guard !pw.isEmpty, hp.contains(":") else { return false }
    let n = NodeConfig(name: name.isEmpty ? hp : name, server: hp, password: pw, sni: sni, paths: 4)
    addOrUpdate(n)
    return true
  }

  /// Fetch a subscription URL (plain or base64 `tsubasa://` lines) and add
  /// its nodes without dropping manually added ones.
  func fetchSubscription(_ url: String) async -> String {
    guard let u = URL(string: url) else { return "链接无效" }
    do {
      let (data, _) = try await URLSession.shared.data(from: u)
      guard let text = String(data: data, encoding: .utf8) else { return "订阅为空" }
      var body = text.trimmingCharacters(in: .whitespacesAndNewlines)
      if !body.contains("tsubasa://"), let decoded = Data(base64Encoded: body, options: [.ignoreUnknownCharacters]),
         let t = String(data: decoded, encoding: .utf8) {
        body = t.trimmingCharacters(in: .whitespacesAndNewlines)
      }
      var count = 0
      for line in body.split(whereSeparator: { $0.isNewline }) {
        if importLink(String(line)) { count += 1 }
      }
      return "导入 \(count) 个节点"
    } catch { return "订阅失败：\(error.localizedDescription)" }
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
        while !Task.isCancelled { await self?.refresh(); try? await Task.sleep(nanoseconds: 1_000_000_000) }
      }
    } else if status == .disconnected || status == .invalid { statsText = "" }
  }

  private var lanesString: String {
    lanes.map { "\($0.name)\u{1f}\($0.server)\u{1f}\($0.password)\u{1f}\($0.sni)\u{1f}\($0.paths)" }.joined(separator: "\n")
  }

  func connect() async {
    guard !busy else { return }
    busy = true; defer { busy = false }; problem = nil; save()
    guard let node = activeNode, !node.server.isEmpty, !node.password.isEmpty else {
      problem = "请先添加节点（服务器和密钥不能为空）"; return
    }
    do {
      let manager = self.manager ?? NETunnelProviderManager()
      let proto = NETunnelProviderProtocol()
      proto.providerBundleIdentifier = (Bundle.main.bundleIdentifier ?? "") + ".tunnel"
      proto.serverAddress = "Marmot"
      proto.providerConfiguration = [
        Shared.serverKey: node.server, Shared.passwordKey: node.password,
        Shared.sniKey: node.sni, Shared.rulesKey: rules,
        Shared.domesticKey: domestic, Shared.lanesKey: lanesString,
      ]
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
    if let s = await send("stats") { statsText = s }
    if let l = await send("logs"), !l.isEmpty { log = l }
  }

  func probeName(_ host: String) -> String {
    RustCore.probeName(host.trimmingCharacters(in: .whitespacesAndNewlines).lowercased())
  }

  /// Convert common rule list lines (Clash/domain/cidr/pure domains) into
  /// the core wire format and append them to the rule editor.
  func addRuleList(_ text: String, verdict: String) -> Int {
    var lines: [String] = []
    for raw in text.split(whereSeparator: { $0.isNewline }) {
      let line = raw.trimmingCharacters(in: .whitespaces)
      if line.isEmpty || line.hasPrefix("#") || line.hasPrefix("!") { continue }
      var kind = "suffix"
      var value = line
      let parts = line.split(separator: ",").map { $0.trimmingCharacters(in: .whitespaces) }
      if parts.count >= 2 {
        let head = parts[0].uppercased()
        if head == "DOMAIN-SUFFIX" { kind = "suffix"; value = parts[1] }
        else if head == "DOMAIN" { kind = "exact"; value = parts[1] }
        else if head == "DOMAIN-KEYWORD" { kind = "keyword"; value = parts[1] }
        else if head == "IP-CIDR" || head == "IP-CIDR6" { kind = "cidr"; value = parts[1] }
        else { continue }
      } else if line.contains(":") && line.contains("/") {
        kind = "cidr"; value = line
      } else if line.hasPrefix("domain:") { kind = "suffix"; value = String(line.dropFirst(7)) }
      else if line.hasPrefix("full:") { kind = "exact"; value = String(line.dropFirst(5)) }
      value = value.trimmingCharacters(in: .whitespaces).lowercased()
      if value.isEmpty || value.contains("|") { continue }
      lines.append("\(kind)|\(value)|\(verdict)")
    }
    if !lines.isEmpty {
      if !rules.isEmpty && !rules.hasSuffix("\n") { rules += "\n" }
      rules += lines.joined(separator: "\n")
      save()
    }
    return lines.count
  }
}
