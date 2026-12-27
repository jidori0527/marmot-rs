import Foundation
import Network
import NetworkExtension
import os

final class PacketTunnelProvider: NEPacketTunnelProvider {
  private let log = Logger(subsystem: "marmot", category: "tunnel")
  private var reading = false
  private var autoReport = true
  private var relay: LocalTlsRelay?
  private var outTimer: DispatchSourceTimer?
  private var watchTimer: DispatchSourceTimer?
  private var statsTimer: DispatchSourceTimer?
  private var statsWritten: [String: String] = [:]
  private var pathMonitor: NWPathMonitor?
  private let outQueue = DispatchQueue(label: "marmot.out")
  private let readQueue = DispatchQueue(label: "marmot.in")
  private var trace: [String] = []
  private let traceLock = NSLock()

  private func note(_ s: String) {
    traceLock.lock()
    trace.append("tunnel: \(s)")
    if trace.count > 80 { trace.removeFirst(trace.count - 80) }
    traceLock.unlock()
    SharedStore.appendLog("tunnel: \(s)")
  }

  override init() {
    super.init()
    note("provider init")
    note("shared group=\(SharedStore.groupID ?? "none")")
  }

  override func startTunnel(options: [String: NSObject]?, completionHandler: @escaping (Error?) -> Void) {
    note("startTunnel entered")
    guard let proto = protocolConfiguration as? NETunnelProviderProtocol,
          let conf = proto.providerConfiguration,
          let server = conf[Shared.serverKey] as? String,
          let password = conf[Shared.passwordKey] as? String
    else { completionHandler(NSError(domain: "marmot", code: 1, userInfo: [NSLocalizedDescriptionKey: "缺少配置"])); return }
    let sni = (conf[Shared.sniKey] as? String) ?? "www.cloudflare.com"
    let rules = (conf[Shared.rulesKey] as? String) ?? ""
    let domestic = (conf[Shared.domesticKey] as? String) ?? "cn"
    let lanes = (conf[Shared.lanesKey] as? String) ?? ""
    let paths = (conf["paths"] as? Int) ?? 1
    let mtu = min(max((conf["mtu"] as? Int) ?? 1400, 576), 1500)
    let fec = (conf["fec"] as? Bool) ?? true
    let look = (conf["look"] as? String) ?? "quic"
    let transport = (conf["transport"] as? String) ?? "udp"
    self.autoReport = conf["autoReport"] as? Bool ?? true
    self.note("cfg psk=\(password.hasPrefix("psk:")) server=\(server) paths=\(paths) lanes=\(lanes.isEmpty ? 0 : lanes.components(separatedBy: "\n").filter { !$0.isEmpty }.count) rules=\(rules.count)")
    // Install the tunnel settings first, then start the blocking core on a
    // background queue. This matches the working Packet Tunnel lifecycle:
    // setTunnelNetworkSettings() is called directly in startTunnel and the
    // engine is started from its completion handler.
    self.applySettings(server: server, mtu: mtu) { [weak self] error in
      guard let self else { return }
      if let error {
        self.note("applySettings failed: \(error.localizedDescription)")
        self.upload("iOS tunnel applySettings failed: \(error.localizedDescription)")
        completionHandler(error)
        return
      }
      self.note("applySettings ok")
      DispatchQueue.global(qos: .userInitiated).async {
        let hostPort = server.split(separator: ":").first.map(String.init) ?? server
        let r = LocalTlsRelay(host: hostPort, port: 8443)
        r.start()
        self.relay = r
        let fallback = r.localPort > 0 ? "127.0.0.1:\(r.localPort)" : ""
        self.note("relay local=\(r.localPort), mtu=\(mtu) fec=\(fec) look=\(look) transport=\(transport), starting core")
        if ym_start_cfg(server, password, sni, rules, Int32(paths), domestic, lanes, fallback, Int32(mtu), fec ? 1 : 0, look, transport) != 0 {
          let why = String(cString: ym_error())
          self.note("start core failed: \(why)")
          self.upload("iOS tunnel start core failed: \(why)")
          self.relay?.stop(); self.relay = nil
          completionHandler(NSError(domain: "marmot", code: 2, userInfo: [NSLocalizedDescriptionKey: why]))
          return
        }
        let ready = ym_wait_ready(26000)
        self.note("wait_ready=\(ready)")
        if ready != 1 {
          let why = ready == 0 ? "连接超时" : String(cString: ym_error())
          let coreLog = String(cString: ym_logs())
          self.note("start failed: \(why); core log: \(coreLog)")
          self.upload("iOS tunnel not ready: \(why)", extra: coreLog)
          ym_stop()
          self.relay?.stop(); self.relay = nil
          completionHandler(NSError(domain: "marmot", code: 3, userInfo: [NSLocalizedDescriptionKey: why]))
          return
        }
        self.note("core ready")
        self.reading = true
        self.readLoop()
        self.startOutLoop()
        self.startStatsWriter()
        self.watchCore()
        self.startPathMonitor()
        completionHandler(nil)
      }
    }
  }

  private func applySettings(server: String, mtu: Int, done: @escaping (Error?) -> Void) {
    note("applying tunnel settings")
    let host = server.split(separator: ":").first.map(String.init) ?? server
    let parts = host.split(separator: ".")
    let isIPv4 = parts.count == 4 && parts.allSatisfy { Int($0) != nil }
    let settings = NEPacketTunnelNetworkSettings(tunnelRemoteAddress: isIPv4 ? host : "10.9.0.1")
    let v4 = NEIPv4Settings(addresses: ["10.9.0.2"], subnetMasks: ["255.255.255.0"])
    v4.includedRoutes = [NEIPv4Route.default()]
    if isIPv4 {
      // The server must stay outside the tunnel, like every working VPN
      // extension; otherwise its own UDP traffic can be routed back in.
      v4.excludedRoutes = [NEIPv4Route(destinationAddress: host, subnetMask: "255.255.255.255")]
    }
    settings.ipv4Settings = v4
    let v6 = NEIPv6Settings(addresses: ["fd09::2"], networkPrefixLengths: [NSNumber(value: 64)])
    v6.includedRoutes = [NEIPv6Route.default()]
    settings.ipv6Settings = v6
    let dns = NEDNSSettings(servers: ["1.1.1.1"])
    dns.matchDomains = [""]
    settings.dnsSettings = dns
    settings.mtu = NSNumber(value: mtu)
    // The working app calls this directly inside startTunnel, not via a
    // dispatched main-queue block.
    self.setTunnelNetworkSettings(settings) { error in
      self.note("setTunnelNetworkSettings returned \(error?.localizedDescription ?? "ok")")
      done(error)
    }
  }

  private func readLoop() {
    packetFlow.readPackets { [weak self] packets, _ in
      guard let self, self.reading else { return }
      for p in packets {
        p.withUnsafeBytes { raw in
          if let base = raw.bindMemory(to: UInt8.self).baseAddress { _ = ym_input(base, p.count) }
        }
      }
      self.readLoop()
    }
  }

  private func startOutLoop() {
    let timer = DispatchSource.makeTimerSource(queue: outQueue)
    // Drain a deep batch every 5 ms instead of 64 packets every 15 ms. At
    // 1400-byte MTU the old cap was ~47.8 Mbit/s; 256 packets keeps bursts
    // moving without making the timer wake 500 times per second.
    timer.schedule(deadline: .now(), repeating: .milliseconds(5))
    timer.setEventHandler { [weak self] in
      guard let self, self.reading else { return }
      let buf = UnsafeMutablePointer<UInt8>.allocate(capacity: 65535)
      defer { buf.deallocate() }
      var packets: [Data] = []
      var protocols: [NSNumber] = []
      for _ in 0..<256 {
        let n = ym_take(buf, 65535)
        if n <= 0 { break }
        let packet = Data(bytes: buf, count: Int(n))
        packets.append(packet)
        let version = packet.first.map { $0 >> 4 } ?? 4
        protocols.append(NSNumber(value: version == 6 ? AF_INET6 : AF_INET))
      }
      if !packets.isEmpty {
        self.packetFlow.writePackets(packets, withProtocols: protocols)
      }
    }
    timer.resume()
    outTimer = timer
  }

  /// Write an App Group snapshot only when its text changed: the stats
  /// timer fires every second, and rewriting five identical JSON files each
  /// time is needless wake-up and disk work (upstream keeps quiet when
  /// nothing differs).
  private func writeStatsFile(_ name: String, _ text: String) {
    if statsWritten[name] == text { return }
    statsWritten[name] = text
    SharedStore.write(name, text)
  }

  /// Write stats into the App Group every second. `sendProviderMessage` can
  /// silently fail in re-signed builds; the app's file fallback then still
  /// sees live stats instead of treating the tunnel as dead.
  private func startStatsWriter() {
    statsTimer?.cancel()
    let timer = DispatchSource.makeTimerSource(queue: .global(qos: .utility))
    timer.schedule(deadline: .now(), repeating: .seconds(1))
    timer.setEventHandler { [weak self] in
      guard let self, self.reading else { return }
      let s = String(cString: ym_stats())
      let out = s.isEmpty
        ? "{\"up\":false,\"err\":\"核心尚未启动（\(self.traceSummary())）\"}" : s
      self.writeStatsFile("stats.json", out)
      self.writeStatsFile("flows.json", String(cString: ym_flows()))
      self.writeStatsFile("decisions.json", String(cString: ym_decisions()))
      self.writeStatsFile("hosts.json", String(cString: ym_hosts()))
      self.writeStatsFile("apps.json", String(cString: ym_apps()))
      let core = String(cString: ym_logs())
      if !core.isEmpty { self.writeStatsFile("core.log", core) }
    }
    timer.resume()
    statsTimer = timer
  }

  /// Read the system's network path: when it changes (Wi-Fi to cellular, a
  /// new interface coming up) tell the core so it reconnects at once.
  private func startPathMonitor() {
    pathMonitor?.cancel()
    let mon = NWPathMonitor()
    var first = true  // the monitor reports the current path at once; skip it
    mon.pathUpdateHandler = { [weak self] path in
      if first { first = false; return }
      guard path.status == .satisfied else { return }
      self?.note("network path changed")
      ym_path_changed()
    }
    mon.start(queue: .global(qos: .utility))
    pathMonitor = mon
  }

  /// A core that ended by itself takes the VPN down with it, with its error.
  /// Upstream's iOS extension does the same (watchCore/cancelTunnelWithError).
  private func watchCore() {
    let timer = DispatchSource.makeTimerSource(queue: .global(qos: .utility))
    timer.schedule(deadline: .now() + 2, repeating: 2)
    timer.setEventHandler { [weak self] in
      guard let self, self.reading, ym_running() == 0 else { return }
      self.reading = false
      let why = String(cString: ym_error())
      self.note("core ended: \(why)")
      SharedStore.write("crash.log", "core ended: \(why.isEmpty ? "未知原因" : why)\n\(Date())")
      self.upload("iOS core ended: \(why)")
      self.cancelTunnelWithError(NSError(domain: "marmot", code: 4,
        userInfo: [NSLocalizedDescriptionKey: why.isEmpty ? "隧道核心已停止" : why]))
    }
    timer.resume()
    watchTimer = timer
  }

  override func stopTunnel(with reason: NEProviderStopReason, completionHandler: @escaping () -> Void) {
    note("stopTunnel reason=\(reason.rawValue)")
    // 1 userInitiated, 8 idleTimeout, 11 superceded, 12 userLogout, 15 sleep,
    // 16 appUpdate: normal lifecycle, not a tunnel failure.
    if reason.rawValue != 1 && reason.rawValue != 8 && reason.rawValue != 11 &&
        reason.rawValue != 12 && reason.rawValue != 15 && reason.rawValue != 16 {
      SharedStore.write("crash.log", "stopped reason=\(reason.rawValue)\n\(Date())")
      upload("iOS tunnel stopped reason=\(reason.rawValue)")
    }
    reading = false
    outTimer?.cancel(); outTimer = nil
    watchTimer?.cancel(); watchTimer = nil
    statsTimer?.cancel(); statsTimer = nil
    pathMonitor?.cancel(); pathMonitor = nil
    ym_stop()
    relay?.stop(); relay = nil
    completionHandler()
  }

  override func handleAppMessage(_ messageData: Data, completionHandler: ((Data?) -> Void)?) {
    guard let text = String(data: messageData, encoding: .utf8) else { completionHandler?(nil); return }
    // The app's speed test runs in this process (the live core is ours): the
    // JSON request asks us to fetch through the tunnel and hand back the result.
    if text.hasPrefix("{"), let obj = (try? JSONSerialization.jsonObject(with: messageData)) as? [String: Any],
       (obj["cmd"] as? String) == "fetch" {
      let addr = obj["addr"] as? String ?? ""
      let req = obj["request"] as? String ?? ""
      let maxBytes = obj["maxBytes"] as? Int ?? (1 << 20)
      let timeoutMs = obj["timeoutMs"] as? Int ?? 30000
      let tlsHost = obj["tlsHost"] as? String ?? ""
      if addr.isEmpty || req.isEmpty {
        completionHandler?(Data("{\"ok\":false,\"error\":\"bad fetch request\"}".utf8))
        return
      }
      DispatchQueue.global(qos: .utility).async { [weak self] in
        let out: String = addr.withCString { az in
          req.withCString { rz in
            tlsHost.withCString { tz in
              String(cString: ym_fetch(az, rz, Int32(clamping: maxBytes), Int32(clamping: timeoutMs), tz))
            }
          }
        }
        self?.note("fetch \(addr) -> \(out.prefix(120))")
        completionHandler?(Data(out.utf8))
      }
      return
    }
    if text.hasPrefix("setAutoReport:") {
      self.autoReport = text.hasSuffix("1")
      completionHandler?(Data("ok".utf8))
      return
    }
    switch text {
    case "stats":
      let s = String(cString: ym_stats())
      let out = s.isEmpty ? "{\"up\":false,\"err\":\"核心尚未启动（\(traceSummary())）\"}" : s
      SharedStore.write("stats.json", out)
      completionHandler?(Data(out.utf8))
    case "logs":
      traceLock.lock()
      let t = trace.joined(separator: "\n")
      traceLock.unlock()
      let core = String(cString: ym_logs())
      let all = [t, core].filter { !$0.isEmpty }.joined(separator: "\n")
      SharedStore.write("tunnel.log", all)
      completionHandler?(Data(all.utf8))
    case "flows":
      let out = String(cString: ym_flows()); SharedStore.write("flows.json", out); completionHandler?(Data(out.utf8))
    case "decisions":
      let out = String(cString: ym_decisions()); SharedStore.write("decisions.json", out); completionHandler?(Data(out.utf8))
    case "hosts":
      let out = String(cString: ym_hosts()); SharedStore.write("hosts.json", out); completionHandler?(Data(out.utf8))
    case "appTraffic":
      let out = String(cString: ym_apps()); SharedStore.write("apps.json", out); completionHandler?(Data(out.utf8))
    default: completionHandler?(nil)
    }
  }

  private func traceText() -> String {
    traceLock.lock()
    let t = trace.joined(separator: "\n")
    traceLock.unlock()
    return t
  }

  /// Upload from the extension itself. sendProviderMessage only works while the
  /// extension is alive; this catches failures and system-initiated stops.
  private func upload(_ message: String, extra: String = "") {
    guard autoReport else { return }
    let body = traceText() + (extra.isEmpty ? "" : "\n-- core --\n" + extra)
    let ver = Bundle.main.infoDictionary?["CFBundleShortVersionString"] as? String ?? "?"
    let build = Bundle.main.infoDictionary?["CFBundleVersion"] as? String ?? "?"
    let payload: [String: Any] = [
      "kind": "ios-tunnel",
      "message": message,
      "logs": String(body.suffix(6000)),
      "meta": "Marmot Rust \(ver) · iOS · tunnel",
      "platform": "ios",
      "version": ver,
      "context": [
        "app": "Marmot Rust",
        "build": build,
        "component": "PacketTunnelProvider",
        "trace_last": traceSummary(),
      ],
    ]
    guard let url = URL(string: "https://feedback.1122275.xyz/feedback"),
          let data = try? JSONSerialization.data(withJSONObject: payload) else { return }
    var req = URLRequest(url: url)
    req.httpMethod = "POST"
    req.setValue("application/json", forHTTPHeaderField: "Content-Type")
    req.httpBody = data
    let sem = DispatchSemaphore(value: 0)
    URLSession.shared.dataTask(with: req) { _, _, _ in sem.signal() }.resume()
    _ = sem.wait(timeout: .now() + 2.5)
  }

  private func traceSummary() -> String {
    traceLock.lock()
    let t = trace.last ?? ""
    traceLock.unlock()
    return t.replacingOccurrences(of: "\"", with: "'")
  }
}
