import Foundation
import NetworkExtension
import os

final class PacketTunnelProvider: NEPacketTunnelProvider {
  private let log = Logger(subsystem: "marmot", category: "tunnel")
  private var reading = false
  private var relay: LocalTlsRelay?
  private var outTimer: DispatchSourceTimer?
  private let outQueue = DispatchQueue(label: "marmot.out")
  private let readQueue = DispatchQueue(label: "marmot.in")

  override func startTunnel(options: [String: NSObject]?, completionHandler: @escaping (Error?) -> Void) {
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
    DispatchQueue.global(qos: .userInitiated).async { [weak self] in
      guard let self else { return }
      // Install the tunnel settings first: NetworkExtension may withhold the
      // extension's own network until the tunnel interface exists. Starting
      // the core before this point made the UDP handshake time out with no
      // logs, because no packet ever reached the node.
      self.applySettings { error in
        if let error {
          completionHandler(error)
          return
        }
        let hostPort = server.split(separator: ":").first.map(String.init) ?? server
        let r = LocalTlsRelay(host: hostPort, port: 8443)
        r.start()
        self.relay = r
        let fallback = r.localPort > 0 ? "127.0.0.1:\(r.localPort)" : ""
        if ym_start_ex(server, password, sni, rules, Int32(paths), domestic, lanes, fallback) != 0 {
          self.relay?.stop(); self.relay = nil
          completionHandler(NSError(domain: "marmot", code: 2, userInfo: [NSLocalizedDescriptionKey: String(cString: ym_error())]))
          return
        }
        let ready = ym_wait_ready(25000)
        if ready != 1 {
          let why = ready == 0 ? "连接超时" : String(cString: ym_error())
          ym_stop()
          self.relay?.stop(); self.relay = nil
          completionHandler(NSError(domain: "marmot", code: 3, userInfo: [NSLocalizedDescriptionKey: why]))
          return
        }
        self.reading = true
        self.readLoop()
        self.startOutLoop()
        completionHandler(nil)
      }
    }
  }

  private func applySettings(done: @escaping (Error?) -> Void) {
    let settings = NEPacketTunnelNetworkSettings(tunnelRemoteAddress: "10.9.0.1")
    let v4 = NEIPv4Settings(addresses: ["10.9.0.2"], subnetMasks: ["255.255.255.0"])
    v4.includedRoutes = [NEIPv4Route.default()]
    settings.ipv4Settings = v4
    let dns = NEDNSSettings(servers: ["1.1.1.1"])
    dns.matchDomains = [""]
    settings.dnsSettings = dns
    settings.mtu = NSNumber(value: 1400)
    setTunnelNetworkSettings(settings, completionHandler: done)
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
    timer.schedule(deadline: .now(), repeating: .milliseconds(15))
    timer.setEventHandler { [weak self] in
      guard let self, self.reading else { return }
      let buf = UnsafeMutablePointer<UInt8>.allocate(capacity: 65535)
      defer { buf.deallocate() }
      var packets: [Data] = []
      for _ in 0..<64 {
        let n = ym_take(buf, 65535)
        if n <= 0 { break }
        packets.append(Data(bytes: buf, count: Int(n)))
      }
      if !packets.isEmpty {
        self.packetFlow.writePackets(packets, withProtocols: Array(repeating: NSNumber(value: AF_INET), count: packets.count))
      }
    }
    timer.resume()
    outTimer = timer
  }

  override func stopTunnel(with reason: NEProviderStopReason, completionHandler: @escaping () -> Void) {
    reading = false
    outTimer?.cancel(); outTimer = nil
    ym_stop()
    relay?.stop(); relay = nil
    completionHandler()
  }

  override func handleAppMessage(_ messageData: Data, completionHandler: ((Data?) -> Void)?) {
    guard let text = String(data: messageData, encoding: .utf8) else { completionHandler?(nil); return }
    switch text {
    case "stats": completionHandler?(Data(String(cString: ym_stats()).utf8))
    case "logs": completionHandler?(Data(String(cString: ym_logs()).utf8))
    case "flows", "decisions", "hosts", "appTraffic": completionHandler?(Data("[]".utf8))
    default: completionHandler?(nil)
    }
  }
}
