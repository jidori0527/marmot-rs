import Darwin
import Foundation
import Network
import Security

/// Loopback UDP -> TLS framed relay for the TCP/TLS fallback path, the same
/// framing as Android's LocalTlsRelay. The Rust core speaks its normal
/// QUIC-look datagrams to `127.0.0.1:<localPort>`; this relay carries each
/// datagram as a length-prefixed message over TLS to the node's relay.
final class LocalTlsRelay {
  private let host: String
  private let port: UInt16
  private let queue = DispatchQueue(label: "marmot.tlsrelay")
  private var fd: Int32 = -1
  private(set) var localPort: UInt16 = 0
  private var conn: NWConnection?
  private var client = sockaddr_in()
  private var running = false

  init(host: String, port: UInt16) {
    self.host = host
    self.port = port
  }

  func start() {
    fd = socket(AF_INET, SOCK_DGRAM, 0)
    guard fd >= 0 else { return }
    var a = sockaddr_in()
    a.sin_family = sa_family_t(AF_INET)
    a.sin_addr.s_addr = inet_addr("127.0.0.1")
    a.sin_port = 0
    _ = withUnsafePointer(to: &a) { p in
      p.withMemoryRebound(to: sockaddr.self, capacity: 1) { bind(fd, $0, socklen_t(MemoryLayout<sockaddr_in>.size)) }
    }
    var got = sockaddr_in()
    var len = socklen_t(MemoryLayout<sockaddr_in>.size)
    _ = withUnsafeMutablePointer(to: &got) { p in
      p.withMemoryRebound(to: sockaddr.self, capacity: 1) { getsockname(fd, $0, &len) }
    }
    localPort = UInt16(bigEndian: got.sin_port)

    let tls = NWProtocolTLS.Options()
    sec_protocol_options_set_verify_block(tls.securityProtocolOptions, { _, _, complete in
      complete(true)
    }, queue)
    let params = NWParameters(tls: tls, tcp: NWProtocolTCP.Options())
    params.allowLocalEndpointReuse = true
    guard let p = NWEndpoint.Port(rawValue: port) else { return }
    let c = NWConnection(host: NWEndpoint.Host(host), port: p, using: params)
    conn = c
    running = true
    c.stateUpdateHandler = { [weak self] state in
      if case .ready = state { self?.receive() }
    }
    c.start(queue: queue)
    DispatchQueue.global(qos: .userInitiated).async { [weak self] in self?.udpLoop() }
  }

  private func udpLoop() {
    var buf = [UInt8](repeating: 0, count: 65535)
    while running {
      var from = sockaddr_in()
      var len = socklen_t(MemoryLayout<sockaddr_in>.size)
      let cap = buf.count
      let n = buf.withUnsafeMutableBytes { raw -> Int in
        let b = raw.bindMemory(to: UInt8.self).baseAddress
        return withUnsafeMutablePointer(to: &from) { p in
          p.withMemoryRebound(to: sockaddr.self, capacity: 1) { addr in
            recvfrom(fd, b, cap, 0, addr, &len)
          }
        }
      }
      if n > 0 {
        client = from
        var frame = Data()
        frame.append(UInt8((n >> 8) & 0xff))
        frame.append(UInt8(n & 0xff))
        frame.append(contentsOf: buf[0..<n])
        conn?.send(content: frame, completion: .contentProcessed { _ in })
      }
    }
  }

  private func receive() {
    conn?.receive(minimumIncompleteLength: 2, maximumLength: 2) { [weak self] data, _, _, _ in
      guard let self, let h = data, h.count == 2 else { return }
      let n = Int(h[0]) << 8 | Int(h[1])
      if n == 0 { self.receive(); return }
      self.conn?.receive(minimumIncompleteLength: n, maximumLength: n) { [weak self] body, _, _, _ in
        guard let self else { return }
        if let body, !body.isEmpty { self.sendToClient(body) }
        self.receive()
      }
    }
  }

  private func sendToClient(_ data: Data) {
    var to = client
    _ = data.withUnsafeBytes { raw in
      withUnsafePointer(to: &to) { p in
        p.withMemoryRebound(to: sockaddr.self, capacity: 1) { addr in
          sendto(fd, raw.baseAddress, data.count, 0, addr, socklen_t(MemoryLayout<sockaddr_in>.size))
        }
      }
    }
  }

  func stop() {
    running = false
    conn?.cancel()
    conn = nil
    if fd >= 0 { close(fd); fd = -1 }
  }
}
