import Foundation

enum RustCore {
  static func start(server: String, password: String, sni: String, rules: String, paths: Int32 = 1) -> Int32 {
    server.withCString { s in
      password.withCString { p in
        sni.withCString { n in
          rules.withCString { r in
            ym_start(s, p, n, r, paths)
          }
        }
      }
    }
  }
  static func startEx(server: String, password: String, sni: String, rules: String, paths: Int32 = 1, domestic: String = "cn", lanes: String = "", fallback: String = "") -> Int32 {
    server.withCString { s in
      password.withCString { p in
        sni.withCString { n in
          rules.withCString { r in
            domestic.withCString { d in
              lanes.withCString { l in
                fallback.withCString { f in
                  ym_start_ex(s, p, n, r, paths, d, l, f)
                }
              }
            }
          }
        }
      }
    }
  }
  static var version: String { String(cString: ym_version()) }
  static var error: String { String(cString: ym_error()) }
  static var logs: String { String(cString: ym_logs()) }
  static var stats: String { String(cString: ym_stats()) }
  static func probeName(_ host: String) -> String {
    host.withCString { h in String(cString: ym_probe_name(h)) }
  }
}
