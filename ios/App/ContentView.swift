import SwiftUI

struct ContentView: View {
  @EnvironmentObject private var model: TunnelModel
  @State private var showRules = false

  var body: some View {
    NavigationStack {
      Form {
        Section("节点") {
          TextField("服务器 (host:port)", text: $model.server)
            .textInputAutocapitalization(.never).autocorrectionDisabled()
          SecureField("连接密钥", text: $model.password)
            .textInputAutocapitalization(.never).autocorrectionDisabled()
          TextField("TLS SNI", text: $model.sni)
            .textInputAutocapitalization(.never).autocorrectionDisabled()
        }
        Section {
          Toggle(isOn: Binding(get: { on }, set: { turn($0) })) {
            VStack(alignment: .leading, spacing: 2) {
              Text("Marmot 隧道")
              Text(statusText).font(.footnote).foregroundStyle(.secondary)
            }
          }
          .disabled(model.busy || model.server.isEmpty || model.password.isEmpty)
          if let p = model.problem { Text(p).font(.footnote).foregroundStyle(.red) }
        }
        if model.connected {
          Section("状态") {
            Text(model.stats.isEmpty ? "等待统计…" : model.stats)
              .font(.system(.caption, design: .monospaced))
          }
        }
        Section("规则") {
          Button(showRules ? "收起规则" : "编辑规则") { showRules.toggle() }
          if showRules {
            TextEditor(text: $model.rules)
              .font(.system(.caption, design: .monospaced))
              .autocorrectionDisabled().textInputAutocapitalization(.never)
              .frame(minHeight: 140)
            Text("每行：suffix|example.com|direct / exact|host|proxy / keyword|ads|block / cidr|1.2.3.0/24|direct")
              .font(.footnote).foregroundStyle(.secondary)
          }
        }
        if !model.log.isEmpty {
          Section("日志") {
            Text(model.log).font(.system(.caption2, design: .monospaced)).textSelection(.enabled)
          }
        }
        Section { Text("Marmot Rust " + model.version).font(.footnote).foregroundStyle(.secondary) }
      }
      .navigationTitle("Marmot")
    }
  }
  private var on: Bool {
    switch model.status { case .connected, .connecting, .reasserting: return true; default: return false }
  }
  private var statusText: LocalizedStringKey {
    switch model.status {
    case .connected: return "已连接"
    case .connecting: return "连接中…"
    case .reasserting: return "重连中…"
    case .disconnecting: return "断开中…"
    default: return "未连接"
    }
  }
  private func turn(_ on: Bool) {
    if on { Task { await model.connect() } } else { model.disconnect() }
  }
}
