import SwiftUI
import NetworkExtension

struct ContentView: View {
  @EnvironmentObject private var model: TunnelModel

  var body: some View {
    TabView {
      DashboardView().tabItem { Label("仪表盘", systemImage: "gauge") }
      NodesView().tabItem { Label("节点", systemImage: "server.rack") }
      RulesView().tabItem { Label("分流", systemImage: "arrow.triangle.branch") }
      LogsView().tabItem { Label("日志", systemImage: "doc.text") }
    }
    .tint(.orange)
  }
}

private func statInt(_ text: String, _ key: String) -> Int {
  guard let data = text.data(using: .utf8),
        let obj = try? JSONSerialization.jsonObject(with: data) as? [String: Any] else { return 0 }
  if let n = obj[key] as? NSNumber { return n.intValue }
  return 0
}

private func statDouble(_ text: String, _ key: String) -> Double {
  guard let data = text.data(using: .utf8),
        let obj = try? JSONSerialization.jsonObject(with: data) as? [String: Any] else { return 0 }
  if let n = obj[key] as? NSNumber { return n.doubleValue }
  return 0
}

private func statDict(_ text: String, _ key: String) -> [String: Any] {
  guard let data = text.data(using: .utf8),
        let obj = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
        let d = obj[key] as? [String: Any] else { return [:] }
  return d
}

private func statusLabel(_ s: NEVPNStatus) -> String {
  switch s {
  case .connected: return "已连接"
  case .connecting: return "连接中…"
  case .reasserting: return "重连中…"
  case .disconnecting: return "断开中…"
  default: return "未连接"
  }
}

struct DashboardView: View {
  @EnvironmentObject private var model: TunnelModel
  private var isOn: Bool { model.connected || model.status == .connecting || model.status == .reasserting }
  private func setOn(_ v: Bool) {
    if v { Task { await model.connect() } } else { model.disconnect() }
  }

  var body: some View {
    NavigationStack {
      Form {
        Section("连接") {
          Toggle(isOn: Binding(get: { isOn }, set: { setOn($0) })) {
            VStack(alignment: .leading) {
              Text("Marmot 隧道")
              Text(statusLabel(model.status) + " · " + (model.activeNode?.name ?? "无节点"))
                .font(.footnote).foregroundStyle(.secondary)
            }
          }
          .disabled(model.busy || model.activeNode == nil)
          if let p = model.problem { Text(p).font(.footnote).foregroundStyle(.red) }
        }
        Section("当前节点") {
          if let n = model.activeNode {
            LabeledContent("名称", value: n.name.isEmpty ? "节点" : n.name)
            LabeledContent("地址", value: n.server)
            LabeledContent("SNI", value: n.sni)
            LabeledContent("路径", value: "\(n.paths)")
          } else { Text("还没有节点，去「节点」页添加").foregroundStyle(.secondary) }
        }
        Section("链路") {
          LabeledContent("延迟", value: String(format: "%.1f ms", statDouble(model.statsText, "rtt_ms")))
          LabeledContent("丢包", value: String(format: "%.2f %", statDouble(model.statsText, "loss_pct")))
          LabeledContent("带宽", value: String(format: "%.2f Mbps", statDouble(model.statsText, "btlbw_mbps")))
          LabeledContent("路径 / 通道", value: "\(statInt(model.statsText, "paths")) / \(statInt(model.statsText, "lanes"))")
          LabeledContent("TCP 流 / 直连", value: "\(statInt(model.statsText, "flows")) / \(statInt(model.statsText, "directs"))")
          LabeledContent("TUN 收 / 发", value: "\(statInt(model.statsText, "tun_in")) / \(statInt(model.statsText, "tun_out"))")
        }
        Section("DNS 规则台") {
          let d = statDict(model.statsText, "dns")
          LabeledContent("DNS 询问", value: "\(d["questions"] ?? 0)")
          LabeledContent("直连 / 拦截 / 通过", value: "\(d["direct"] ?? 0) / \(d["blocked"] ?? 0) / \(d["passed"] ?? 0)")
          if let ds = model.statsText.data(using: .utf8),
             let obj = try? JSONSerialization.jsonObject(with: ds) as? [String: Any],
             let arr = obj["dns_decisions"] as? [[String: Any]] {
            ForEach(Array(arr.prefix(5).enumerated()), id: \.offset) { _, row in
              Text("\((row["name"] as? String) ?? "") → \((row["verdict"] as? String) ?? "")")
                .font(.caption).lineLimit(1)
            }
          }
        }
        Section("关于") {
          LabeledContent("版本", value: "Marmot Rust " + model.version)
        }
      }
      .navigationTitle("Marmot")
      .refreshable { await model.refresh() }
    }
  }
}

struct NodesView: View {
  @EnvironmentObject private var model: TunnelModel
  @State private var showingEditor = false
  @State private var draft = NodeConfig()
  @State private var linkText = ""
  @State private var subURL = ""
  @State private var subMessage = ""
  @State private var showingLane = false
  @State private var laneDraft = LaneConfig()

  var body: some View {
    NavigationStack {
      List {
        Section("节点（\(model.nodes.count)）") {
          ForEach(model.nodes) { n in
            HStack {
              Button {
                model.selectedID = n.id; model.save()
              } label: {
                VStack(alignment: .leading) {
                  Text(n.name.isEmpty ? n.server : n.name).font(.body)
                  Text(n.server).font(.caption).foregroundStyle(.secondary)
                }
              }
              .buttonStyle(.plain)
              Spacer()
              if model.selectedID == n.id { Image(systemName: "checkmark.circle.fill").foregroundStyle(.orange) }
            }
            .swipeActions {
              Button(role: .destructive) { model.delete(n) } label: { Label("删除", systemImage: "trash") }
              Button { draft = n; showingEditor = true } label: { Label("编辑", systemImage: "pencil") }.tint(.blue)
            }
          }
        }
        Section("导入 tsubasa://") {
          TextField("tsubasa://…", text: $linkText).textInputAutocapitalization(.never).autocorrectionDisabled()
          Button("导入链接") { if model.importLink(linkText) { linkText = "" } }
        }
        Section("订阅") {
          TextField("https://…", text: $subURL).textInputAutocapitalization(.never).autocorrectionDisabled()
          Button("拉取订阅") {
            Task { subMessage = await model.fetchSubscription(subURL) }
          }
          if !subMessage.isEmpty { Text(subMessage).font(.footnote).foregroundStyle(.secondary) }
        }
        Section("通道（\(model.lanes.count)）") {
          ForEach(model.lanes) { l in
            VStack(alignment: .leading) {
              Text(l.name).font(.body)
              Text(l.server).font(.caption).foregroundStyle(.secondary)
            }
            .swipeActions { Button(role: .destructive) { model.deleteLane(l) } label: { Label("删除", systemImage: "trash") } }
          }
          Button("新建通道") {
            let base = model.activeNode ?? NodeConfig()
            laneDraft = LaneConfig(name: "lane", server: base.server, password: base.password, sni: base.sni, paths: 2)
            showingLane = true
          }
        }
      }
      .toolbar {
        ToolbarItem(placement: .topBarTrailing) {
          Button { draft = NodeConfig(); showingEditor = true } label: { Image(systemName: "plus") }
        }
      }
      .sheet(isPresented: $showingEditor) {
        NodeEditor(node: draft) { n in model.addOrUpdate(n) }
      }
      .sheet(isPresented: $showingLane) {
        LaneEditor(lane: laneDraft) { l in model.addLane(l) }
      }
      .navigationTitle("节点")
    }
  }
}

struct NodeEditor: View {
  @Environment(\.dismiss) private var dismiss
  @State var node: NodeConfig
  let onSave: (NodeConfig) -> Void

  var body: some View {
    NavigationStack {
      Form {
        TextField("名称", text: $node.name)
        TextField("host:port", text: $node.server).textInputAutocapitalization(.never).autocorrectionDisabled()
        SecureField("连接密钥", text: $node.password).textInputAutocapitalization(.never).autocorrectionDisabled()
        TextField("TLS SNI", text: $node.sni).textInputAutocapitalization(.never).autocorrectionDisabled()
        Stepper("路径 \(node.paths)", value: $node.paths, in: 1...8)
      }
      .navigationTitle("编辑节点")
      .toolbar {
        ToolbarItem(placement: .cancellationAction) { Button("取消") { dismiss() } }
        ToolbarItem(placement: .confirmationAction) { Button("保存") { onSave(node); dismiss() } }
      }
    }
  }
}

struct LaneEditor: View {
  @Environment(\.dismiss) private var dismiss
  @State var lane: LaneConfig
  let onSave: (LaneConfig) -> Void

  var body: some View {
    NavigationStack {
      Form {
        TextField("通道名（规则里写这个名字）", text: $lane.name).textInputAutocapitalization(.never)
        TextField("host:port", text: $lane.server).textInputAutocapitalization(.never).autocorrectionDisabled()
        SecureField("连接密钥", text: $lane.password).textInputAutocapitalization(.never).autocorrectionDisabled()
        TextField("TLS SNI", text: $lane.sni).textInputAutocapitalization(.never).autocorrectionDisabled()
        Stepper("路径 \(lane.paths)", value: $lane.paths, in: 1...8)
      }
      .navigationTitle("新建通道")
      .toolbar {
        ToolbarItem(placement: .cancellationAction) { Button("取消") { dismiss() } }
        ToolbarItem(placement: .confirmationAction) {
          Button("保存") { lane.name = lane.name.trimmingCharacters(in: .whitespaces); onSave(lane); dismiss() }
            .disabled(lane.name.isEmpty || lane.server.isEmpty || lane.password.isEmpty)
        }
      }
    }
  }
}

struct RulesView: View {
  @EnvironmentObject private var model: TunnelModel
  @State private var host = ""
  @State private var probe = ""
  @State private var listURL = ""
  @State private var verdict = "proxy"
  @State private var listMessage = ""

  var body: some View {
    NavigationStack {
      Form {
        Section("出站模式") {
          Picker("家乡国家（登记网段直连）", selection: $model.domestic) {
            Text("中国 CN").tag("cn")
            Text("日本 JP").tag("jp")
            Text("美国 US").tag("us")
            Text("不设（全部经隧道）").tag("none")
          }
          .onChange(of: model.domestic) { _ in model.save() }
          Text("规则模式：该国家登记网段的 TCP 直连，其余经隧道；全局模式由节点/规则决定。")
            .font(.footnote).foregroundStyle(.secondary)
        }
        Section("域名 / CIDR 规则") {
          TextEditor(text: $model.rules)
            .font(.system(.caption, design: .monospaced))
            .textInputAutocapitalization(.never).autocorrectionDisabled()
            .frame(minHeight: 140)
          Button("保存规则") { model.save() }
          Text("每行：suffix|example.com|direct / exact|host|proxy / keyword|ads|block / cidr|1.2.3.0/24|direct；通道名也可作动作")
            .font(.footnote).foregroundStyle(.secondary)
        }
        Section("DNS 规则台 · names.probe") {
          TextField("example.com", text: $host).textInputAutocapitalization(.never).autocorrectionDisabled()
          HStack {
            Button("查询规则") {
              let h = host.lowercased()
              if h.contains("|") || h.isEmpty { probe = ""; return }
              probe = model.rules.contains(h) ? "规则文本里有包含该名字的行" : "规则文本未直接包含（由核心按后缀/关键词匹配）"
            }
            Spacer()
            Button("names.probe") {
              let r = model.probeName(host)
              if let d = r.data(using: .utf8),
                 let o = try? JSONSerialization.jsonObject(with: d) as? [String: Any] {
                let ok = (o["ok"] as? Bool) ?? false
                let addrs = (o["addrs"] as? [String])?.joined(separator: ", ") ?? ""
                probe = ok ? "\(host) → \((o["domestic"] as? Bool) == true ? "国内解析（直连候选）" : "海外解析（经隧道）") · \(addrs)" : "\(host) → 失败 \(o["error"] ?? "")"
              } else { probe = r }
            }
          }
          if !probe.isEmpty { Text(probe).font(.footnote) }
        }
        Section("自定义规则集（按 URL 自动拉取）") {
          TextField("https://…", text: $listURL).textInputAutocapitalization(.never).autocorrectionDisabled()
          Picker("走向", selection: $verdict) {
            Text("直连").tag("direct")
            Text("隧道").tag("proxy")
            Text("拦截").tag("block")
          }
          Button("拉取并加入规则") {
            Task {
              guard let u = URL(string: listURL) else { listMessage = "链接无效"; return }
              do {
                let (data, _) = try await URLSession.shared.data(from: u)
                let text = String(data: data, encoding: .utf8) ?? ""
                let n = model.addRuleList(text, verdict: verdict)
                listMessage = "加入 \(n) 条规则"
              } catch { listMessage = "失败：\(error.localizedDescription)" }
            }
          }
          if !listMessage.isEmpty { Text(listMessage).font(.footnote).foregroundStyle(.secondary) }
          Text("支持 Clash DOMAIN/DOMAIN-SUFFIX/DOMAIN-KEYWORD/IP-CIDR、纯域名、dnsmasq domain:/full:；按输入时拉取并保存到规则文本。")
            .font(.footnote).foregroundStyle(.secondary)
        }
      }
      .navigationTitle("分流")
    }
  }
}

struct LogsView: View {
  @EnvironmentObject private var model: TunnelModel
  var body: some View {
    NavigationStack {
      ScrollView {
        Text(model.log.isEmpty ? "连接后核心日志显示在这里" : model.log)
          .font(.system(.caption2, design: .monospaced))
          .frame(maxWidth: .infinity, alignment: .leading)
          .padding()
          .textSelection(.enabled)
      }
      .navigationTitle("日志")
      .toolbar {
        ToolbarItem(placement: .topBarTrailing) { Button("刷新") { Task { await model.refresh() } } }
      }
    }
  }
}
