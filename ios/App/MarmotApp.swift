import SwiftUI

@main
struct MarmotApp: App {
  @StateObject private var model = TunnelModel()
  var body: some Scene {
    WindowGroup {
      ContentView().environmentObject(model).task { await model.load() }
    }
  }
}
