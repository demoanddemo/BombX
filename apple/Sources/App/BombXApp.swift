import SwiftUI
import AetherKit

@main
struct BombXApp: App {
    var body: some Scene {
        WindowGroup {
            ContentView()
        }
    }
}

struct ContentView: View {
    var body: some View {
        VStack(spacing: 12) {
            Text(AetherSharedConstants.appName)
                .font(.title)
            Text(helloFacade())
                .font(.footnote)
                .foregroundStyle(.secondary)
        }
        .padding()
    }
}
