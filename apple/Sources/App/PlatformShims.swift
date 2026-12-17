import SwiftUI

// Small macOS stand-ins for iOS-only types the shared views mention, so one
// set of SwiftUI sources builds for both platforms (M4.9). They carry no
// behaviour: every use is already inside `#if os(iOS)` or is a no-op on Mac.
#if os(macOS)
enum UIImpactFeedbackGenerator {
    enum FeedbackStyle {
        case light, medium, heavy, soft, rigid
    }
}

enum UINotificationFeedbackGenerator {
    enum FeedbackType {
        case success, warning, error
    }
}
#endif
