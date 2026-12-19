import Foundation

// UniFFI objects wrap a Rust `Arc` whose methods lock internally, so they are
// safe to use from any thread; the generated records are plain values.
// Declared here so background work can capture them without Swift 6 warnings.
extension ControlPlaneFacade: @unchecked Sendable {}
extension SubscriptionImportOptions: @unchecked Sendable {}
extension GeoDataSources: @unchecked Sendable {}
