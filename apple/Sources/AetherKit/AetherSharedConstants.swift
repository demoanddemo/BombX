import Foundation

/// Pure Swift helpers shared by App and PacketTunnel.
/// Per FACADE_API §3, AetherKit MUST NOT import AetherCoreApp or AetherCoreTunnel.
public enum AetherSharedConstants {
    public static let appName = "BombX"
    public static let appGroupIdentifier = "group.com.X7C6U5RBVY.bombx.shared"
    public static let appBundleIdentifier = "com.X7C6U5RBVY.bombx"
    public static let packetTunnelBundleIdentifier = "com.X7C6U5RBVY.bombx.packet-tunnel"
}
