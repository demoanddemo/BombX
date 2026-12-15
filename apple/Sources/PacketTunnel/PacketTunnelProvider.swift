import NetworkExtension
import os.log
import AetherKit

final class PacketTunnelProvider: NEPacketTunnelProvider {
    private let logger = Logger(subsystem: "com.X7C6U5RBVY.bombx.packet-tunnel", category: "tunnel")

    override func startTunnel(
        options: [String: NSObject]?,
        completionHandler: @escaping (Error?) -> Void
    ) {
        let greeting = helloFacade()
        logger.info("BombX PacketTunnel started: \(greeting, privacy: .public)")
        completionHandler(nil)
    }

    override func stopTunnel(
        with reason: NEProviderStopReason,
        completionHandler: @escaping () -> Void
    ) {
        logger.info("BombX PacketTunnel stopped")
        completionHandler()
    }
}
