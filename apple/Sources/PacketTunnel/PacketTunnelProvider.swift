import Foundation
import Network
import NetworkExtension
import os.log
import AetherKit

/// Thin PacketTunnel shell (SPEC §6.1): configures TUN interface, discovers
/// `utun` fd without KVC, monitors `defaultPath` and memory footprint, and
/// delegates all data-plane work to `DataPlaneFacade` in Rust.
final class PacketTunnelProvider: NEPacketTunnelProvider {
    private let logger = Logger(subsystem: "com.X7C6U5RBVY.bombx.packet-tunnel", category: "tunnel")
    private var facade: DataPlaneFacade?
    private var watchdog: MemoryWatchdog?
    private var pathObservation: NSKeyValueObservation?

    override func startTunnel(
        options: [String: NSObject]?,
        completionHandler: @escaping (Error?) -> Void
    ) {
        let greeting = helloFacade()
        logger.info("BombX PacketTunnel starting: \(greeting, privacy: .public)")

        let isCellular = defaultPath?.isExpensive ?? false
        let mtu: NSNumber = isCellular ? 1400 : 1500

        let settings = NEPacketTunnelNetworkSettings(tunnelRemoteAddress: "172.19.0.2")
        settings.mtu = mtu
        let ipv4 = NEIPv4Settings(addresses: ["172.19.0.1"], subnetMasks: ["255.255.255.252"])
        ipv4.includedRoutes = [NEIPv4Route.default()]
        settings.ipv4Settings = ipv4
        let dns = NEDNSSettings(servers: ["172.19.0.2"])
        dns.matchDomains = [""]
        settings.dnsSettings = dns

        setTunnelNetworkSettings(settings) { [weak self] error in
            guard let self else { return }
            if let error {
                self.logger.error("Failed to apply tunnel network settings: \(error.localizedDescription, privacy: .public)")
                completionHandler(error)
                return
            }

            guard let containerURL = FileManager.default.containerURL(
                forSecurityApplicationGroupIdentifier: AetherSharedConstants.appGroupIdentifier
            ) else {
                completionHandler(NSError(domain: "BombX", code: 1, userInfo: [NSLocalizedDescriptionKey: "Missing App Group container"]))
                return
            }

            let sharedDirURL = containerURL.appendingPathComponent("shared", isDirectory: true)
            try? FileManager.default.createDirectory(at: sharedDirURL, withIntermediateDirectories: true)
            let sharedDir = sharedDirURL.path
            let ipcEndpoint = containerURL.appendingPathComponent("ipc.sock").path
            let tunFd = UtunFileDescriptor.find() ?? 0

            do {
                let dp = try DataPlaneFacade.startWithTunFd(
                    tunFd: tunFd,
                    sharedDir: sharedDir,
                    ipcEndpoint: ipcEndpoint,
                    isMobileConstrained: true
                )
                self.facade = dp

                self.pathObservation = self.observe(\.defaultPath, options: [.new]) { [weak self] provider, _ in
                    guard let self, let dp = self.facade else { return }
                    let cellular = provider.defaultPath?.isExpensive ?? false
                    let newMtu: UInt32 = cellular ? 1400 : 1500
                    try? dp.notifyNetworkChanged(
                        interfaceName: "default",
                        isCellular: cellular,
                        mtu: newMtu
                    )
                }

                let wd = MemoryWatchdog { [weak self] level in
                    self?.facade?.notifyMemoryPressure(level: level)
                }
                self.watchdog = wd
                wd.start()

                self.logger.info("BombX PacketTunnel active (tunFd=\(tunFd))")
                completionHandler(nil)
            } catch {
                self.logger.error("Failed to start DataPlaneFacade: \(error.localizedDescription, privacy: .public)")
                completionHandler(error)
            }
        }
    }

    override func stopTunnel(
        with reason: NEProviderStopReason,
        completionHandler: @escaping () -> Void
    ) {
        pathObservation?.invalidate()
        pathObservation = nil
        watchdog?.stop()
        watchdog = nil
        try? facade?.stop()
        facade = nil
        logger.info("BombX PacketTunnel stopped")
        completionHandler()
    }
}
