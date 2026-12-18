import Darwin
import Foundation
import Network
import NetworkExtension
import UserNotifications
import os.log
import AetherKit

/// Thin PacketTunnel shell (SPEC §6.1): configures TUN interface, bridges
/// official `NEPacketTunnelFlow` to Rust `DataPlaneFacade` via a `SOCK_DGRAM`
/// socketpair (zero KVC, guaranteed on iOS 16–27+), monitors `defaultPath`
/// and memory footprint, and delegates all data-plane work to Rust.
final class PacketTunnelProvider: NEPacketTunnelProvider {
    private let logger = Logger(subsystem: "com.X7C6U5RBVY.bombx.packet-tunnel", category: "tunnel")
    private var facade: DataPlaneFacade?
    private var watchdog: MemoryWatchdog?
    private var pathObservation: NSKeyValueObservation?
    private var powerObserver: NSObjectProtocol?

    private var bridgeFd: Int32 = -1
    private var rustFd: Int32 = -1
    private var isRunning: Bool = false

    override func startTunnel(
        options: [String: NSObject]?,
        completionHandler: @escaping (Error?) -> Void
    ) {
        let greeting = helloFacade()
        logger.info("BombX PacketTunnel starting: \(greeting, privacy: .public)")

        let sharedDefaults = UserDefaults(suiteName: AetherSharedConstants.appGroupIdentifier)
        let customMtu = sharedDefaults?.integer(forKey: "tunnel_mtu") ?? 0
        let isCellular = defaultPath?.isExpensive ?? false
        let mtu: NSNumber = customMtu >= 1280 ? NSNumber(value: customMtu) : (isCellular ? 1400 : 1500)

        // Takeover mode published by the app (M4.9): TUN takes the default
        // route; system proxy only publishes an HTTP / HTTPS proxy to the local
        // inbound, which the OS removes again when the tunnel stops.
        let takeover: TakeoverConfig = {
            guard let container = FileManager.default.containerURL(
                forSecurityApplicationGroupIdentifier: AetherSharedConstants.appGroupIdentifier
            ) else { return TakeoverConfig(mode: .tun, proxyPort: 7890) }
            return readTakeoverConfig(sharedDir: container.appendingPathComponent("shared", isDirectory: true).path)
        }()
        let systemProxyMode = takeover.mode == .systemProxy
        logger.info("BombX takeover mode: \(systemProxyMode ? "system proxy" : "tun", privacy: .public)")

        let settings = NEPacketTunnelNetworkSettings(tunnelRemoteAddress: "172.19.0.2")
        settings.mtu = mtu
        let ipv4 = NEIPv4Settings(addresses: ["172.19.0.1"], subnetMasks: ["255.255.255.252"])
        var includedRoutes: [NEIPv4Route] = [NEIPv4Route.default()]
        if sharedDefaults?.bool(forKey: "tunnel_include_10_7_0_1_32") == true {
            includedRoutes.append(NEIPv4Route(destinationAddress: "10.7.0.1", subnetMask: "255.255.255.255"))
        }
        ipv4.includedRoutes = includedRoutes
        var excludedRoutes: [NEIPv4Route] = []
        if sharedDefaults?.bool(forKey: "tunnel_exclude_0_0_0_0_31") == true {
            excludedRoutes.append(NEIPv4Route(destinationAddress: "0.0.0.0", subnetMask: "255.255.255.254"))
        }
        // Apply Shadowrocket [General] `tun-excluded-routes` synced from active .conf.
        // When native Tailscale subnet routing is enabled, do not exclude RFC1918
        // private ranges (192.168.0.0/16, 10.0.0.0/8, 172.16.0.0/12) at the iOS TUN
        // level so home soft-router subnets (e.g. 192.168.5.1) enter BombX's TUN and
        // route through Tailscale (ADR-0011).
        let tailscaleEnabled = sharedDefaults?.bool(forKey: "ts_enabled") ?? false
        let tailscaleUseSubnets = sharedDefaults?.object(forKey: "ts_use_subnets") as? Bool ?? true
        let tailscaleSubnetsActive = tailscaleEnabled && tailscaleUseSubnets
        let rfc1918Excluded: Set<String> = ["192.168.0.0/16", "10.0.0.0/8", "172.16.0.0/12"]
        if let rawExcluded = sharedDefaults?.stringArray(forKey: "conf_tun_excluded_routes") {
            for cidr in rawExcluded {
                let trimmed = cidr.trimmingCharacters(in: .whitespaces)
                if tailscaleSubnetsActive && rfc1918Excluded.contains(trimmed) {
                    continue
                }
                if let route = Self.parseIpv4CidrRoute(trimmed) {
                    excludedRoutes.append(route)
                }
            }
        }
        if !excludedRoutes.isEmpty {
            ipv4.excludedRoutes = excludedRoutes
        }
        if systemProxyMode {
            // No routes: IP traffic stays on the physical interface; only apps
            // that honour the system proxy go through BombX.
            ipv4.includedRoutes = []
            ipv4.excludedRoutes = []
            settings.ipv4Settings = ipv4
            let proxy = NEProxySettings()
            let server = NEProxyServer(address: "127.0.0.1", port: Int(takeover.proxyPort))
            proxy.httpEnabled = true
            proxy.httpServer = server
            proxy.httpsEnabled = true
            proxy.httpsServer = server
            proxy.excludeSimpleHostnames = true
            proxy.exceptionList = [
                "localhost", "*.local", "127.0.0.1", "::1",
                "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16",
            ]
            proxy.matchDomains = [""]
            settings.proxySettings = proxy
        } else {
            settings.ipv4Settings = ipv4
            if sharedDefaults?.bool(forKey: "tunnel_ipv6_enabled") == true {
                let ipv6 = NEIPv6Settings(addresses: ["fd00::1"], networkPrefixLengths: [120])
                ipv6.includedRoutes = [NEIPv6Route.default()]
                settings.ipv6Settings = ipv6
            }
            let dns = NEDNSSettings(servers: ["172.19.0.2"])
            dns.matchDomains = [""]
            settings.dnsSettings = dns
        }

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

            // Create a SOCK_DGRAM socketpair so NEPacketTunnelFlow packet boundaries
            // map 1:1 to Rust's `utun` 4-byte AF header framing on every iOS version.
            var fds: [Int32] = [-1, -1]
            guard Darwin.socketpair(AF_UNIX, SOCK_DGRAM, 0, &fds) == 0 else {
                completionHandler(NSError(domain: "BombX", code: 2, userInfo: [NSLocalizedDescriptionKey: "socketpair failed"]))
                return
            }
            var bufSize: Int32 = 262_144
            for fd in fds {
                _ = Darwin.setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &bufSize, socklen_t(MemoryLayout<Int32>.size))
                _ = Darwin.setsockopt(fd, SOL_SOCKET, SO_SNDBUF, &bufSize, socklen_t(MemoryLayout<Int32>.size))
            }
            self.bridgeFd = fds[0]
            self.rustFd = fds[1]
            self.isRunning = true

            do {
                let dp = try DataPlaneFacade.startWithTunFd(
                    tunFd: self.rustFd,
                    sharedDir: sharedDir,
                    ipcEndpoint: ipcEndpoint,
                    isMobileConstrained: Self.isMobileConstrained
                )
                dp.setScriptEventSink(sink: TunnelScriptNotifier())
                self.facade = dp

                self.startPacketFlowBridge()

                self.pathObservation = self.observe(\.defaultPath, options: [.initial, .new]) { [weak self] provider, _ in
                    guard let self, let dp = self.facade else { return }
                    let path = provider.defaultPath
                    let cellular = path?.isExpensive ?? false
                    let constrained = path?.isConstrained ?? false
                    let newMtu: UInt32 = cellular ? 1400 : 1500
                    // "<status>|<cellular>|<constrained>": the core treats a
                    // different value as a network change (smart routing).
                    let pathKey = "\(path?.status.rawValue ?? 0)|\(cellular ? 1 : 0)|\(constrained ? 1 : 0)"
                    #if os(iOS)
                    // M4.14 (ADR-0019): the Wi-Fi name drives per-network rules;
                    // all matching happens in the core. The name also joins the
                    // key so moving between two Wi-Fi networks counts as a change.
                    Self.fetchWifiName(cellular: cellular) { ssid in
                        dp.notifyWifi(ssid: ssid)
                        try? dp.notifyNetworkChanged(
                            interfaceName: pathKey + "|" + (ssid ?? ""),
                            isCellular: cellular,
                            mtu: newMtu
                        )
                    }
                    #else
                    try? dp.notifyNetworkChanged(
                        interfaceName: pathKey,
                        isCellular: cellular,
                        mtu: newMtu
                    )
                    #endif
                }

                self.powerObserver = NotificationCenter.default.addObserver(
                    forName: .NSProcessInfoPowerStateDidChange, object: nil, queue: nil
                ) { [weak self] _ in
                    self?.facade?.notifyPowerState(
                        isScreenOn: true,
                        isLowPowerMode: ProcessInfo.processInfo.isLowPowerModeEnabled
                    )
                }
                dp.notifyPowerState(isScreenOn: true, isLowPowerMode: ProcessInfo.processInfo.isLowPowerModeEnabled)

                let wd = MemoryWatchdog(
                    onFootprint: { [weak self] bytes in self?.facade?.reportMemoryFootprint(bytes: bytes) },
                    onLevel: { [weak self] level in self?.facade?.notifyMemoryPressure(level: level) }
                )
                self.watchdog = wd
                wd.start()

                self.logger.info("BombX PacketTunnel active (bridgeFd=\(self.bridgeFd), rustFd=\(self.rustFd))")
                completionHandler(nil)
            } catch {
                self.closeBridgeFds()
                self.logger.error("Failed to start DataPlaneFacade: \(error.localizedDescription, privacy: .public)")
                completionHandler(error)
            }
        }
    }

    #if os(macOS)
    private static let isMobileConstrained = false
    #else
    private static let isMobileConstrained = true
    #endif

    private func startPacketFlowBridge() {
        // 1. iOS NEPacketTunnelFlow -> socketpair -> Rust
        readNextPacketsFromFlow()

        // 2. Rust -> socketpair -> iOS NEPacketTunnelFlow
        let fd = self.bridgeFd
        DispatchQueue.global(qos: .userInitiated).async { [weak self] in
            var buf = [UInt8](repeating: 0, count: 16_384)
            while let self, self.isRunning, fd >= 0 {
                let n = Darwin.read(fd, &buf, buf.count)
                if n <= 4 {
                    if n < 0 && (errno == EINTR || errno == EAGAIN) { continue }
                    break
                }
                autoreleasepool {
                    let af = UInt32(buf[0]) << 24 | UInt32(buf[1]) << 16 | UInt32(buf[2]) << 8 | UInt32(buf[3])
                    let proto = NSNumber(value: af)
                    let payload = Data(buf[4..<n])
                    self.packetFlow.writePackets([payload], withProtocols: [proto])
                }
            }
        }
    }

    private func readNextPacketsFromFlow() {
        guard isRunning, bridgeFd >= 0 else { return }
        packetFlow.readPackets { [weak self] packets, protocols in
            guard let self, self.isRunning, self.bridgeFd >= 0 else { return }
            let fd = self.bridgeFd
            autoreleasepool {
                var frame = [UInt8]()
                frame.reserveCapacity(1600)
                for (pkt, proto) in zip(packets, protocols) {
                    let af = proto.uint32Value
                    frame.removeAll(keepingCapacity: true)
                    frame.append(UInt8((af >> 24) & 0xFF))
                    frame.append(UInt8((af >> 16) & 0xFF))
                    frame.append(UInt8((af >> 8) & 0xFF))
                    frame.append(UInt8(af & 0xFF))
                    frame.append(contentsOf: pkt)
                    _ = frame.withUnsafeBytes { raw in
                        Darwin.send(fd, raw.baseAddress, frame.count, MSG_DONTWAIT)
                    }
                }
            }
            self.readNextPacketsFromFlow()
        }
    }

    #if os(iOS)
    /// Current Wi-Fi name, or nil on cellular / no Wi-Fi. A tunnel provider
    /// may read it with the Access Wi-Fi Information entitlement.
    private static func fetchWifiName(cellular: Bool, _ done: @escaping (String?) -> Void) {
        if cellular {
            done(nil)
            return
        }
        NEHotspotNetwork.fetchCurrent { network in
            let ssid = network?.ssid
            done((ssid?.isEmpty ?? true) ? nil : ssid)
        }
    }
    #endif

    private static func parseIpv4CidrRoute(_ cidr: String) -> NEIPv4Route? {
        let parts = cidr.trimmingCharacters(in: .whitespaces).split(separator: "/")
        guard parts.count == 2,
              let prefix = Int(parts[1]),
              prefix >= 0, prefix <= 32
        else { return nil }
        let maskBits: UInt32 = prefix == 0 ? 0 : (~UInt32(0) << (32 - prefix))
        let mask = "\((maskBits >> 24) & 0xFF).\((maskBits >> 16) & 0xFF).\((maskBits >> 8) & 0xFF).\(maskBits & 0xFF)"
        return NEIPv4Route(destinationAddress: String(parts[0]), subnetMask: mask)
    }

    private func closeBridgeFds() {
        isRunning = false
        if bridgeFd >= 0 {
            Darwin.close(bridgeFd)
            bridgeFd = -1
        }
        if rustFd >= 0 {
            Darwin.close(rustFd)
            rustFd = -1
        }
    }

    /// Smart routing stops probing and saves its stats while asleep.
    override func sleep(completionHandler: @escaping () -> Void) {
        facade?.sleep()
        completionHandler()
    }

    override func wake() {
        facade?.wake()
    }

    override func stopTunnel(
        with reason: NEProviderStopReason,
        completionHandler: @escaping () -> Void
    ) {
        pathObservation?.invalidate()
        pathObservation = nil
        if let o = powerObserver {
            NotificationCenter.default.removeObserver(o)
            powerObserver = nil
        }
        watchdog?.stop()
        watchdog = nil
        facade?.setScriptEventSink(sink: nil)
        try? facade?.stop()
        facade = nil
        closeBridgeFds()
        logger.info("BombX PacketTunnel stopped")
        completionHandler()
    }
}

/// M4.15 T13: Forwards `$notification.post` calls from Rust scripts to the OS
/// local notification center. Never blocks the tunnel thread.
private final class TunnelScriptNotifier: ScriptEventSink, @unchecked Sendable {
    func onScriptNotification(notice: ScriptNotice) {
        let content = UNMutableNotificationContent()
        content.title = notice.title.isEmpty ? notice.scriptName : notice.title
        if !notice.subtitle.isEmpty {
            content.subtitle = notice.subtitle
        }
        content.body = notice.body
        content.sound = .default
        if let openUrl = notice.openUrl, !openUrl.isEmpty {
            content.userInfo["open_url"] = openUrl
        }
        if let mediaUrl = notice.mediaUrl, !mediaUrl.isEmpty {
            content.userInfo["media_url"] = mediaUrl
        }
        let req = UNNotificationRequest(
            identifier: "bombx.script.\(UUID().uuidString)",
            content: content,
            trigger: nil
        )
        UNUserNotificationCenter.current().add(req, withCompletionHandler: nil)
    }
}
