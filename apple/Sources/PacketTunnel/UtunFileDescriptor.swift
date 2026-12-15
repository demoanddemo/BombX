import Darwin
import Foundation

/// Discovers the NEPacketTunnelProvider `utun` file descriptor using the
/// WireGuardKit `CTLIOCGINFO` + `getpeername` pattern (SPEC §6.1).
/// Never uses KVC on `packetFlow` private properties.
enum UtunFileDescriptor {
    private static let utunControlName = "com.apple.net.utun_control"

    static func find() -> Int32? {
        let probeSocket = socket(PF_SYSTEM, SOCK_DGRAM, SYSPROTO_CONTROL)
        guard probeSocket >= 0 else { return nil }
        defer { close(probeSocket) }

        var info = ctl_info()
        withUnsafeMutablePointer(to: &info.ctl_name) { ptr in
            ptr.withMemoryRebound(to: CChar.self, capacity: Int(MAX_KCTL_NAME)) { dst in
                _ = strlcpy(dst, utunControlName, Int(MAX_KCTL_NAME))
            }
        }
        // CTLIOCGINFO = 0xC0644E03
        let ctliocginfo: UInt = 0xC064_4E03
        guard ioctl(probeSocket, ctliocginfo, &info) == 0 else { return nil }
        let targetControlId = info.ctl_id

        for fd in Int32(0)..<Int32(1024) {
            var addr = sockaddr_ctl()
            var len = socklen_t(MemoryLayout<sockaddr_ctl>.size)
            let ok = withUnsafeMutablePointer(to: &addr) { ptr in
                ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sa in
                    getpeername(fd, sa, &len) == 0
                }
            }
            if ok && addr.sc_family == UInt8(AF_SYSTEM) && addr.sc_id == targetControlId {
                return fd
            }
        }
        return nil
    }
}
