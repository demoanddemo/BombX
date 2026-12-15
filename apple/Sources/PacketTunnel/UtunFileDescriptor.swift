import Darwin
import Foundation

/// Discovers the NEPacketTunnelProvider `utun` file descriptor using the
/// WireGuardKit `CTLIOCGINFO` + `getpeername` pattern (SPEC §6.1).
/// Never uses KVC on `packetFlow` private properties.
enum UtunFileDescriptor {
    private static let utunControlName = "com.apple.net.utun_control"
    private static let sysprotoControl: Int32 = 2 // SYSPROTO_CONTROL
    private static let afSystem: UInt8 = 32       // AF_SYSTEM
    private static let pfSystem: Int32 = 32       // PF_SYSTEM
    private static let maxKctlName: Int = 96      // MAX_KCTL_NAME
    private static let ctliocginfo: UInt = 0xC064_4E03 // CTLIOCGINFO

    /// Matches Darwin `struct ctl_info` (100 bytes: `u_int32_t ctl_id; char ctl_name[96];`).
    private struct KernCtlInfo {
        var ctl_id: UInt32 = 0
        var ctl_name: (
            CChar, CChar, CChar, CChar, CChar, CChar, CChar, CChar,
            CChar, CChar, CChar, CChar, CChar, CChar, CChar, CChar,
            CChar, CChar, CChar, CChar, CChar, CChar, CChar, CChar,
            CChar, CChar, CChar, CChar, CChar, CChar, CChar, CChar,
            CChar, CChar, CChar, CChar, CChar, CChar, CChar, CChar,
            CChar, CChar, CChar, CChar, CChar, CChar, CChar, CChar,
            CChar, CChar, CChar, CChar, CChar, CChar, CChar, CChar,
            CChar, CChar, CChar, CChar, CChar, CChar, CChar, CChar,
            CChar, CChar, CChar, CChar, CChar, CChar, CChar, CChar,
            CChar, CChar, CChar, CChar, CChar, CChar, CChar, CChar,
            CChar, CChar, CChar, CChar, CChar, CChar, CChar, CChar,
            CChar, CChar, CChar, CChar, CChar, CChar, CChar, CChar
        ) = (
            0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0
        )
    }

    /// Matches Darwin `struct sockaddr_ctl` (32 bytes).
    private struct SockAddrCtl {
        var sc_len: UInt8 = 0
        var sc_family: UInt8 = 0
        var ss_sysaddr: UInt16 = 0
        var sc_id: UInt32 = 0
        var sc_unit: UInt32 = 0
        var sc_reserved: (UInt32, UInt32, UInt32, UInt32, UInt32) = (0, 0, 0, 0, 0)
    }

    static func find() -> Int32? {
        let probeSocket = socket(pfSystem, SOCK_DGRAM, sysprotoControl)
        guard probeSocket >= 0 else { return nil }
        defer { close(probeSocket) }

        var info = KernCtlInfo()
        withUnsafeMutablePointer(to: &info.ctl_name) { ptr in
            ptr.withMemoryRebound(to: CChar.self, capacity: maxKctlName) { dst in
                _ = strlcpy(dst, utunControlName, maxKctlName)
            }
        }
        guard ioctl(probeSocket, ctliocginfo, &info) == 0 else { return nil }
        let targetControlId = info.ctl_id

        for fd in Int32(0)..<Int32(1024) {
            var addr = SockAddrCtl()
            var len = socklen_t(MemoryLayout<SockAddrCtl>.size)
            let ok = withUnsafeMutablePointer(to: &addr) { ptr in
                ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sa in
                    getpeername(fd, sa, &len) == 0
                }
            }
            if ok && addr.sc_family == afSystem && addr.sc_id == targetControlId {
                return fd
            }
        }
        return nil
    }
}
