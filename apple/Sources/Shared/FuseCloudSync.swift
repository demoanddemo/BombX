import CloudKit
import Darwin
import Foundation

/// Outcome of a CloudKit private-database signaling operation for Fuse (M4.16 T8).
///
/// This is a **thin transport shell** (SPEC §3 / ADR-0027): all cryptographic signing,
/// integrity verification, virtual-IP assignment, and peer merging live in Rust
/// (`ControlPlaneFacade::export_fuse_signaling_record` / `import_fuse_signaling_records`).
public enum FuseCloudSyncError: Error, Sendable {
    /// CloudKit capability is not yet enabled on the App ID / Info.plist.
    /// QR pairing (`bombx-fuse://pair?...`) continues to work offline without CloudKit.
    case notConfigured
    /// User is not signed into iCloud on this device or iCloud account is restricted.
    case accountUnavailable(String)
    /// Underlying CloudKit error description.
    case cloudKitFailed(String)

    public var localizedDescriptionZh: String {
        switch self {
        case .notConfigured:
            return "CloudKit 云同步尚未开通（可使用扫码配对）"
        case .accountUnavailable(let reason):
            return "iCloud 账户不可用：\(reason)"
        case .cloudKitFailed(let message):
            return "CloudKit 同步失败：\(message)"
        }
    }
}

public enum FuseCloudSync {
    public static let containerIdentifier = "iCloud.com.X7C6U5RBVY.bombx"
    public static let recordType = "FuseDevice"
    public static let payloadField = "payloadJson"
    public static let updatedAtField = "updatedAt"

    /// Returns `true` only when the app bundle explicitly declares
    /// `BombXCloudKitEnabled = true` (after enabling CloudKit on the App ID in
    /// Apple Developer Portal and adding the iCloud entitlements).
    ///
    /// Checking this flag before touching `CKContainer` prevents an uncaught
    /// Objective-C `NSException` (`Missing com.apple.developer.icloud-services entitlement`)
    /// on builds where CloudKit has not been provisioned yet.
    public static var isCloudKitEnabled: Bool {
        (Bundle.main.object(forInfoDictionaryKey: "BombXCloudKitEnabled") as? Bool) == true
    }

    /// Returns `true` when `url` is a BombX Fuse QR pairing deep link (`bombx-fuse://pair?...`).
    public static func isFusePairingURL(_ url: URL) -> Bool {
        url.scheme?.lowercased() == "bombx-fuse"
    }

    /// Publishes this device's signed signaling JSON record to the user's private CloudKit DB.
    public static func publishRecord(
        deviceId: String,
        payloadJson: String
    ) async -> Result<Void, FuseCloudSyncError> {
        guard isCloudKitEnabled else {
            return .failure(.notConfigured)
        }
        let container = CKContainer(identifier: containerIdentifier)
        if let accountErr = await checkAccountStatus(container: container) {
            return .failure(accountErr)
        }

        let recordID = CKRecord.ID(recordName: "fuse-\(deviceId)")
        let record = CKRecord(recordType: recordType, recordID: recordID)
        record[payloadField] = payloadJson as CKRecordValue
        record[updatedAtField] = Date() as CKRecordValue

        do {
            let db = container.privateCloudDatabase
            _ = try await db.modifyRecords(
                saving: [record],
                deleting: [],
                savePolicy: .changedKeys,
                atomically: true
            )
            return .success(())
        } catch {
            return .failure(.cloudKitFailed(error.localizedDescription))
        }
    }

    /// Fetches all `FuseDevice` raw JSON records from the user's private CloudKit DB
    /// so Rust (`import_fuse_signaling_records`) can verify and merge them.
    public static func fetchAllRecords() async -> Result<[String], FuseCloudSyncError> {
        guard isCloudKitEnabled else {
            return .failure(.notConfigured)
        }
        let container = CKContainer(identifier: containerIdentifier)
        if let accountErr = await checkAccountStatus(container: container) {
            return .failure(accountErr)
        }

        do {
            let db = container.privateCloudDatabase
            let query = CKQuery(recordType: recordType, predicate: NSPredicate(value: true))
            let (matchResults, _) = try await db.records(matching: query, resultsLimit: 64)
            var payloads: [String] = []
            payloads.reserveCapacity(matchResults.count)
            for (_, result) in matchResults {
                if case .success(let record) = result,
                   let raw = record[payloadField] as? String,
                   !raw.isEmpty
                {
                    payloads.append(raw)
                }
            }
            return .success(payloads)
        } catch let ckError as CKError where ckError.code == .unknownItem {
            // Fresh container before the first device has published a record.
            return .success([])
        } catch {
            return .failure(.cloudKitFailed(error.localizedDescription))
        }
    }

    /// Fetches the records of known devices by record ID. Unlike a query this
    /// needs no queryable index on `recordName`, which CloudKit does not create
    /// by itself, so paired devices keep syncing on a fresh container.
    public static func fetchRecords(deviceIds: [String]) async -> Result<[String], FuseCloudSyncError> {
        guard isCloudKitEnabled else {
            return .failure(.notConfigured)
        }
        let ids = deviceIds.filter { !$0.isEmpty }.map { CKRecord.ID(recordName: "fuse-\($0)") }
        guard !ids.isEmpty else { return .success([]) }
        let container = CKContainer(identifier: containerIdentifier)
        if let accountErr = await checkAccountStatus(container: container) {
            return .failure(accountErr)
        }
        do {
            let results = try await container.privateCloudDatabase.records(for: ids)
            var payloads: [String] = []
            for (_, result) in results {
                if case .success(let record) = result,
                   let raw = record[payloadField] as? String,
                   !raw.isEmpty
                {
                    payloads.append(raw)
                }
            }
            return .success(payloads)
        } catch {
            return .failure(.cloudKitFailed(error.localizedDescription))
        }
    }

    /// Deletes this device's record from the user's private CloudKit DB (best-effort).
    public static func deleteRecord(deviceId: String) async {
        guard isCloudKitEnabled else { return }
        let container = CKContainer(identifier: containerIdentifier)
        let recordID = CKRecord.ID(recordName: "fuse-\(deviceId)")
        _ = try? await container.privateCloudDatabase.deleteRecord(withID: recordID)
    }

    /// Enumerates active local LAN endpoints (`ip:port` / `[ipv6]:port`) from
    /// physical interfaces (`en*`, `bridge*`) for QR pairing and CloudKit signaling.
    /// Filters out loopback, link-local, `utun*`, and Fuse virtual `100.127.0.0/16` IPs.
    public static func discoverLocalLanEndpoints(port: UInt16) -> [String] {
        guard port > 0 else { return [] }
        var ifaddrPtr: UnsafeMutablePointer<ifaddrs>?
        guard getifaddrs(&ifaddrPtr) == 0, let first = ifaddrPtr else {
            return []
        }
        defer { freeifaddrs(first) }

        var ipv4Results: [String] = []
        var ipv6Results: [String] = []
        var seen: Set<String> = []
        var cursor: UnsafeMutablePointer<ifaddrs>? = first

        while let ptr = cursor {
            defer { cursor = ptr.pointee.ifa_next }
            let flags = Int32(ptr.pointee.ifa_flags)
            guard (flags & IFF_UP) != 0,
                  (flags & IFF_RUNNING) != 0,
                  (flags & IFF_LOOPBACK) == 0,
                  let addr = ptr.pointee.ifa_addr
            else { continue }

            let name = String(cString: ptr.pointee.ifa_name)
            guard name.hasPrefix("en") || name.hasPrefix("bridge") else { continue }

            let family = Int32(addr.pointee.sa_family)
            if family == AF_INET {
                var hostname = [CChar](repeating: 0, count: Int(NI_MAXHOST))
                if getnameinfo(
                    addr,
                    socklen_t(addr.pointee.sa_len),
                    &hostname,
                    socklen_t(hostname.count),
                    nil,
                    0,
                    NI_NUMERICHOST
                ) == 0 {
                    let ip = String(cString: hostname)
                    // Exclude link-local 169.254.0.0/16 and Fuse virtual 100.127.0.0/16.
                    if ip.hasPrefix("169.254.") || ip.hasPrefix("100.127.") || ip.hasPrefix("127.") {
                        continue
                    }
                    let ep = "\(ip):\(port)"
                    if seen.insert(ep).inserted {
                        ipv4Results.append(ep)
                    }
                }
            } else if family == AF_INET6 {
                var hostname = [CChar](repeating: 0, count: Int(NI_MAXHOST))
                if getnameinfo(
                    addr,
                    socklen_t(addr.pointee.sa_len),
                    &hostname,
                    socklen_t(hostname.count),
                    nil,
                    0,
                    NI_NUMERICHOST
                ) == 0 {
                    let raw = String(cString: hostname)
                    let ip = raw.split(separator: "%").first.map(String.init) ?? raw
                    let lower = ip.lowercased()
                    if lower.hasPrefix("fe80:") || lower == "::1" {
                        continue
                    }
                    let ep = "[\(ip)]:\(port)"
                    if seen.insert(ep).inserted {
                        ipv6Results.append(ep)
                    }
                }
            }
        }
        // Always prioritize IPv4 LAN endpoints before IPv6 so IPv4-bound sockets connect immediately.
        return Array((ipv4Results + ipv6Results).prefix(8))
    }

    private static func checkAccountStatus(container: CKContainer) async -> FuseCloudSyncError? {
        do {
            let status = try await container.accountStatus()
            switch status {
            case .available:
                return nil
            case .noAccount:
                return .accountUnavailable("未登录 iCloud 账号")
            case .restricted:
                return .accountUnavailable("iCloud 访问受限")
            case .temporarilyUnavailable:
                return .accountUnavailable("iCloud 暂时不可用")
            case .couldNotDetermine:
                return .accountUnavailable("无法确认 iCloud 状态")
            @unknown default:
                return .accountUnavailable("未知状态")
            }
        } catch {
            return .cloudKitFailed(error.localizedDescription)
        }
    }
}
