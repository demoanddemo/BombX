import Darwin
import Foundation

/// Polls `task_vm_info.phys_footprint` every 3 seconds and reports memory
/// pressure transitions to `DataPlaneFacade` (SPEC §6.1, `budgets.toml`).
final class MemoryWatchdog {
    private static let warningBytes: UInt64 = 28 * 1024 * 1024
    private static let criticalBytes: UInt64 = 34 * 1024 * 1024

    private let queue = DispatchQueue(label: "com.X7C6U5RBVY.bombx.watchdog", qos: .utility)
    private var timer: DispatchSourceTimer?
    private let onLevel: (MemoryPressureLevel) -> Void
    private let onFootprint: (UInt64) -> Void

    init(onFootprint: @escaping (UInt64) -> Void = { _ in }, onLevel: @escaping (MemoryPressureLevel) -> Void) {
        self.onFootprint = onFootprint
        self.onLevel = onLevel
    }

    func start() {
        stop()
        let t = DispatchSource.makeTimerSource(queue: queue)
        t.schedule(deadline: .now(), repeating: .seconds(3))
        t.setEventHandler { [weak self] in
            guard let self else { return }
            let footprint = Self.currentPhysFootprintBytes()
            self.onFootprint(footprint)
            if footprint >= Self.criticalBytes {
                self.onLevel(.critical)
            } else if footprint >= Self.warningBytes {
                self.onLevel(.warning)
            } else {
                self.onLevel(.normal)
            }
        }
        timer = t
        t.resume()
    }

    func stop() {
        timer?.cancel()
        timer = nil
    }

    static func currentPhysFootprintBytes() -> UInt64 {
        var info = task_vm_info_data_t()
        var count = mach_msg_type_number_t(MemoryLayout<task_vm_info_data_t>.size) / 4
        let kr = withUnsafeMutablePointer(to: &info) { ptr in
            ptr.withMemoryRebound(to: integer_t.self, capacity: Int(count)) { intPtr in
                task_info(mach_task_self_, task_flavor_t(TASK_VM_INFO), intPtr, &count)
            }
        }
        guard kr == KERN_SUCCESS else { return 0 }
        return info.phys_footprint
    }
}
