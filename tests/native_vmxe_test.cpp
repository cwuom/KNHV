#include "test_support.h"
#include "knhv_vmx_arch.h"

namespace knhv_tests {
namespace {

constexpr knhv::u64 kVmxe = 1ULL << 13;

struct Cr4Machine {
    knhv::u64 actual = 0x4060 | kVmxe;
    knhv::u64 shadow = knhv::NativeCr4ReadShadow(0x4060);
    bool active = false;
    knhv::u32 exits = 0;

    knhv::u64 Read() const { return knhv::ResolveVirtualCr4(actual, GetCr4GuestHostMask(), shadow); }

    bool Write(knhv::u64 requested) {
        const knhv::u64 mask = GetCr4GuestHostMask();
        // an unmasked fixed-bit change faults before the software handler can help
        if (((requested ^ shadow) & mask) == 0) {
            const knhv::u64 updated = (actual & mask) | (requested & ~mask);
            if ((updated & kVmxe) == 0) return false;
            actual = updated;
            return true;
        }
        ++exits;
        if (!knhv::IsVirtualCr4WriteAllowed(active, requested)) return false;
        actual = requested | kVmxe;
        shadow = knhv::NativeCr4ReadShadow(requested);
        return true;
    }
};

}  // namespace

void RunNativeVmxeContract(TestState& state) {
    Check(state, "native VMCS01 masks VMXE so fixed-bit writes reach the existing CR4 handler",
          GetCr4GuestHostMask() == kVmxe);
    Cr4Machine machine;
    Check(state, "native VMCS01 exposes the original Windows VMXE value rather than the L0 value",
          machine.Read() == 0x4060 && knhv::NativeCr4ReadShadow(0x4060 | kVmxe) == kVmxe);
    const bool enabled = machine.Write(0x4060 | kVmxe) && (machine.Read() & kVmxe) != 0;
    machine.active = true;
    const bool refused = !machine.Write(0x4060) && (machine.Read() & kVmxe) != 0;
    machine.active = false;
    const bool restored = machine.Write(0x4060) && machine.Read() == 0x4060 && (machine.actual & kVmxe) != 0;
    Check(state, "native VMXE enable VMXON VMXOFF clear sequence preserves hardware ownership",
          enabled && refused && restored && machine.exits == 3);
    Cr4Machine ordinary;
    Check(state, "ordinary Windows CR4 updates remain native while L0 retains VMXE",
          ordinary.Write(0x40E0) && ordinary.Read() == 0x40E0 && ordinary.exits == 0 &&
              (ordinary.actual & kVmxe) != 0);
}

}  // namespace knhv_tests
