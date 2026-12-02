#include "knhv_native_vmx_profile.h"
#include "knhv_native_msr_entry_shadow.h"
#include "nested_internal.h"

namespace knhv {
namespace {

constexpr u32 kHost64 = 1U << 9;
constexpr u32 kEntryLoadCet = 1U << 20;
constexpr u32 kExitLoadCet = 1U << 28;
constexpr u32 kDefaultControls[] = {0x16U, 0x0401E172U, 0x36DFFU, 0x11FFU};
constexpr u64 kBasicPhysical32 = 1ULL << 48;
constexpr u64 kBasicMemoryType = 0xFULL << 50;
constexpr u64 kBasicIoInstructionInfo = 1ULL << 54;
constexpr u64 kBasicOptionalErrorCode = 1ULL << 56;
constexpr u64 kMiscSaveLma = 1ULL << 5;
constexpr u64 kMiscZeroLengthEvent = 1ULL << 30;
constexpr u32 kMiscCr3CountShift = 16;
constexpr u32 kMiscMsrCapacityShift = 25;
constexpr u32 kCr3TargetCapacity = 4;
constexpr u32 kMsrCapacityUnit = 512;
constexpr u64 kDirectEptVpidCapabilities =
    kVmxEptVpidCapEptExecuteOnly | kVmxEptVpidCapEptFourLevel |
    kVmxEptVpidCapEptUncacheable | kVmxEptVpidCapEptWriteBack |
    kVmxEptVpidCapEptTwoMegabyte | kVmxEptVpidCapEptOneGigabyte |
    kVmxEptVpidCapInvept | kVmxEptVpidCapEptAccessDirty |
    kVmxEptVpidCapAdvancedExitInfo | kVmxEptVpidCapInveptSingleContext |
    kVmxEptVpidCapInveptAllContext | kVmxEptVpidCapFullInvvpid;

static_assert(kNativeEntryMsrShadowCapacity >= kMsrCapacityUnit &&
    kNativeEntryMsrShadowCapacity % kMsrCapacityUnit == 0,
    "MSR shadow capacity must use architectural capability units");

u64& Msr(NativeVmxMsrBank& bank, u32 msr) {
    return bank.values[msr - kNativeVmxMsrFirst];
}

bool ProjectControl(VmxControlCapability& control, u32 mask, u32 forced = 0) {
    if ((control.mandatory_one & ~static_cast<u64>(mask)) != 0 ||
        (forced & ~control.allowed_one) != 0) return false;
    control.allowed_one &= mask;
    control.mandatory_one |= forced;
    return true;
}

bool ProjectControls(NativeVmxMsrBank& bank, bool root_cet) {
    auto& cpu = bank.capabilities;
    // the CET loads are offered only while the root itself switches CET state
    const u32 entry_mask = kNativeNestedEntryControlMask & ~(root_cet ? 0U : kEntryLoadCet);
    const u32 exit_mask = kNativeNestedExitControlMask & ~(root_cet ? 0U : kExitLoadCet);
    if (!ProjectControl(cpu.pin_controls, kNativeNestedPinControlMask) ||
        !ProjectControl(cpu.primary_controls, kNativeNestedPrimaryControlMask) ||
        !ProjectControl(cpu.secondary_controls, kNativeNestedSecondaryControlMask) ||
        !ProjectControl(cpu.entry_controls, entry_mask) ||
        !ProjectControl(cpu.exit_controls, exit_mask, kHost64))
        return false;
    const VmxControlCapability* controls[] = {&cpu.pin_controls,
        &cpu.primary_controls, &cpu.exit_controls, &cpu.entry_controls};
    const bool true_controls = (cpu.vmx_basic & kVmxBasicTrueControls) != 0;
    for (u32 index = 0; index < 4; ++index) {
        const auto& control = *controls[index];
        const u64 pair = control.mandatory_one | (control.allowed_one << 32);
        Msr(bank, 0x481 + index) = pair | kDefaultControls[index];
        if (true_controls) Msr(bank, 0x48D + index) = pair;
    }
    if ((cpu.primary_controls.allowed_one & kVmxPrimaryActivateSecondary) != 0)
        Msr(bank, 0x48B) = cpu.secondary_controls.mandatory_one |
            (cpu.secondary_controls.allowed_one << 32);
    return true;
}

void ProjectMetadata(NativeVmxMsrBank& bank) {
    auto& cpu = bank.capabilities;
    // fields follow Intel SDM 332831-090US, appendix A.1, A.6 and A.9
    cpu.vmx_basic &= kVmxBasicRevisionMask |
        kBasicPhysical32 | kBasicMemoryType | kBasicIoInstructionInfo |
        kVmxBasicTrueControls | kBasicOptionalErrorCode;
    // software VMCS fields may exceed the physical processor's VMCS size
    cpu.vmx_basic |= static_cast<u64>(kNestedPageSize) << 32;
    Msr(bank, 0x480) = cpu.vmx_basic;
    const u64 raw_misc = Msr(bank, 0x485);
    const u32 raw_cr3 = static_cast<u32>((raw_misc >> kMiscCr3CountShift) & 0x1FFU);
    const u32 cr3 = raw_cr3 < kCr3TargetCapacity ? raw_cr3 : kCr3TargetCapacity;
    const u32 raw_capacity = static_cast<u32>((raw_misc >> kMiscMsrCapacityShift) & 7U);
    constexpr u32 maximum_capacity = kNativeEntryMsrShadowCapacity / kMsrCapacityUnit - 1U;
    const u32 capacity = raw_capacity < maximum_capacity ? raw_capacity : maximum_capacity;
    // nonactive entry states need continuation support beyond this profile
    Msr(bank, 0x485) = (raw_misc & (kMiscSaveLma | kMiscZeroLengthEvent)) |
        (static_cast<u64>(cr3) << kMiscCr3CountShift) |
        (static_cast<u64>(capacity) << kMiscMsrCapacityShift);
    Msr(bank, 0x48A) = static_cast<u64>(nested_internal::MaximumFieldEncodingIndex()) << 1;
    cpu.ept_vpid_cap &= kDirectEptVpidCapabilities;
    Msr(bank, 0x48C) = cpu.ept_vpid_cap;
}

void HideUnimplementedMsrs(NativeVmxMsrBank& bank) {
    bank.capabilities.tertiary_controls.allowed_one = 0;
    for (u32 msr = 0x491; msr <= 0x493; ++msr) {
        bank.present &= ~(1U << (msr - kNativeVmxMsrFirst));
        Msr(bank, msr) = 0;
    }
}

}  // namespace

bool BuildNativeNestedVmxProfile(const NativeVmxMsrBank& raw, u64 generation,
    u32 logical_index, NativeVmxMsrBank& projected, bool root_cet) {
    if (&raw == &projected) return false;
    projected = {};
    if (!IsNativeVmxMsrBankUsable(&raw, generation, logical_index)) return false;
    auto candidate = raw;
    if (!ProjectControls(candidate, root_cet)) return false;
    ProjectMetadata(candidate);
    HideUnimplementedMsrs(candidate);
    if (!IsNativeVmxMsrBankUsable(&candidate, generation, logical_index)) return false;
    projected = candidate;
    return true;
}

}  // namespace knhv
