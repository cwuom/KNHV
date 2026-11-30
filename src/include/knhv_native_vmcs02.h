#pragma once

#include "knhv_native_vmcs_state.h"
#include "knhv_vmx_capability.h"
#include "knhv_native_msr_lists.h"

namespace knhv {

struct NativeVmxMsrBank;

constexpr u32 kNativeVmcsImageCapacity = 160;

struct NativeVmcsFieldValue { u32 field; u64 value; };

struct NativeVmcsImage {
    NativeVmcsFieldValue fields[kNativeVmcsImageCapacity]{};
    u32 count = 0;

    bool Put(u32 field, u64 value);
    bool Get(u32 field, u64& value) const;
};

using NativeVmcs12Read = bool (*)(void*, u32, u64&);

struct NativeMsrEntryArea {
    NativeMsrListRange source{};
    u64 physical = 0;
    u64 capability_generation = 0;
    u32 cpu = ~u32{0};
    bool ready = false;
};

struct NativeMsrExitArea {
    NativeMsrListsPlan source{};
    u64 capability_generation = 0;
    u32 cpu = ~u32{0};
    bool ready = false;
};

struct NativeVmcs02Input {
    const VmxCapabilitySample* capabilities = nullptr;
    void* context = nullptr;
    NativeVmcs12Read read12 = nullptr;
    u64 merged_msr_bitmap = 0;
    u32 physical_address_bits = 0;
    u64 vmx_misc = 0;
    bool vmx_misc_known = false;
    const NativeMsrEntryArea* entry_msrs = nullptr;
    const NativeMsrExitArea* exit_msrs = nullptr;
    const NativeVmxMsrBank* virtual_vmx_msrs = nullptr;
};

enum class NativeVmcs02Status : u32 {
    Success, InvalidInput, SourceReadFailed, UnsupportedControl,
    InvalidControl, InvalidBinding, PhysicalFailure, InvalidHost, CapabilitiesUnavailable
};

struct NativeVmcs02Plan {
    NativeVmcsImage image{};
    NativeMsrListsPlan msr_lists{};
    u64 ept_pointer = 0;
    u64 virtual_msr_bitmap = 0;
    u32 virtual_entry = 0;
    u32 virtual_exit = 0;
    u32 virtual_primary = 0;
    u32 virtual_secondary = 0;
    u32 virtual_pin = 0;
    u32 failure_field = ~u32{0};
    bool forced_activity_failure = false;
    u32 virtual_timer = 0;
};

// the caller validates HOST12 and owns every borrowed page before authorizing entry
NativeVmcs02Status BuildNativeVmcs02Plan(const NativeVmcsImage& source01,
    const NativeVmcs02Input& input, NativeVmcs02Plan& plan);
bool NeedsNativeMsrListPreflight(NativeVmcs02Status status, const NativeVmcs02Plan& plan);
bool MergeNativeMsrBitmaps(const u8* child, const u8* root, u8* destination);
bool NativeMsrBitmapIntercepts(const u8* bitmap, bool enabled, u32 msr, bool writing);

struct NativeVmcs02ProgrammingResult {
    NativeVmcsSwitchResult ownership{};
    NativeVmcsSwitchStep failure = NativeVmcsSwitchStep::None;
    u32 failure_field = ~u32{0};
    u32 written = 0;
    u32 verified = 0;
    bool touched = false;
    bool selected = false;
    bool invalidation_failed = false;

    bool Succeeded() const {
        return selected && failure == NativeVmcsSwitchStep::None &&
            !invalidation_failed && written != 0 && written == verified;
    }
};

// success keeps 02 current for the caller's guarded entry; failure recovers 01
template <typename Ops>
NativeVmcs02ProgrammingResult ProgramNativeVmcs02(Ops& ops, u64 vmcs01,
    u64 vmcs02, const NativeVmcs02Plan& plan) {
    using Step = NativeVmcsSwitchStep;
    NativeVmcs02ProgrammingResult result{};
    result.failure = Step::ValidatePages;
    if (vmcs01 == 0 || vmcs02 == 0 || vmcs01 == vmcs02 ||
        ((vmcs01 | vmcs02) & 0xFFFU) != 0 || ((vmcs01 | vmcs02) >> 52) != 0 ||
        plan.image.count == 0 || plan.image.count > kNativeVmcsImageCapacity) return result;
    u64 current = 0;
    result.failure = Step::ReadOriginal;
    if (!ops.ReadCurrent(current)) return result;
    result.failure = Step::VerifyOriginal;
    if (current != vmcs01) return result;
    result.ownership.original_current = true;
    result.touched = true;
    result.failure = Step::ClearProbe;
    if (ops.Clear(vmcs02)) {
        result.failure = Step::LoadProbe;
        if (ops.Load(vmcs02)) {
            result.failure = Step::ReadProbe;
            if (ops.ReadCurrent(current)) {
                result.failure = current == vmcs02 ? Step::None : Step::VerifyProbe;
            }
        }
    }
    for (u32 index = 0; result.failure == Step::None && index < plan.image.count; ++index) {
        const auto& field = plan.image.fields[index];
        if (!ops.WriteField(field.field, field.value)) {
            result.failure = Step::WriteProbeField;
            result.failure_field = field.field;
        } else ++result.written;
    }
    for (u32 index = 0; result.failure == Step::None && index < plan.image.count; ++index) {
        const auto& field = plan.image.fields[index];
        u64 actual = 0;
        if (!ops.ReadField(field.field, actual)) result.failure = Step::ReadProbeField;
        else if ((actual & native_vmcs_state_detail::FieldMask(field.field)) != field.value)
            result.failure = Step::VerifyProbeField;
        else ++result.verified;
        if (result.failure != Step::None) result.failure_field = field.field;
    }
    if (result.failure == Step::None && plan.ept_pointer != 0)
        result.invalidation_failed = !ops.InvalidateEpt(plan.ept_pointer);
    if (result.failure == Step::None && !result.invalidation_failed) {
        result.selected = true;
        result.ownership.original_current = false;
        return result;
    }
    result.ownership = native_vmcs_switch_detail::RecoverOriginalVmcs(
        ops, vmcs01, vmcs02, result.failure);
    return result;
}

}  // namespace knhv
