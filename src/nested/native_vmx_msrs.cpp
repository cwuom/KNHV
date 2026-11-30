#include "knhv_native_vmx_msrs.h"

namespace knhv {
namespace {

constexpr u64 kRequiredPolicy = kVmxFeatureControlLock | kVmxFeatureControlVmxonOutsideSmx;
constexpr u32 Bit(u32 msr) { return 1U << (msr - kNativeVmxMsrFirst); }
u64 Raw(const VmxControlCapability& capability) {
    return capability.mandatory_one | (capability.allowed_one << 32);
}

u32 ExpectedPresent(const VmxCapabilitySample& sample) {
    u32 mask = 0x7FF;
    const bool secondary = (sample.primary_controls.allowed_one & kVmxPrimaryActivateSecondary) != 0;
    if (secondary) mask |= Bit(0x48B);
    if (secondary && (sample.secondary_controls.allowed_one & (kVmxSecondaryEnableEpt | kVmxSecondaryEnableVpid)) != 0)
        mask |= Bit(0x48C);
    if ((sample.vmx_basic & kVmxBasicTrueControls) != 0) mask |= 0x1E000;
    if (secondary && (sample.secondary_controls.allowed_one & (1U << 13)) != 0) mask |= Bit(0x491);
    if ((sample.primary_controls.allowed_one & kVmxPrimaryActivateTertiary) != 0) mask |= Bit(0x492);
    if ((sample.exit_controls.allowed_one & (1U << 31)) != 0) mask |= Bit(0x493);
    return mask;
}

struct Capture {
    const NativeVmxMsrCaptureInput& input;
    NativeVmxMsrBank& output;
    NativeVmxMsrBank candidate{};

    bool Fail(NativeVmxMsrCaptureStatus status, u32 msr) {
        output.capture_status = status;
        output.failure_msr = msr;
        return false;
    }
    bool Equal(u32 msr, u64 value) {
        return candidate.values[msr - kNativeVmxMsrFirst] == value ||
            Fail(NativeVmxMsrCaptureStatus::Inconsistent, msr);
    }
    bool Pair(u32 msr) {
        const u64 raw = candidate.values[msr - kNativeVmxMsrFirst];
        return (static_cast<u32>(raw) & ~static_cast<u32>(raw >> 32)) == 0 ||
            Fail(NativeVmxMsrCaptureStatus::Inconsistent, msr);
    }
    bool Controls() {
        const auto& sample = *input.capabilities;
        const VmxControlCapability* controls[] = {&sample.pin_controls, &sample.primary_controls,
            &sample.exit_controls, &sample.entry_controls};
        constexpr u32 defaults[] = {0x16, 0x0401E172, 0x36DFF, 0x11FF};
        const bool use_true = (sample.vmx_basic & kVmxBasicTrueControls) != 0;
        for (u32 index = 0; index < 4; ++index) {
            const u32 legacy_msr = 0x481 + index;
            const u32 selected = use_true ? 0x48D + index : legacy_msr;
            if (!Pair(legacy_msr) || !Equal(selected, Raw(*controls[index]))) return false;
            const u64 legacy = candidate.values[legacy_msr - kNativeVmxMsrFirst];
            if ((static_cast<u32>(legacy) & defaults[index]) != defaults[index])
                return Fail(NativeVmxMsrCaptureStatus::Inconsistent, legacy_msr);
            if (use_true) {
                const u64 actual = candidate.values[selected - kNativeVmxMsrFirst];
                if ((legacy >> 32) != (actual >> 32) ||
                    static_cast<u32>(legacy) != (static_cast<u32>(actual) | defaults[index]))
                    return Fail(NativeVmxMsrCaptureStatus::Inconsistent, legacy_msr);
            }
        }
        if ((candidate.present & Bit(0x48B)) != 0 && !Equal(0x48B, Raw(sample.secondary_controls))) return false;
        if ((candidate.present & Bit(0x48B)) != 0 && static_cast<u32>(candidate.values[0x48B - kNativeVmxMsrFirst]) != 0)
            return Fail(NativeVmxMsrCaptureStatus::Inconsistent, 0x48B);
        if ((candidate.present & Bit(0x48C)) != 0 && !Equal(0x48C, sample.ept_vpid_cap)) return false;
        return (candidate.present & Bit(0x492)) == 0 || Equal(0x492, sample.tertiary_controls.allowed_one);
    }
    bool Run() {
        const auto& sample = *input.capabilities;
        candidate.capabilities = sample;
        candidate.present = ExpectedPresent(sample);
        u64 feature = 0;
        if (!input.read_msr(input.context, kNativeFeatureControlMsr, feature))
            return Fail(NativeVmxMsrCaptureStatus::ReadFailed, kNativeFeatureControlMsr);
        if (feature != sample.feature_control)
            return Fail(NativeVmxMsrCaptureStatus::Inconsistent, kNativeFeatureControlMsr);
        for (u32 msr = kNativeVmxMsrFirst; msr <= kNativeVmxMsrLast; ++msr) {
            if ((candidate.present & Bit(msr)) == 0) continue;
            auto& value = candidate.values[msr - kNativeVmxMsrFirst];
            if (msr == 0x485) value = input.vmx_misc;
            else if (!input.read_msr(input.context, msr, value)) return Fail(NativeVmxMsrCaptureStatus::ReadFailed, msr);
        }
        if (!Equal(0x480, sample.vmx_basic) || !Equal(0x486, sample.cr0_fixed0) ||
            !Equal(0x487, sample.cr0_fixed1) || !Equal(0x488, sample.cr4_fixed0) ||
            !Equal(0x489, sample.cr4_fixed1) || !Controls()) return false;
        if ((candidate.values[0x48A - kNativeVmxMsrFirst] & ~0x3FEULL) != 0)
            return Fail(NativeVmxMsrCaptureStatus::Inconsistent, 0x48A);
        candidate.capture_status = NativeVmxMsrCaptureStatus::Success;
        output = candidate;
        output.data_ready = true;
        return true;
    }
};

}  // namespace

bool IsNativeVmxMsr(u32 msr) {
    return msr == kNativeFeatureControlMsr || (msr >= kNativeVmxMsrFirst && msr <= kNativeVmxMsrLast);
}

bool IsNativeVmxMsrBankUsable(const NativeVmxMsrBank* bank, u64 generation, u32 logical_index) {
    return bank != nullptr && bank->data_ready && bank->capture_status == NativeVmxMsrCaptureStatus::Success &&
        IsVmxCapabilitySampleUsable(&bank->capabilities) && bank->capabilities.generation == generation &&
        bank->capabilities.logical_index == logical_index && bank->present == ExpectedPresent(bank->capabilities) &&
        (bank->capabilities.feature_control & kRequiredPolicy) == kRequiredPolicy;
}

NativeVmxMsrCaptureStatus CollectNativeVmxMsrBank(const NativeVmxMsrCaptureInput& input, NativeVmxMsrBank& bank) {
    bank = {};
    if (!IsVmxCapabilitySampleUsable(input.capabilities) || input.read_msr == nullptr || !input.misc_known ||
        input.capabilities->generation != input.generation || input.capabilities->logical_index != input.logical_index ||
        (input.capabilities->feature_control & kRequiredPolicy) != kRequiredPolicy) return bank.capture_status;
    Capture capture{input, bank};
    capture.Run();
    return bank.capture_status;
}

NativeVmxMsrResult QueryNativeVmxMsr(const NativeVmxMsrBank* bank, u64 generation, u32 logical_index,
    u32 msr, bool writing, u32 cpl) {
    if (!IsNativeVmxMsr(msr)) return {NativeVmxMsrDisposition::NotManaged, 0};
    if (cpl > 3) return {};
    if (cpl != 0) return {NativeVmxMsrDisposition::GuestGp, 0};
    if (!IsNativeVmxMsrBankUsable(bank, generation, logical_index)) return {};
    if (writing) return {NativeVmxMsrDisposition::GuestGp, 0};
    if (msr == kNativeFeatureControlMsr) return {NativeVmxMsrDisposition::Value, bank->capabilities.feature_control};
    if ((bank->present & Bit(msr)) == 0) return {NativeVmxMsrDisposition::GuestGp, 0};
    return {NativeVmxMsrDisposition::Value, bank->values[msr - kNativeVmxMsrFirst]};
}

}  // namespace knhv
