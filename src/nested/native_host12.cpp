#include "knhv_native_host12.h"

namespace knhv {
namespace {

constexpr u64 kCr0Cache = 3ULL << 29;
constexpr u64 kEferMode = (1ULL << 8) | (1ULL << 10);

bool Canonical(u64 value, u32 bits) {
    const u64 upper = value >> (bits - 1);
    return upper == 0 || upper == (~u64{0} >> (bits - 1));
}

struct Validator {
    const NativeVmcs02Input& input;
    const NativeHost12Capabilities& capabilities;
    NativeHost12Result& result;

    bool Fail(NativeHost12Status status, u32 field) {
        result.status = status;
        result.failure_field = field;
        return false;
    }

    bool Read(u32 field, u64& value) {
        if (!input.read12(input.context, field, value)) return Fail(NativeHost12Status::SourceReadFailed, field);
        value &= native_vmcs_state_detail::FieldMask(field);
        return result.state.Put(field, value) || Fail(NativeHost12Status::SourceReadFailed, field);
    }

    bool Registers() {
        const auto& cpu = *input.capabilities;
        u64 cr0 = 0, cr3 = 0, cr4 = 0;
        if (!Read(kVmcsFieldHostCr0, cr0) || !Read(kVmcsFieldHostCr3, cr3) || !Read(kVmcsFieldHostCr4, cr4)) return false;
        if ((cr0 & cpu.cr0_fixed0 & ~kCr0Cache) != (cpu.cr0_fixed0 & ~kCr0Cache) ||
            (cr0 & ~cpu.cr0_fixed1 & ~kCr0Cache) != 0)
            return Fail(NativeHost12Status::InvalidHost, kVmcsFieldHostCr0);
        if ((cr4 & cpu.cr4_fixed0) != cpu.cr4_fixed0 || (cr4 & ~cpu.cr4_fixed1) != 0 ||
            (cr4 & (1ULL << 5)) == 0)
            return Fail(NativeHost12Status::InvalidHost, kVmcsFieldHostCr4);
        if ((cr4 & (1ULL << 23)) != 0 && (cr0 & (1ULL << 16)) == 0)
            return Fail(NativeHost12Status::InvalidHost, kVmcsFieldHostCr0);
        if ((cr3 >> capabilities.physical_bits) != 0)
            return Fail(NativeHost12Status::InvalidHost, kVmcsFieldHostCr3);
        // newer host modes need their own state fields before they can be checked
        if ((cr4 >> 32) != 0) return Fail(NativeHost12Status::Unsupported, kVmcsFieldHostCr4);
        return true;
    }

    bool Selectors() {
        constexpr u32 fields[] = {kVmcsFieldHostEsSelector, kVmcsFieldHostCsSelector, kVmcsFieldHostSsSelector,
            kVmcsFieldHostDsSelector, kVmcsFieldHostFsSelector, kVmcsFieldHostGsSelector, kVmcsFieldHostTrSelector};
        for (const auto field : fields) {
            u64 value = 0;
            if (!Read(field, value)) return false;
            if ((value & 7U) != 0 ||
                (value == 0 && (field == kVmcsFieldHostCsSelector || field == kVmcsFieldHostTrSelector)))
                return Fail(NativeHost12Status::InvalidHost, field);
        }
        return true;
    }

    bool Addresses() {
        constexpr u32 fields[] = {kVmcsFieldHostFsBase, kVmcsFieldHostGsBase, kVmcsFieldHostTrBase,
            kVmcsFieldHostGdtrBase, kVmcsFieldHostIdtrBase, kVmcsFieldHostRip,
            kVmcsFieldHostSysenterEsp, kVmcsFieldHostSysenterEip};
        for (const auto field : fields) {
            u64 value = 0;
            if (!Read(field, value)) return false;
            if (!Canonical(value, capabilities.linear_bits)) return Fail(NativeHost12Status::InvalidHost, field);
        }
        u64 value = 0;
        return Read(kVmcsFieldHostRsp, value) && Read(kVmcsFieldHostSysenterCs, value);
    }

    bool PatAndEfer() {
        u64 value = 0;
        if ((result.exit_controls & (1U << 19)) != 0) {
            if (!Read(kVmcsFieldHostPat, value)) return false;
            for (u32 index = 0; index < 8; ++index) {
                const u64 type = (value >> (index * 8U)) & 0xFFU;
                if (type > 7 || type == 2 || type == 3)
                    return Fail(NativeHost12Status::InvalidHost, kVmcsFieldHostPat);
            }
        }
        if ((result.exit_controls & (1U << 21)) != 0) {
            if (!Read(kVmcsFieldHostEfer, value)) return false;
            if ((value & ~capabilities.efer_allowed) != 0 || (value & kEferMode) != kEferMode)
                return Fail(NativeHost12Status::InvalidHost, kVmcsFieldHostEfer);
        }
        return true;
    }

    bool Perf() {
        if ((result.exit_controls & (1U << 12)) == 0) return true;
        if (!capabilities.perf_known) return Fail(NativeHost12Status::Unsupported, kVmcsFieldHostPerfGlobalCtrl);
        u64 value = 0;
        if (!Read(kVmcsFieldHostPerfGlobalCtrl, value)) return false;
        return (value & ~capabilities.perf_allowed) == 0 ||
            Fail(NativeHost12Status::InvalidHost, kVmcsFieldHostPerfGlobalCtrl);
    }

    bool Cet() {
        if ((result.exit_controls & (1U << 28)) == 0) return true;
        u64 value = 0;
        if (!Read(kVmcsFieldHostSCet, value)) return false;
        const u64 allowed = (capabilities.cet_ss ? 3U : 0U) |
            (capabilities.cet_ibt ? 0xFFFFFFFFFFFFFC3CULL : 0ULL);
        if ((value & ~allowed) != 0 || (value & 0xC00U) == 0xC00U || !Canonical(value, capabilities.linear_bits))
            return Fail(NativeHost12Status::InvalidHost, kVmcsFieldHostSCet);
        if (!Read(kVmcsFieldHostSsp, value)) return false;
        if ((value & 3U) != 0 || !Canonical(value, capabilities.linear_bits))
            return Fail(NativeHost12Status::InvalidHost, kVmcsFieldHostSsp);
        if (!Read(kVmcsFieldHostInterruptSspTable, value)) return false;
        return Canonical(value, capabilities.linear_bits) ||
            Fail(NativeHost12Status::InvalidHost, kVmcsFieldHostInterruptSspTable);
    }
};

}  // namespace

NativeHost12Status ValidateNativeHost12(const NativeVmcs02Input& input,
    const NativeHost12Capabilities& capabilities, u64 source_efer, NativeHost12Result& result) {
    result = {};
    if (input.capabilities == nullptr || input.read12 == nullptr || capabilities.physical_bits < 32 ||
        capabilities.physical_bits > 52 || (capabilities.linear_bits != 48 && capabilities.linear_bits != 57) ||
        (capabilities.efer_allowed & kEferMode) != kEferMode) return result.status;
    Validator validator{input, capabilities, result};
    u64 controls = 0;
    if (!validator.Read(kVmcsFieldExitControls, controls)) return result.status;
    result.exit_controls = static_cast<u32>(controls);
    const bool host64 = (controls & (1U << 9)) != 0;
    const bool source64 = (source_efer & (1ULL << 10)) != 0;
    if (host64 != source64) {
        validator.Fail(NativeHost12Status::InvalidHost, kVmcsFieldExitControls);
    } else if (!host64) {
        validator.Fail(NativeHost12Status::Unsupported, kVmcsFieldExitControls);
    } else if (validator.Registers() && validator.Selectors() && validator.Addresses() &&
               validator.PatAndEfer() && validator.Perf() && validator.Cet()) result.status = NativeHost12Status::Valid;
    if (result.status != NativeHost12Status::Valid) result.state.count = 0;
    return result.status;
}

NativeVmcs02Status ValidateNativeVmcs02HostProfile(const NativeVmcsImage& source01,
    const NativeVmcs02Input& input, const NativeHost12Capabilities& capabilities,
    NativeVmcs02Status plan_status, const NativeVmcs02Plan& plan, NativeHost12Result& result) {
    using Status = NativeVmcs02Status;
    result = {};
    const bool host_mode_gate = plan_status == Status::UnsupportedControl &&
        (plan.failure_field == kVmcsFieldEntryControls || plan.failure_field == kVmcsFieldExitControls);
    if (plan_status != Status::Success && !host_mode_gate) return plan_status;
    u64 efer = 0;
    if (!source01.Get(kVmcsFieldGuestEfer, efer)) return Status::PhysicalFailure;
    const auto checked = ValidateNativeHost12(input, capabilities, efer, result);
    if (checked == NativeHost12Status::InvalidHost) return Status::InvalidHost;
    if (checked == NativeHost12Status::Unsupported) return Status::UnsupportedControl;
    return checked == NativeHost12Status::Valid ? plan_status : Status::PhysicalFailure;
}

}  // namespace knhv
