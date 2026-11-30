#include "knhv_native_msr_exit_binding.h"

namespace knhv {
namespace {

bool Identity(const NativeExitMsrBindInput& input) {
    const auto& source = input.source;
    const auto& owner = *input.owner;
    const auto* cpu = owner.vcpu;
    if (cpu == nullptr || owner.quarantined || owner.epoch == 0 || source.epoch != owner.epoch ||
        owner.logical_index != source.cpu || source.cpu == ~u32{0} || source.region_gpa == 0 ||
        !IsNativeVmcsFrame(source.region_gpa) || cpu->version != kNestedModelVersion || cpu->size < sizeof(*cpu) ||
        cpu->vmxon_active == 0 || cpu->vmxe_enabled == 0 || cpu->l2_running != 0 ||
        cpu->current_vmcs_gpa != source.region_gpa || cpu->generation != source.model_generation) return false;
    if (!owner.pending) return cpu->reserved == 0 && owner.sequence == source.sequence;
    return input.ticket != nullptr && source.sequence != ~u64{0} && source.sequence + 1 == input.ticket->sequence &&
        ValidatePreparedNestedEntry(owner, *input.ticket);
}

bool Root(const NativeVmcsImage& image) {
    u64 entry = 0, exit = 0;
    constexpr u32 required_entry = (1U << 2) | (1U << 14) | (1U << 15);
    constexpr u32 required_exit = (1U << 2) | (1U << 9) | (0xFU << 18);
    if (!image.Get(kVmcsFieldEntryControls, entry) || (entry & required_entry) != required_entry ||
        !image.Get(kVmcsFieldExitControls, exit) || (exit & required_exit) != required_exit || (exit & (1U << 12)) != 0) return false;
    constexpr u32 counts[] = {kVmcsFieldVmentryMsrLoadCount, kVmcsFieldExitMsrStoreCount, kVmcsFieldExitMsrLoadCount};
    for (const auto field : counts) {
        u64 count = 0;
        if (!image.Get(field, count) || count != 0) return false;
    }
    return true;
}

bool ReadModel(void* context, u32 field, u64& value) {
    return ReadNestedVmcsField(static_cast<const NestedVcpu*>(context), field, &value);
}

}  // namespace

bool DescribeNativeExitMsrArea(const NativeExitMsrBindInput& input, NativeMsrExitArea& area) {
    area = {};
    if (input.owner == nullptr || input.preflight == nullptr || input.host == nullptr || input.bank == nullptr ||
        input.source01 == nullptr || input.abort == nullptr || !Identity(input) || !CanReleaseNativeVmxAbort(*input.abort)) return false;
    const auto& host = *input.host;
    const auto& source = input.source;
    const auto basic = input.bank->capabilities.vmx_basic;
    if (!host.ready || !host.vmx_misc_known || host.generation != source.capability_generation || host.logical_index != source.cpu ||
        host.capabilities.physical_bits < 32 || host.capabilities.physical_bits > 52 ||
        (source.region_gpa >> host.capabilities.physical_bits) != 0 ||
        !IsNativeVmxMsrBankUsable(input.bank, source.capability_generation, source.cpu) ||
        (input.bank->capabilities.feature_control & 7U) != 5 || (basic & (1ULL << 49)) != 0 || !Root(*input.source01)) return false;
    NativeMsrListsPlan lists{};
    const NativeMsrListsInput descriptors{input.owner->vcpu, ReadModel, host.capabilities.physical_bits,
        basic, host.vmx_misc, host.vmx_misc_known};
    if (ValidateNativeMsrLists(descriptors, lists) != NativeMsrListsStatus::Success ||
        (lists.ranges[1].count == 0 && lists.ranges[2].count == 0)) return false;
    NativeMsrTransferInput checked{};
    checked.lists = &lists;
    checked.physical_bits = host.capabilities.physical_bits;
    checked.vmx_basic = basic;
    checked.vmx_misc = host.vmx_misc;
    checked.vmx_misc_known = host.vmx_misc_known;
    if (!AreNativeMsrPreflightDescriptorsValid(checked, *input.preflight)) return false;
    area = {lists, source.capability_generation, source.cpu, true};
    return true;
}

}  // namespace knhv
