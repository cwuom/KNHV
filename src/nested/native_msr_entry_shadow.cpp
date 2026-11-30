#include "knhv_native_msr_entry_shadow.h"
#include "knhv_debugctl_capability.h"
#include "knhv_native_msr_access.h"
#include "knhv_cet_user_state.h"
#include <cstdint>

namespace knhv {

namespace {

constexpr u64 kDigestBasis = 14695981039346656037ULL;
constexpr u64 kDigestPrime = 1099511628211ULL;

u64 AppendDigest(u64 digest, const NativeMsrListEntry& entry) {
    const auto* bytes = reinterpret_cast<const u8*>(&entry);
    for (u32 index = 0; index < sizeof(entry); ++index) digest = (digest ^ bytes[index]) * kDigestPrime;
    return digest;
}

bool Policy(const NativeMsrShadowPolicy& policy, const NativeMsrShadowIdentity& source) {
    return policy.host != nullptr && policy.host->ready && policy.root_restore_known &&
        policy.host->generation == source.capability_generation && policy.host->logical_index == source.cpu &&
        (policy.host->capabilities.linear_bits == 48 || policy.host->capabilities.linear_bits == 57) &&
        IsNativeVmxMsrBankUsable(policy.bank, source.capability_generation, source.cpu);
}
bool Canonical(u64 value, u32 bits) {
    const u64 upper = value >> (bits - 1);
    return upper == 0 || upper == (~u64{0} >> (bits - 1));
}
bool Valid(const NativeEntryMsrShadowInput& input) {
    NativeMsrTransferInput descriptors{};
    descriptors.lists = input.lists;
    descriptors.physical_bits = input.physical_bits;
    descriptors.vmx_basic = input.vmx_basic;
    descriptors.vmx_misc = input.vmx_misc;
    descriptors.vmx_misc_known = input.vmx_misc_known;
    const auto& source = input.source;
    if (!AreNativeMsrListDescriptorsValid(descriptors) || input.identity == nullptr ||
        source.capability_generation == 0 || source.epoch == 0 || source.cpu == ~u32{0} ||
        source.region_gpa == 0 || (source.region_gpa & 0xFFFU) != 0 ||
        (source.region_gpa >> input.physical_bits) != 0) return false;
    const auto& range = input.lists->ranges[0];
    if (range.count == 0) return true;
    const u32 bits = (input.vmx_basic & (1ULL << 48)) != 0 ? 32U : input.physical_bits;
    const u64 limit = 1ULL << bits;
    const u64 bytes = static_cast<u64>(input.capacity) * 16;
    const u64 source_bytes = static_cast<u64>(range.count) * 16;
    return input.memory.read != nullptr && input.destination != nullptr && input.capacity >= range.count &&
        input.capacity <= kNativeEntryMsrShadowCapacity && (reinterpret_cast<std::uintptr_t>(input.destination) & 7U) == 0 &&
        input.physical != 0 && (input.physical & 15U) == 0 && input.physical < limit && bytes <= limit - input.physical &&
        (input.physical + bytes <= range.address || range.address + source_bytes <= input.physical) &&
        ((input.vmx_basic >> 50) & 15U) == 6 && Policy(input.policy, source) &&
        input.vmx_basic == input.policy.bank->capabilities.vmx_basic;
}
bool Failed(NativeEntryMsrShadowState& state, NativeMemoryStatus cause) {
    state.access.memory_status = cause;
    state.access.in_flight = false;
    state.status = NativeMsrShadowStatus::BackendFailure;
    return false;
}

}  // namespace

bool DescribeNativeEntryMsrShadow(const NativeEntryMsrShadowState& state, const NativeMsrListEntry* entries,
    u32 capacity, NativeMsrEntryArea& area) {
    area = {};
    const auto& source = state.source;
    if (state.status != NativeMsrShadowStatus::Prepared || state.copied_entries != state.range.count ||
        state.range.count > kNativeEntryMsrShadowCapacity || state.first_guaranteed_failure > state.range.count ||
        state.access.in_flight || state.access.step != NativeMsrTransferStep::Complete ||
        source.capability_generation == 0 || source.epoch == 0 || source.cpu == ~u32{0} ||
        source.region_gpa == 0 || (source.region_gpa & 0xFFFU) != 0 || (source.region_gpa >> 52) != 0) return false;
    u64 digest = kDigestBasis;
    if (state.range.count != 0) {
        const u64 bytes = static_cast<u64>(state.range.count) * 16;
        if (entries == nullptr || capacity < state.range.count || capacity > kNativeEntryMsrShadowCapacity ||
            (reinterpret_cast<std::uintptr_t>(entries) & 7U) != 0 || (state.range.address & 15U) != 0 ||
            state.range.address >= (1ULL << 52) || bytes > (1ULL << 52) - state.range.address ||
            state.physical == 0 || (state.physical & 15U) != 0 || state.physical >= (1ULL << 52) ||
            bytes > (1ULL << 52) - state.physical) return false;
        for (u32 index = 0; index < state.range.count; ++index) digest = AppendDigest(digest, entries[index]);
    }
    if (digest != state.content_digest) return false;
    area = {state.range, state.range.count == 0 ? 0 : state.physical, source.capability_generation, source.cpu, true};
    return true;
}

NativeMsrShadowEntry ClassifyNativeMsrShadowEntry(const NativeMsrShadowPolicy& policy,
    const NativeMsrShadowIdentity& source, const NativeMsrListEntry& entry) {
    using Status = NativeMsrShadowEntry;
    if (!Policy(policy, source)) return Status::BackendFailure;
    const u32 msr = entry.index;
    const u64 value = entry.value;
    if (entry.reserved != 0 || (msr >= 0x800U && msr <= 0x8FFU) || msr == 0xC0000100U || msr == 0xC0000101U)
        return Status::HardwareFailure;
    if (IsNativeVmxMsr(msr)) {
        if (msr == kNativeFeatureControlMsr && (policy.bank->capabilities.feature_control & 1U) == 0)
            return Status::Unsupported;
        const auto result = QueryNativeVmxMsrTransfer(policy.bank, source.capability_generation, source.cpu, msr, true);
        return result.status == NativeMsrValueStatus::GuestGp ? Status::HardwareFailure : Status::BackendFailure;
    }
    if (msr == 0x174) return Status::Safe;
    if (msr == kNativeTscAuxMsr) {
        if (!policy.host->tsc_aux_available) return Status::Unsupported;
        return value <= 0xFFFFFFFFULL ? Status::Safe : Status::HardwareFailure;
    }
    if (msr == 0x175 || msr == 0x176 || msr == 0xC0000102U)
        return Canonical(value, policy.host->capabilities.linear_bits) ? Status::Safe : Status::HardwareFailure;
    if (msr == 0x1D9) {
        if (value == 0) return Status::Safe;
        if (value != kNativeDebugctlBusLock) return Status::Unsupported;
        return policy.host->capabilities.bus_lock_detect ? Status::Safe : Status::HardwareFailure;
    }
    if (msr == 0x277) {
        for (u32 slot = 0; slot < 8; ++slot) {
            const u64 type = (value >> (slot * 8)) & 0xFFU;
            if (type > 7 || type == 2 || type == 3) return Status::HardwareFailure;
        }
        return Status::Safe;
    }
    if (msr == 0xC0000080U) {
        if ((policy.host->capabilities.efer_allowed & 0x500U) != 0x500U) return Status::BackendFailure;
        return (value & ~policy.host->capabilities.efer_allowed) == 0 ? Status::Safe : Status::HardwareFailure;
    }
    if (msr == 0xDA0) {
        if (!policy.host->xss_available || (value & ~policy.host->xss_arch_mask) != 0) return Status::HardwareFailure;
        return policy.xss_frame_known && (value & ~policy.xss_frame_mask) == 0 ? Status::Safe : Status::Unsupported;
    }
    if (msr == 0x6A0 || msr == 0x6A7) {
        const auto& capabilities = policy.host->capabilities;
        const bool present = msr == 0x6A0 ? capabilities.cet_ss || capabilities.cet_ibt : capabilities.cet_ss;
        if (!present) return Status::HardwareFailure;
        const CetUserContract contract{capabilities.linear_bits, capabilities.cet_ss, capabilities.cet_ibt, true};
        const bool valid = msr == 0x6A0 ? IsCetUserControlValid(value, contract) :
            IsCetPl3SspValid(value, capabilities.linear_bits);
        if (!valid) return Status::HardwareFailure;
        return policy.cet_user_frame_known ? Status::Safe : Status::Unsupported;
    }
    return Status::Unsupported;
}

bool IsNativeEntryMsrShadowRead(const NativeEntryMsrShadowState& state, u64 address, u32 length) {
    const auto& access = state.access;
    return state.status == NativeMsrShadowStatus::Copying && access.in_flight &&
        access.kind == NativeMsrListKind::EntryLoad && access.step == NativeMsrTransferStep::ReadEntry &&
        access.index == state.copied_entries && access.index < state.range.count &&
        address == state.range.address + static_cast<u64>(access.index) * 16 && access.address == address &&
        length == 16 && access.requested == length;
}

bool PrepareNativeEntryMsrShadow(const NativeEntryMsrShadowInput& input, NativeEntryMsrShadowState& state) {
    if (state.status != NativeMsrShadowStatus::Idle) return false;
    if (state.copied_entries != 0 || state.first_guaranteed_failure != 0 || state.content_digest != 0 || state.access.in_flight || !Valid(input)) {
        state.status = NativeMsrShadowStatus::InvalidInput;
        return false;
    }
    state.source = input.source;
    state.range = input.lists->ranges[0];
    state.physical = input.physical;
    state.content_digest = kDigestBasis;
    state.status = NativeMsrShadowStatus::Copying;
    if (!input.identity(input.owner)) return Failed(state, NativeMemoryStatus::HostFailure);
    while (state.copied_entries < state.range.count) {
        const u32 index = state.copied_entries;
        const u64 address = state.range.address + static_cast<u64>(index) * 16;
        state.access = {NativeMsrListKind::EntryLoad, NativeMsrTransferStep::ReadEntry, index,
            address, 16, 0, NativeMemoryStatus::Success, true};
        NativeMsrListEntry entry{};
        const auto result = input.memory.read(input.memory.context, address, &entry, sizeof(entry));
        state.access.transferred = result.transferred;
        state.access.memory_status = result.status;
        state.access.in_flight = false;
        if (!input.identity(input.owner)) return Failed(state, NativeMemoryStatus::HostFailure);
        if (result.status != NativeMemoryStatus::Success || result.transferred != sizeof(entry))
            return Failed(state, result.status == NativeMemoryStatus::Success ? NativeMemoryStatus::HostFailure : result.status);
        state.failure_msr = entry.index;
        const auto classified = state.first_guaranteed_failure != 0 ? NativeMsrShadowEntry::Safe :
            ClassifyNativeMsrShadowEntry(input.policy, input.source, entry);
        if (classified == NativeMsrShadowEntry::BackendFailure) return Failed(state, NativeMemoryStatus::HostFailure);
        if (classified == NativeMsrShadowEntry::Unsupported) { state.status = NativeMsrShadowStatus::Unsupported; return false; }
        input.destination[index] = entry;
        state.content_digest = AppendDigest(state.content_digest, entry);
        ++state.copied_entries;
        if (classified == NativeMsrShadowEntry::HardwareFailure) state.first_guaranteed_failure = index + 1;
        state.failure_msr = ~u32{0};
    }
    if (!input.identity(input.owner)) return Failed(state, NativeMemoryStatus::HostFailure);
    state.access.step = NativeMsrTransferStep::Complete;
    state.status = NativeMsrShadowStatus::Prepared;
    return true;
}

}  // namespace knhv
