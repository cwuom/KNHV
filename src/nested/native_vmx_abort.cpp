#include "knhv_native_vmx_abort.h"

namespace knhv {
namespace {

bool SameFailure(const NativeMsrTransferState& a, const NativeMsrTransferState& b);
bool EmptySource(const NativeVmxAbortInput& source) {
    const auto& id = source.expected;
    const auto& descriptors = source.descriptors;
    return source.owner == nullptr && source.ticket == nullptr && source.capture == nullptr && source.transfer == nullptr &&
        source.assembly == nullptr && source.bank == nullptr && source.control == nullptr &&
        source.root_owner == 0 && source.vmcs01 == 0 && source.vmcs02 == 0 &&
        id.capability_generation == 0 && id.epoch == 0 && id.sequence == 0 && id.serial == 0 && id.vmcs == 0 &&
        id.cpu == ~u32{0} && id.model_generation == 0 && id.origin == NativeMsrLiveOrigin::Normal01 &&
        descriptors.lists == nullptr && descriptors.physical_bits == 0 && descriptors.vmx_basic == 0 &&
        descriptors.vmx_misc == 0 && !descriptors.vmx_misc_known && descriptors.memory.context == nullptr &&
        descriptors.memory.check == nullptr && descriptors.memory.read == nullptr && descriptors.memory.write == nullptr &&
        descriptors.msrs.context == nullptr && descriptors.msrs.read == nullptr && descriptors.msrs.write == nullptr;
}
bool Virgin(const NativeVmxAbortState& state) {
    for (const auto& range : state.lists.ranges) if (range.address != 0 || range.count != 0) return false;
    return EmptySource(state.source) && SameFailure(state.failure, {}) && state.step == NativeVmxAbortStep::None &&
        state.region_gpa == 0 && state.indicator_address == 0 && state.code == 0 && state.observed_indicator == 0 &&
        state.raw_exit_reason == 0 && !state.entry_failure && state.feature_control == 0 &&
        state.lists.status == NativeMsrListsStatus::InvalidInput && state.lists.max_entries == 0 && state.lists.failure_field == ~u32{0} &&
        state.write_result.status == NativeMemoryStatus::InvalidRange && state.read_result.status == NativeMemoryStatus::InvalidRange &&
        state.write_result.transferred == 0 && state.read_result.transferred == 0 &&
        !state.write_attempted && !state.written && !state.confirmed;
}

bool Journal(const NativeMsrTransferState& transfer, const NativeMsrListRange& range) {
    const auto& access = transfer.access;
    const bool store = access.kind == NativeMsrListKind::ExitStore;
    if ((!store && access.kind != NativeMsrListKind::ExitLoad) || transfer.status != NativeMsrTransferStatus::VirtualAbort ||
        transfer.abort_code != (store ? 1U : 4U) || access.in_flight || !transfer.msr_index_known ||
        transfer.completed_entries >= range.count || access.index != transfer.completed_entries ||
        access.address != range.address + static_cast<u64>(access.index) * 16 ||
        access.memory_status != NativeMemoryStatus::Success || transfer.raw_exit_reason != 0 || transfer.qualification != 0 ||
        transfer.committed_msrs != (store ? 0 : transfer.completed_entries) ||
        transfer.completed_stores != (store ? transfer.completed_entries : 0)) return false;
    if (access.step == NativeMsrTransferStep::ReadEntry)
        return access.requested == 16 && access.transferred == 16 && !transfer.msr_status_known;
    return access.step == (store ? NativeMsrTransferStep::ReadMsr : NativeMsrTransferStep::WriteMsr) &&
        access.requested == 0 && access.transferred == 0 && transfer.effects_possible &&
        transfer.msr_status_known && transfer.msr_status == NativeMsrValueStatus::GuestGp;
}

bool Descriptors(const NativeVmxAbortInput& input) {
    if (!AreNativeMsrListDescriptorsValid(input.descriptors)) return false;
    constexpr u32 counts[] = {kVmcsFieldVmentryMsrLoadCount, kVmcsFieldExitMsrStoreCount, kVmcsFieldExitMsrLoadCount};
    constexpr u32 addresses[] = {kVmcsFieldVmentryMsrLoadAddress, kVmcsFieldVmexitMsrStoreAddress, kVmcsFieldVmexitMsrLoadAddress};
    for (u32 kind = 0; kind < kNativeMsrListKinds; ++kind) {
        const auto& range = input.descriptors.lists->ranges[kind];
        u64 count = 0, address = 0;
        if (!ReadNestedVmcsField(input.owner->vcpu, counts[kind], &count) || count != range.count ||
            (count != 0 && (!ReadNestedVmcsField(input.owner->vcpu, addresses[kind], &address) || address != range.address))) return false;
    }
    return true;
}

bool Source(const NativeVmxAbortInput& input, bool shutdown) {
    if (input.owner == nullptr || input.ticket == nullptr || input.capture == nullptr || input.transfer == nullptr ||
        input.control == nullptr || input.bank == nullptr || input.assembly == nullptr ||
        !IsNativeVmcsFrame(input.vmcs01) || !IsNativeVmcsFrame(input.vmcs02) || input.vmcs01 == input.vmcs02 ||
        !(shutdown ? ValidateQuarantinedNestedEntry(*input.owner, *input.ticket) : ValidatePreparedNestedEntry(*input.owner, *input.ticket)) ||
        !IsNativeVmEntryControlValid(*input.control, input.root_owner, input.vmcs02) || input.control->original_vmcs != input.vmcs01 ||
        input.control->sequence != input.ticket->sequence || input.control->phase !=
            (shutdown ? NativeVmEntryPhase::Aborted02 : NativeVmEntryPhase::Pending02)) return false;
    const auto& id = input.expected;
    const auto& owner = *input.owner;
    const auto& capture = *input.capture;
    const auto& transfer = *input.transfer;
    u64 raw = 0;
    if (!MatchNativeMsrLiveIdentity(id, id) || id.origin != NativeMsrLiveOrigin::Normal02 || id.epoch != owner.epoch ||
        id.sequence != input.ticket->sequence || id.vmcs != input.vmcs02 || id.cpu != owner.logical_index ||
        id.model_generation != owner.generation || !IsNativeMsrHostSource(*input.assembly, id, capture.entry_failure) ||
        !IsNativeVmxMsrBankUsable(input.bank, id.capability_generation, id.cpu) ||
        (input.bank->capabilities.feature_control & 7U) != 5 ||
        input.bank->capabilities.vmx_basic != input.descriptors.vmx_basic || (input.descriptors.vmx_basic & (1ULL << 49)) != 0 ||
        !capture.Succeeded() || capture.metadata.count > kNativeVmcsImageCapacity || capture.guest.count > kNativeVmcsImageCapacity ||
        !capture.metadata.Get(kVmcsFieldExitReason, raw) || raw != capture.raw_reason ||
        capture.entry_failure != ((raw & 0x80000000U) != 0) ||
        (capture.entry_failure && ((raw & 0x7FFFFFFFU) != 33 && (raw & 0x7FFFFFFFU) != 34 && (raw & 0x7FFFFFFFU) != 41)) ||
        (capture.entry_failure && transfer.access.kind == NativeMsrListKind::ExitStore) || !Descriptors(input)) return false;
    const u32 kind = static_cast<u32>(transfer.access.kind);
    const u32 bits = (input.descriptors.vmx_basic & (1ULL << 48)) != 0 ? 32U : input.descriptors.physical_bits;
    return kind < kNativeMsrListKinds && IsNativeVmcsFrame(owner.frozen.region_gpa) &&
        owner.frozen.region_gpa < (1ULL << bits) && Journal(transfer, input.descriptors.lists->ranges[kind]);
}

bool SameFailure(const NativeMsrTransferState& a, const NativeMsrTransferState& b) {
    return a.status == b.status && a.msr_status == b.msr_status && a.completed_entries == b.completed_entries &&
        a.committed_msrs == b.committed_msrs && a.completed_stores == b.completed_stores && a.failure_msr == b.failure_msr &&
        a.qualification == b.qualification && a.raw_exit_reason == b.raw_exit_reason && a.abort_code == b.abort_code &&
        a.msr_status_known == b.msr_status_known && a.msr_index_known == b.msr_index_known && a.effects_possible == b.effects_possible &&
        a.access.kind == b.access.kind && a.access.step == b.access.step && a.access.index == b.access.index &&
        a.access.address == b.access.address && a.access.requested == b.access.requested && a.access.transferred == b.access.transferred &&
        a.access.memory_status == b.access.memory_status && a.access.in_flight == b.access.in_flight;
}

bool Same(const NativeVmxAbortInput& input, const NativeVmxAbortState& state) {
    const auto& source = state.source;
    if (source.owner != input.owner || source.ticket != input.ticket || source.capture != input.capture ||
        source.transfer != input.transfer || source.assembly != input.assembly || source.bank != input.bank ||
        source.control != input.control || source.root_owner != input.root_owner || source.vmcs01 != input.vmcs01 || source.vmcs02 != input.vmcs02 ||
        state.raw_exit_reason != input.capture->raw_reason || state.entry_failure != input.capture->entry_failure ||
        !MatchNativeMsrLiveIdentity(source.expected, input.expected) || !SameFailure(state.failure, *input.transfer) ||
        state.feature_control != input.bank->capabilities.feature_control || state.region_gpa != input.owner->frozen.region_gpa ||
        state.indicator_address != state.region_gpa + 4 || state.code != input.transfer->abort_code ||
        source.descriptors.vmx_basic != input.descriptors.vmx_basic || source.descriptors.vmx_misc != input.descriptors.vmx_misc ||
        source.descriptors.physical_bits != input.descriptors.physical_bits ||
        source.descriptors.vmx_misc_known != input.descriptors.vmx_misc_known ||
        state.lists.max_entries != input.descriptors.lists->max_entries || state.lists.status != input.descriptors.lists->status) return false;
    for (u32 kind = 0; kind < kNativeMsrListKinds; ++kind) {
        const auto& range = state.lists.ranges[kind];
        const auto& current = input.descriptors.lists->ranges[kind];
        if (range.address != current.address || range.count != current.count) return false;
    }
    return true;
}

bool Confirmed(const NativeVmxAbortState& state) {
    return state.write_attempted && state.written && state.confirmed && state.observed_indicator == state.code &&
        state.write_result.status == NativeMemoryStatus::Success && state.write_result.transferred == 4 &&
        state.read_result.status == NativeMemoryStatus::Success && state.read_result.transferred == 4;
}

}  // namespace

bool PrepareNativeVmxAbort(const NativeVmxAbortInput& input, NativeVmxAbortState& state) {
    if (state.status != NativeVmxAbortStatus::Idle) return false;
    const bool virgin = Virgin(state);
    state.status = NativeVmxAbortStatus::Failed;
    if (!virgin || !Source(input, false)) return false;
    state.source = input;
    state.failure = *input.transfer;
    state.lists = *input.descriptors.lists;
    state.feature_control = input.bank->capabilities.feature_control;
    state.region_gpa = input.owner->frozen.region_gpa;
    state.indicator_address = state.region_gpa + 4;
    state.code = input.transfer->abort_code;
    state.raw_exit_reason = input.capture->raw_reason;
    state.entry_failure = input.capture->entry_failure;
    state.step = NativeVmxAbortStep::Prepare;
    state.status = NativeVmxAbortStatus::Prepared;
    return true;
}
bool ValidateNativeVmxAbort(const NativeVmxAbortInput& input, const NativeVmxAbortState& state) {
    return state.status == NativeVmxAbortStatus::Prepared && Source(input, false) && Same(input, state);
}
bool SealNativeVmxAbort(const NativeVmxAbortInput& input, NativeVmxAbortState& state) {
    if (!ValidateNativeVmxAbort(input, state) || state.step != NativeVmxAbortStep::FinalCurrent ||
        !Confirmed(state)) return false;
    state.step = NativeVmxAbortStep::Control;
    input.owner->quarantined = true;
    if (!AbortNativeVmEntryControl(*input.control, input.vmcs02, input.ticket->sequence)) return false;
    state.step = NativeVmxAbortStep::Complete;
    state.status = NativeVmxAbortStatus::Shutdown;
    return true;
}
bool IsNativeVmxAbortParkReady(const NativeVmxAbortInput& input, const NativeVmxAbortState& state) {
    return state.status == NativeVmxAbortStatus::Shutdown && state.step == NativeVmxAbortStep::Complete &&
        Confirmed(state) &&
        Source(input, true) && Same(input, state);
}
bool CanReleaseNativeVmxAbort(const NativeVmxAbortState& state) {
    return state.status == NativeVmxAbortStatus::Idle && Virgin(state);
}
bool IsNativeVmxAbortAccess(const NativeVmxAbortState& state, u64 address, u32 length, NativeMemoryAccess mode) {
    if (state.status != NativeVmxAbortStatus::Prepared || length != 4 || !state.write_attempted ||
        address != state.indicator_address || address != state.region_gpa + 4 || (address & 0xFFFU) != 4) return false;
    if (mode == NativeMemoryAccess::Write) return state.step == NativeVmxAbortStep::Write && !state.written;
    return mode == NativeMemoryAccess::Read && state.step == NativeVmxAbortStep::Readback && state.written;
}

}  // namespace knhv
