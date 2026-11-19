#include "knhv_vmx_probe_payload.h"

#include "knhv_exit.h"
#include "knhv_vmx_capability.h"

#include <string.h>

namespace knhv {
namespace {

constexpr u32 kStoreBytes = 10U;
constexpr u32 kCpuidBytes = 2U;
constexpr u32 kRoundBytes = kStoreBytes + kCpuidBytes;
constexpr u32 kUd2Bytes = 2U;
constexpr u8 kBreakpointPadding = 0xCC;
constexpr u32 kProbeActiveGuest = 0U;
constexpr u32 kRecoveryStepCount =
    static_cast<u32>(VmxProbeRecoveryStep::ReferencesDrained) + 1U;
static_assert(kVmxProbePayloadMarkerCount * kRoundBytes + kUd2Bytes ==
              kVmxProbePayloadCodeBytes);
static_assert(kVmxProbePayloadCodeBytes <= kEptPageSize);
static_assert(kVmxProbePayloadMarkerCount * sizeof(u32) <= kEptPageSize);
static_assert(kVmxProbeResultGpa > kVmxProbeCodeGpa + kVmxProbePayloadCodeBytes);
static_assert(kVmxProbeResultGpa + kEptPageSize - kVmxProbeCodeGpa <= 0x7FFFFFFFULL);

bool HasValidPayloadArguments(u32 ticket, const VmxProbePayloadPage& code,
                               const VmxProbePayloadPage& result) {
    return ticket != 0 && ticket != ~u32{0} && &code != &result;
}

bool MatchesProbeIdentity(const VmxProbeEptIdentity& actual,
                          const VmxProbeEptIdentity& expected) {
    return actual.session.client_id == expected.session.client_id &&
           actual.session.generation == expected.session.generation &&
           actual.session.reserved == expected.session.reserved &&
           actual.generation == expected.generation &&
           actual.logical_index == expected.logical_index;
}

bool MatchesHardwareBinding(const VmxProbeHardwareBinding& actual,
                            const VmxProbeHardwareBinding& expected) {
    return MatchesProbeIdentity(actual.identity, expected.identity) &&
           actual.launch_sequence == expected.launch_sequence &&
           actual.vmcs_frame == expected.vmcs_frame && actual.ept_pointer == expected.ept_pointer;
}

bool MatchesPageInventory(const VmxProbePageInventory& actual,
                          const VmxProbePageInventory& expected) {
    if (actual.count != expected.count ||
        !MatchesProbeIdentity(actual.identity, expected.identity)) return false;
    for (u32 index = 0; index < expected.count; ++index) {
        const auto& page = actual.pages[index];
        const auto& retained = expected.pages[index];
        if (page.guest_physical != retained.guest_physical ||
            page.backing_physical != retained.backing_physical ||
            page.role != retained.role) return false;
    }
    return true;
}

bool MatchesProbeAddressSpace(const GuestAddressSpace& actual, const GuestAddressSpace& expected) {
    return actual.cr0 == expected.cr0 && actual.cr3 == expected.cr3 &&
           actual.cr4 == expected.cr4 && actual.efer == expected.efer &&
           actual.rflags == expected.rflags && actual.cpl == expected.cpl &&
           actual.max_physical_address_bits == expected.max_physical_address_bits &&
           actual.policy == expected.policy && actual.supports_1gb_pages == expected.supports_1gb_pages &&
           actual.supports_la57 == expected.supports_la57;
}

bool MatchesResultPage(const VmxProbePayloadPage& result, u32 first, u32 second) {
    u32 slots[kVmxProbePayloadMarkerCount];
    memcpy(slots, result, sizeof(slots));
    if (slots[0] != first || slots[1] != second) return false;
    for (u32 offset = sizeof(slots); offset < kEptPageSize; ++offset) {
        if (result[offset] != 0) return false;
    }
    return true;
}

const VmxProbePayloadPage* ResolveResidentPayload(const VmxProbeResidentBacking& backing,
                                                  u64 gpa, VmxProbePageRole role) {
    for (u32 index = 0; index < backing.inventory.count; ++index) {
        const auto& page = backing.inventory.pages[index];
        if (page.role == role && page.guest_physical == gpa) {
            return backing.lookup_payload(backing.readback.context, page.backing_physical);
        }
    }
    return nullptr;
}

void EncodeProbePayload(u32 ticket, u8 (&bytes)[kVmxProbePayloadCodeBytes]) {
    const u32 markers[kVmxProbePayloadMarkerCount] = {ticket, ~ticket};
    for (u32 index = 0; index < kVmxProbePayloadMarkerCount; ++index) {
        const u32 start = index * kRoundBytes;
        const u64 slot = kVmxProbeResultGpa + index * sizeof(u32);
        const u64 next_rip = kVmxProbeCodeGpa + start + kStoreBytes;
        const auto displacement = static_cast<u32>(slot - next_rip);
        // the fixed RIP-relative store keeps the result independent of registers
        bytes[start] = 0xC7;
        bytes[start + 1U] = 0x05;
        memcpy(bytes + start + 2U, &displacement, sizeof(displacement));
        memcpy(bytes + start + 6U, &markers[index], sizeof(markers[index]));
        bytes[start + kStoreBytes] = 0x0F;
        bytes[start + kStoreBytes + 1U] = 0xA2;
    }
    // a resume after the second exit should reach an invalid instruction
    bytes[kVmxProbePayloadCodeBytes - kUd2Bytes] = 0x0F;
    bytes[kVmxProbePayloadCodeBytes - 1U] = 0x0B;
}

bool MatchesProbeCodePage(u32 ticket, const VmxProbePayloadPage& code) {
    u8 expected[kVmxProbePayloadCodeBytes];
    EncodeProbePayload(ticket, expected);
    if (memcmp(code, expected, sizeof(expected)) != 0) return false;
    for (u32 offset = kVmxProbePayloadCodeBytes; offset < kEptPageSize; ++offset) {
        if (code[offset] != kBreakpointPadding) return false;
    }
    return true;
}

struct ProbePayloadReadback {
    const VmxProbePayloadPage* code;
    const VmxProbePayloadPage* result;
    u32 ticket;
    u32 first_marker;
    u32 second_marker;
};

VmxProbeBackingStatus CheckProbeBackingContents(
    const VmxProbeResidentBacking& backing, const VmxProbeEptIdentity& identity,
    u64 ept_pointer, const ProbePayloadReadback& payload) {
    const u32 physical_bits = backing.space.max_physical_address_bits;
    EptpConfig eptp{};
    VmxProbeVerifiedEpt verified;
    if (!MatchesProbeIdentity(backing.inventory.identity, identity) ||
        ept_pointer != backing.image.ept_pointer ||
        !DecodeEptPointer(ept_pointer, &eptp) ||
        !VerifyVmxProbeEptTableCopy(backing.inventory, backing.image, backing.frames,
                                    physical_bits, backing.readback, &verified) ||
        !verified.Matches(identity, ept_pointer)) {
        return VmxProbeBackingStatus::EptRejected;
    }
    if (!backing.nx_supported) return VmxProbeBackingStatus::NxUnavailable;

    eptp.generation = identity.generation;
    if (!VerifyVmxProbeCombinedTranslations(backing.space, backing.guest_tables,
            backing.inventory, eptp, physical_bits, backing.readback)) {
        return VmxProbeBackingStatus::GuestRejected;
    }
    if (backing.lookup_payload == nullptr || payload.code == nullptr || payload.result == nullptr ||
        ResolveResidentPayload(backing, kVmxProbeCodeGpa, VmxProbePageRole::Code) != payload.code ||
        ResolveResidentPayload(backing, kVmxProbeResultGpa, VmxProbePageRole::Result) != payload.result ||
        !HasValidPayloadArguments(payload.ticket, *payload.code, *payload.result) ||
        !MatchesProbeCodePage(payload.ticket, *payload.code) ||
        !MatchesResultPage(*payload.result, payload.first_marker, payload.second_marker)) {
        return VmxProbeBackingStatus::PayloadRejected;
    }
    return VmxProbeBackingStatus::Ready;
}

}  // namespace

bool PrepareVmxProbePayload(u32 ticket, VmxProbePayloadPage& code,
                            VmxProbePayloadPage& result) {
    if (!HasValidPayloadArguments(ticket, code, result)) return false;
    u8 instructions[kVmxProbePayloadCodeBytes];
    EncodeProbePayload(ticket, instructions);
    memset(code, kBreakpointPadding, sizeof(code));
    memcpy(code, instructions, sizeof(instructions));
    memset(result, 0, sizeof(result));
    return true;
}

bool VerifyVmxProbePreparedPayload(u32 ticket, const VmxProbePayloadPage& code,
                                  const VmxProbePayloadPage& result) {
    return HasValidPayloadArguments(ticket, code, result) &&
           MatchesProbeCodePage(ticket, code) && MatchesResultPage(result, 0, 0);
}

VmxProbeBackingStatus VerifyVmxProbePreparedBacking(
    const VmxProbeResidentBacking& backing, const VmxProbeEptIdentity& identity,
    u64 ept_pointer, u32 ticket, const VmxProbePayloadPage& code, const VmxProbePayloadPage& result) {
    return CheckProbeBackingContents(backing, identity, ept_pointer, {&code, &result, ticket, 0, 0});
}

bool VmxProbeRoundTrip::Begin(const VmxProbeRoundRequest& request,
                              const VmxProbePayloadPage& code,
                              const VmxProbePayloadPage& result) {
    const auto& identity = request.identity;
    if (phase_ != Phase::Empty || request.launch_sequence == 0 ||
        request.launch_sequence == ~u64{0} || identity.generation == 0 ||
        request.start_tsc >= request.deadline_tsc || request.capability_generation == 0 ||
        identity.session.client_id == 0 || identity.session.generation == 0 ||
        identity.session.reserved != 0 || identity.logical_index >= kVmxCapabilityMaxProcessors ||
        !VerifyVmxProbePreparedPayload(request.ticket, code, result)) return false;

    request_ = request;
    last_tsc_ = request.start_tsc;
    launch_code_ = &code;
    result_ = &result;
    phase_ = Phase::LaunchReady;
    return true;
}

VmxProbeBackingStatus VmxProbeRoundTrip::CheckResidentBacking(
    const VmxProbeResidentBacking& backing, u64 ept_pointer) const {
    if (phase_ != Phase::LaunchReady || hardware_.vmcs_frame != 0) {
        return VmxProbeBackingStatus::InvalidTrial;
    }
    return CheckProbeBackingContents(backing, request_.identity, ept_pointer,
                                     {launch_code_, result_, request_.ticket, 0, 0});
}

bool VmxProbeRoundTrip::RetainForHardware(const VmxProbeHardwareBinding& binding,
                                          const VmxProbeResidentBacking& backing) {
    const auto* vmcs = backing.vmcs;
    if (phase_ != Phase::LaunchReady || hardware_.vmcs_frame != 0 || vmcs == nullptr ||
        binding.vmcs_frame != vmcs->frame ||
        !MatchesProbeIdentity(binding.identity, request_.identity) ||
        binding.launch_sequence != request_.launch_sequence) {
        return false;
    }

    const auto& observation = vmcs->observation;
    if (observation.timer.generation != request_.capability_generation ||
        observation.address.physical_bits != backing.space.max_physical_address_bits ||
        ClassifyVmxProbeCapabilityGaps(observation.sample, observation.timer, observation.address,
            binding.identity.generation, binding.identity.logical_index) != 0 ||
        !VerifyUnexposedVmxProbeVmcs(*vmcs, backing.inventory) ||
        CheckResidentBacking(backing, binding.ept_pointer) != VmxProbeBackingStatus::Ready) {
        return false;
    }
    hardware_ = binding;
    retained_timer_rate_shift_ = observation.timer.rate_shift;
    retained_vmcs_page_ = &vmcs->page;
    retained_inventory_ = backing.inventory;
    retained_frames_ = backing.frames;
    retained_space_ = backing.space;
    retained_readback_ = backing.readback;
    retained_lookup_ = backing.lookup_payload;
    return true;
}

VmxProbeBackingStatus VmxProbeRoundTrip::VerifyEntryBacking(
    const VmxProbeHardwareBinding& binding, const VmxProbeResidentBacking& backing) {
    if (hardware_.vmcs_frame == 0 || (phase_ != Phase::LaunchReady && phase_ != Phase::ResumeReady)) {
        return VmxProbeBackingStatus::InvalidTrial;
    }
    if (!MatchesHardwareBinding(binding, hardware_)) {
        Abort();
        return VmxProbeBackingStatus::EptRejected;
    }
    const bool resuming = phase_ == Phase::ResumeReady;
    const auto status = CheckRetainedBacking(backing, resuming ? request_.ticket : 0U, 0);
    if (status != VmxProbeBackingStatus::Ready) {
        Abort();
        return status;
    }
    verified_entry_sequence_ = request_.launch_sequence + (resuming ? 1U : 0U);
    return status;
}

bool VmxProbeRoundTrip::MatchesRetainedBackingRegistration(
    const VmxProbeResidentBacking& backing) const {
    const auto* vmcs = backing.vmcs;
    // compare only the registration because the processor may own the page contents
    return vmcs != nullptr && vmcs->frame == hardware_.vmcs_frame &&
           &vmcs->page == retained_vmcs_page_ &&
           MatchesPageInventory(backing.inventory, retained_inventory_) &&
           memcmp(backing.frames.physical, retained_frames_.physical,
                  sizeof(retained_frames_.physical)) == 0 &&
           backing.readback.context == retained_readback_.context &&
           backing.readback.read == retained_readback_.read &&
           backing.lookup_payload == retained_lookup_;
}

VmxProbeBackingStatus VmxProbeRoundTrip::CheckRetainedBacking(
    const VmxProbeResidentBacking& backing, u32 first_marker, u32 second_marker) const {
    if (!MatchesRetainedBackingRegistration(backing)) {
        return VmxProbeBackingStatus::EptRejected;
    }
    if (!MatchesProbeAddressSpace(backing.space, retained_space_)) {
        return VmxProbeBackingStatus::GuestRejected;
    }
    return CheckProbeBackingContents(backing, request_.identity, hardware_.ept_pointer,
        {launch_code_, result_, request_.ticket, first_marker, second_marker});
}

void VmxProbeRoundTrip::Abort() noexcept {
    if (phase_ != Phase::Released) phase_ = Phase::Terminal;
    verified_entry_sequence_ = 0;
    launch_code_ = nullptr;
    result_ = nullptr;
    retained_vmcs_page_ = nullptr;
}

bool VmxProbeRoundTrip::AcknowledgeRecovery(const VmxProbeHardwareBinding& binding,
                                            u64 last_entry_sequence,
                                            VmxProbeRecoveryStep step) {
    if (phase_ != Phase::Terminal || hardware_.vmcs_frame == 0 ||
        last_entry_sequence != last_authorized_entry_sequence_ ||
        !MatchesHardwareBinding(binding, hardware_) ||
        recovery_steps_ >= kRecoveryStepCount || static_cast<u32>(step) != recovery_steps_) {
        return false;
    }
    ++recovery_steps_;
    return true;
}

bool VmxProbeRoundTrip::TryReleasePages() {
    if (phase_ != Phase::Terminal || request_.launch_sequence == 0 ||
        (hardware_.vmcs_frame != 0 && recovery_steps_ != kRecoveryStepCount)) {
        return false;
    }
    phase_ = Phase::Released;
    return true;
}

bool VmxProbeRoundTrip::IsWithinTimeWindow(u64 now_tsc) const noexcept {
    return now_tsc >= last_tsc_ && now_tsc < request_.deadline_tsc;
}

VmxProbeRoundDecision VmxProbeRoundTrip::AuthorizeEntry(
    const VmxProbeEntryRequest& request, const VmxProbeTimerCapability& capability) {
    if (phase_ != Phase::LaunchReady && phase_ != Phase::ResumeReady) return {};
    const bool resuming = phase_ == Phase::ResumeReady;
    const auto entry = resuming ? VmxProbeRoundEntry::Resume : VmxProbeRoundEntry::Launch;
    const u64 entry_sequence = request_.launch_sequence + (resuming ? 1U : 0U);
    if (hardware_.vmcs_frame == 0 || verified_entry_sequence_ != entry_sequence ||
        !MatchesProbeIdentity(request.identity, request_.identity) ||
        request.entry != entry || request.entry_sequence != entry_sequence ||
        !IsWithinTimeWindow(request.now_tsc) ||
        capability.rate_shift != retained_timer_rate_shift_) {
        Abort();
        return {};
    }

    const VmxProbeTimerRequest timer_request{
        request_.identity.session.client_id, request_.capability_generation, entry_sequence,
        request_.deadline_tsc - request.now_tsc, request_.identity.logical_index,
        kProbeActiveGuest};
    VmxProbeTimerPlan timer{};
    if (!BuildVmxProbeTimerPlan(capability, timer_request, timer)) {
        Abort();
        return {};
    }

    phase_ = resuming ? Phase::ResumeAuthorized : Phase::LaunchAuthorized;
    verified_entry_sequence_ = 0;
    last_tsc_ = request.now_tsc;
    last_authorized_entry_sequence_ = entry_sequence;
    const auto action = resuming ? VmxProbeRoundAction::Resume : VmxProbeRoundAction::Launch;
    return {action, kVmxProbeCodeGpa + (resuming ? kRoundBytes : 0U), timer};
}

VmxProbeRoundDecision VmxProbeRoundTrip::Observe(const VmxProbeRoundExit& observation,
                                                 const VmxProbeResidentBacking& backing) {
    if (phase_ == Phase::LaunchReady || phase_ == Phase::ResumeReady) {
        Abort();
        return {};
    }
    if (phase_ != Phase::LaunchAuthorized && phase_ != Phase::ResumeAuthorized) return {};
    const bool resuming = phase_ == Phase::ResumeAuthorized;

    const u64 entry_sequence = request_.launch_sequence + (resuming ? 1U : 0U);
    const u64 entry_rip = kVmxProbeCodeGpa + (resuming ? kRoundBytes : 0U);
    const auto entry = resuming ? VmxProbeRoundEntry::Resume : VmxProbeRoundEntry::Launch;
    if (observation.vmcs_frame != hardware_.vmcs_frame ||
        observation.ept_pointer != hardware_.ept_pointer ||
        result_ == nullptr || !MatchesProbeIdentity(observation.identity, request_.identity) ||
        !IsWithinTimeWindow(observation.observed_tsc) ||
        observation.entry != entry || observation.entry_sequence != entry_sequence ||
        observation.entry_rip != entry_rip || observation.guest_rip != entry_rip + kStoreBytes ||
        observation.raw_reason != static_cast<u32>(ExitReason::Cpuid) ||
        observation.instruction_bytes != kCpuidBytes) {
        Abort();
        return {};
    }

    if (resuming) {
        const auto status = CheckRetainedBacking(backing, request_.ticket, ~request_.ticket);
        Abort();
        if (status != VmxProbeBackingStatus::Ready) return {};
        return {VmxProbeRoundAction::Complete, 0, {}};
    }
    if (!MatchesRetainedBackingRegistration(backing) ||
        ResolveResidentPayload(backing, kVmxProbeResultGpa, VmxProbePageRole::Result) != result_ ||
        !MatchesResultPage(*result_, request_.ticket, 0)) {
        Abort();
        return {};
    }
    last_tsc_ = observation.observed_tsc;
    phase_ = Phase::ResumeReady;
    return {VmxProbeRoundAction::AwaitResume, 0, {}};
}

}  // namespace knhv
