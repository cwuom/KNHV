#pragma once

#include "knhv_ept12_walk.h"
#include "knhv_vmx_probe_guest.h"
#include "knhv_vmx_probe_preflight.h"

namespace knhv {

constexpr u32 kVmxProbePayloadCodeBytes = 26U;
constexpr u32 kVmxProbePayloadMarkerCount = 2U;
using VmxProbePayloadPage = u8[kEptPageSize];

// the two fresh markers are the caller's ticket and its bitwise complement
// the pages must be distinct and private to the isolated probe
bool PrepareVmxProbePayload(u32 ticket, VmxProbePayloadPage& code,
                            VmxProbePayloadPage& result);

bool VerifyVmxProbePreparedPayload(u32 ticket, const VmxProbePayloadPage& code,
                                  const VmxProbePayloadPage& result);

enum class VmxProbeRoundEntry : u32 { Launch, Resume };
enum class VmxProbeRoundAction : u32 { Reject, Resume, Complete, AwaitResume, Launch };

struct VmxProbeRoundRequest {
    VmxProbeEptIdentity identity;
    u64 launch_sequence;
    u32 ticket;
    // one physical TSC window covers both entries of the trial
    u64 start_tsc;
    u64 deadline_tsc;
    // retention verifies this generation against the captured timer capability
    u64 capability_generation;
};

struct VmxProbeRoundExit {
    VmxProbeEptIdentity identity;
    u64 entry_sequence;
    u64 entry_rip;
    u64 guest_rip;
    VmxProbeRoundEntry entry;
    u32 raw_reason;
    u32 instruction_bytes;
    // the owner samples physical TSC on the same CPU after the guest stops
    u64 observed_tsc;
    // the owner identifies the actual hardware context that produced the exit
    u64 vmcs_frame;
    u64 ept_pointer;
};

struct VmxProbeEntryRequest {
    VmxProbeEptIdentity identity;
    u64 entry_sequence;
    u64 now_tsc;
    VmxProbeRoundEntry entry;
};

struct VmxProbeRoundDecision {
    VmxProbeRoundAction action;
    u64 next_rip;
    VmxProbeTimerPlan timer;
};

// the owner must use a fresh binding for each trial, even if the pages are reused
struct VmxProbeHardwareBinding {
    VmxProbeEptIdentity identity;
    u64 launch_sequence;
    u64 vmcs_frame;
    u64 ept_pointer;
};

// these views come from one owner and remain stable while checks run
using VmxProbeLookupPayloadFn = const VmxProbePayloadPage* (*)(void* context, u64 frame);

struct VmxProbeResidentBacking {
    const VmxProbePageInventory& inventory;
    const VmxProbeEptImage& image;
    const VmxProbeEptTableFrames& frames;
    const GuestAddressSpace& space;
    const VmxProbeGuestPageTables& guest_tables;
    const Ept12Memory& readback;
    VmxProbeLookupPayloadFn lookup_payload;
    bool nx_supported;
    // a retained trial keeps this page and frame registered through all entry and exit checks
    const VmxProbeVmcsBacking* vmcs = nullptr;
};

enum class VmxProbeBackingStatus : u32 {
    InvalidTrial, EptRejected, NxUnavailable, GuestRejected, PayloadRejected, Ready
};

// verify prepared pages without constructing or retaining an entry trial
VmxProbeBackingStatus VerifyVmxProbePreparedBacking(
    const VmxProbeResidentBacking& backing, const VmxProbeEptIdentity& identity,
    u64 ept_pointer, u32 ticket, const VmxProbePayloadPage& code, const VmxProbePayloadPage& result);

enum class VmxProbeRecoveryStep : u32 {
    HostQuiescent, VmcsCleared, EptInvalidated, ReferencesDrained
};

// one owner serializes the trial and keeps the pages through hardware exit
// and recovery. The caller supplies trusted observations and physical TSC
class VmxProbeRoundTrip {
public:
    VmxProbeRoundTrip() = default;
    VmxProbeRoundTrip(const VmxProbeRoundTrip&) = delete;
    VmxProbeRoundTrip& operator=(const VmxProbeRoundTrip&) = delete;

    bool Begin(const VmxProbeRoundRequest& request, const VmxProbePayloadPage& code,
               const VmxProbePayloadPage& result);
    VmxProbeBackingStatus CheckResidentBacking(const VmxProbeResidentBacking& backing,
                                                u64 ept_pointer) const;
    // verify the bound CPU capabilities and private pages before making an entry available
    bool RetainForHardware(const VmxProbeHardwareBinding& binding,
                           const VmxProbeResidentBacking& backing);
    // after each exit the owner keeps the retained pages stable until verification returns
    VmxProbeRoundDecision Observe(const VmxProbeRoundExit& observation,
                                   const VmxProbeResidentBacking& backing);

    // keep the registered views and pages stable from verification through entry
    VmxProbeBackingStatus VerifyEntryBacking(const VmxProbeHardwareBinding& binding,
                                            const VmxProbeResidentBacking& backing);
    // sample time on the owner CPU after verifying the backing and use the permit immediately
    // the entry sample must match the timer rate recorded during retention
    VmxProbeRoundDecision AuthorizeEntry(const VmxProbeEntryRequest& request,
                                         const VmxProbeTimerCapability& capability);

    // retire this instance even without an exit observation
    // the owner still retains the pages until hardware recovery completes
    void Abort() noexcept;

    // after retirement the owner reports each completed step for the last issued entry permit
    // use sequence zero if pages were retained before any permit was issued
    bool AcknowledgeRecovery(const VmxProbeHardwareBinding& binding, u64 last_entry_sequence,
                             VmxProbeRecoveryStep step);
    // only a successful Begin establishes pages that this trial can release
    bool TryReleasePages();

private:
    bool IsWithinTimeWindow(u64 now_tsc) const noexcept;
    bool MatchesRetainedBackingRegistration(const VmxProbeResidentBacking& backing) const;
    VmxProbeBackingStatus CheckRetainedBacking(const VmxProbeResidentBacking& backing,
                                                u32 first_marker, u32 second_marker) const;

    enum class Phase : u32 {
        Empty, LaunchReady, LaunchAuthorized, ResumeReady, ResumeAuthorized, Terminal, Released
    };
    Phase phase_ = Phase::Empty;
    VmxProbeRoundRequest request_ = {};
    u64 last_tsc_ = 0;
    u64 last_authorized_entry_sequence_ = 0;
    u64 verified_entry_sequence_ = 0;
    u32 retained_timer_rate_shift_ = 0;
    const VmxProbePayloadPage* launch_code_ = nullptr;
    const VmxProbePayloadPage* result_ = nullptr;
    VmxProbeHardwareBinding hardware_ = {};
    const VmxProbeVmcsPage* retained_vmcs_page_ = nullptr;
    VmxProbePageInventory retained_inventory_ = {};
    VmxProbeEptTableFrames retained_frames_ = {};
    GuestAddressSpace retained_space_ = {};
    Ept12Memory retained_readback_ = {};
    VmxProbeLookupPayloadFn retained_lookup_ = nullptr;
    u32 recovery_steps_ = 0;
};

}  // namespace knhv
