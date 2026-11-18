#pragma once

#include "knhv_vmx_probe_guest.h"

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
enum class VmxProbeRoundAction : u32 { Reject, Resume, Complete };

struct VmxProbeRoundRequest {
    VmxProbeEptIdentity identity;
    u64 launch_sequence;
    u32 ticket;
};

struct VmxProbeRoundExit {
    VmxProbeEptIdentity identity;
    u64 entry_sequence;
    u64 entry_rip;
    u64 guest_rip;
    VmxProbeRoundEntry entry;
    u32 raw_reason;
    u32 instruction_bytes;
};

struct VmxProbeRoundDecision {
    VmxProbeRoundAction action;
    u64 next_rip;
};

// a single owner serializes observations and retains the private pages
// through terminal exit and recovery. Successful validation does not attest
// to the source of the supplied observations
class VmxProbeRoundTrip {
public:
    VmxProbeRoundTrip() = default;
    VmxProbeRoundTrip(const VmxProbeRoundTrip&) = delete;
    VmxProbeRoundTrip& operator=(const VmxProbeRoundTrip&) = delete;

    bool Begin(const VmxProbeRoundRequest& request, const VmxProbePayloadPage& code,
               const VmxProbePayloadPage& result);
    VmxProbeRoundDecision Observe(const VmxProbeRoundExit& observation);

private:
    enum class Phase : u32 { Empty, Launch, Resume, Terminal };
    Phase phase_ = Phase::Empty;
    VmxProbeRoundRequest request_ = {};
    const VmxProbePayloadPage* result_ = nullptr;
};

}  // namespace knhv
