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

}  // namespace knhv
