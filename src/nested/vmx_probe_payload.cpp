#include "knhv_vmx_probe_payload.h"

#include <string.h>

namespace knhv {
namespace {

constexpr u32 kStoreBytes = 10U;
constexpr u32 kCpuidBytes = 2U;
constexpr u32 kRoundBytes = kStoreBytes + kCpuidBytes;
constexpr u32 kUd2Bytes = 2U;
constexpr u8 kBreakpointPadding = 0xCC;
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
    if (!HasValidPayloadArguments(ticket, code, result)) return false;
    u8 expected[kVmxProbePayloadCodeBytes];
    EncodeProbePayload(ticket, expected);
    if (memcmp(code, expected, sizeof(expected)) != 0) return false;
    for (u32 offset = kVmxProbePayloadCodeBytes; offset < kEptPageSize; ++offset) {
        if (code[offset] != kBreakpointPadding) return false;
    }
    for (const auto byte : result) {
        if (byte != 0) return false;
    }
    return true;
}

}  // namespace knhv
