#pragma once

#include "knhv_exit.h"
#include "knhv_nested.h"

namespace knhv {

constexpr u32 kNestedExitPacketVersion = 2U;
constexpr u32 kNestedExitPacketMaxStructSize = 4096U;

constexpr u32 kNestedExitPacketFlagHostOwned = 1U << 0;
constexpr u32 kNestedExitPacketFlagEntryFailure = 1U << 1;
constexpr u32 kNestedExitPacketFlagHasGuestLinear = 1U << 2;
constexpr u32 kNestedExitPacketFlagHasGuestPhysical = 1U << 3;
constexpr u32 kNestedExitPacketFlagHasInterruption = 1U << 4;
constexpr u32 kNestedExitPacketFlagHasIdtVectoring = 1U << 5;
constexpr u32 kNestedExitPacketFlagDebugPending = 1U << 6;
constexpr u32 kNestedExitPacketFlagHasEptpId = 1U << 7;
constexpr u32 kNestedExitPacketFlagHasVpidId = 1U << 8;
// rip, rsp and rflags hold the complete guest execution snapshot
constexpr u32 kNestedExitPacketFlagHasGuestExecutionState = 1U << 9;
// the packet also provides an explicit interruptibility and pending-debug snapshot
constexpr u32 kNestedExitPacketFlagHasGuestEventState = 1U << 10;
constexpr u32 kNestedExitPacketKnownFlagMask =
    kNestedExitPacketFlagHostOwned | kNestedExitPacketFlagEntryFailure |
    kNestedExitPacketFlagHasGuestLinear |
    kNestedExitPacketFlagHasGuestPhysical |
    kNestedExitPacketFlagHasInterruption |
    kNestedExitPacketFlagHasIdtVectoring |
    kNestedExitPacketFlagDebugPending | kNestedExitPacketFlagHasEptpId |
    kNestedExitPacketFlagHasVpidId | kNestedExitPacketFlagHasGuestExecutionState |
    kNestedExitPacketFlagHasGuestEventState;

enum class NestedExitPacketStatus : u32 {
    Success = 0,
    InvalidParameter = 1,
    GenerationMismatch = 2,
    UnsupportedReason = 3,
    QuarantineRequired = 4,
};

#pragma pack(push, 8)

struct NestedExitPacketV2 {
    u32 size;
    u32 version;
    u64 l0_generation;
    u64 l1_generation;
    u64 vcpu_id;
    u64 vmcs12_id;
    u64 vmcs02_id;
    u32 basic_reason;
    u32 instruction_length;
    u64 qualification;
    u64 guest_linear;
    u64 guest_physical;
    u32 vmx_instruction_info;
    // clear undefined event bits and error codes in the legacy IDT format
    u32 interruption_info;
    u32 interruption_error_code;
    u32 idt_vectoring_info;
    u32 idt_vectoring_error_code;
    u32 reserved_alignment;
    u64 guest_rip;
    u64 guest_rsp;
    u64 guest_rflags;
    u32 pending_debug;
    u32 interruptibility;
    u32 eptp_id;
    u32 vpid_id;
    u64 timestamp;
    u32 flags;
    u32 reserved;
    u32 reserved_tail[4];
};

#pragma pack(pop)

bool IsNestedExitPacketV2Valid(const NestedExitPacketV2* packet,
                               u32 physical_address_bits,
                               u32 linear_address_bits);

bool InitializeNestedExitPacketV2(
    const ExitRecord* record, u64 l0_generation, u64 vcpu_id, u64 vmcs12_id,
    u64 vmcs02_id, u32 packet_flags, NestedExitPacketV2* packet);

NestedExitPacketStatus EvaluateNestedExitPacketV2(
    const NestedExitPacketV2* packet, const ExitPolicy* policy,
    u32 physical_address_bits, u32 linear_address_bits,
    u64 expected_l0_generation, u64 expected_l1_generation,
    u64 expected_vcpu_id, u64 expected_vmcs12_id, u64 expected_vmcs02_id,
    ExitDecision* decision);

}  // namespace knhv

#ifdef __cplusplus
static_assert(sizeof(knhv::NestedExitPacketV2) == 176,
              "nested exit packet ABI changed");
#endif
