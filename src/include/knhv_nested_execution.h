#pragma once

#include "knhv_interrupt.h"
#include "knhv_time.h"
#include "knhv_vmcs02.h"

namespace knhv {

constexpr u32 kNestedExecutionContractVersion = 1U;
constexpr u32 kNestedExecutionMaxStructSize = 4096U;

constexpr u32 kNestedExecutionFlagEptBound = 1U << 0;
constexpr u32 kNestedExecutionFlagVpidBound = 1U << 1;
constexpr u32 kNestedExecutionFlagTimeBound = 1U << 2;
constexpr u32 kNestedExecutionFlagInterruptBound = 1U << 3;
constexpr u32 kNestedExecutionKnownFlagMask =
    kNestedExecutionFlagEptBound | kNestedExecutionFlagVpidBound |
    kNestedExecutionFlagTimeBound | kNestedExecutionFlagInterruptBound;

enum class NestedExecutionState : u32 {
    Empty = 0,
    Prepared = 1,
    Running = 2,
    ExitPending = 3,
    Quarantined = 4,
};

enum class NestedExecutionStatus : u32 {
    Success = 0,
    InvalidParameter = 1,
    GenerationMismatch = 2,
    StateConflict = 3,
    QuarantineRequired = 4,
};

#pragma pack(push, 8)

struct NestedExecutionContext {
    u32 size;
    u32 version;
    u32 state;
    u32 flags;
    u64 generation;
    u64 vmcs12_id;
    u64 vmcs02_id;
    u64 ept_generation;
    u64 vpid_generation;
    u64 time_generation;
    u64 interrupt_generation;
    u32 l1_vpid;
    u32 l0_vpid;
    u32 pending_exit_reason;
    u32 pending_exit_reserved;
    u64 pending_exit_sequence;
    u64 pending_exit_qualification;
    u32 reserved[4];
};

#pragma pack(pop)

bool IsNestedExecutionContextValid(const NestedExecutionContext* context);

NestedExecutionStatus PrepareNestedExecution(
    const Vmcs12Model* vmcs12, const NestedCapabilities* capabilities,
    const Vmcs02Policy* policy, const Vmcs02Image* vmcs02,
    const Vmcs02EptBinding* ept_binding, const VpidLease* vpid_lease,
    const Vmcs02VpidBinding* vpid_binding, const NestedTimeState* time_state,
    const InterruptState* interrupt_state, u64 vmcs12_id, u64 vmcs02_id,
    NestedExecutionContext* context);

NestedExecutionStatus BeginNestedExecution(NestedExecutionContext* context,
                                            u64 expected_generation);

NestedExecutionStatus RecordNestedExecutionExit(
    NestedExecutionContext* context, u64 expected_generation, u32 reason,
    u64 sequence, u64 qualification);

NestedExecutionStatus ResumeNestedExecution(NestedExecutionContext* context,
                                             u64 expected_generation);

NestedExecutionStatus QuarantineNestedExecution(
    NestedExecutionContext* context, u64 expected_generation);

}  // namespace knhv

#ifdef __cplusplus
static_assert(sizeof(knhv::NestedExecutionContext) == 120,
              "nested execution context ABI changed");
#endif
