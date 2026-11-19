#pragma once

#include "knhv_abi.h"

namespace knhv {

enum class InterruptStatus : u32;
struct InterruptState;

using i64 = signed __int64;

constexpr u32 kTimeContractVersion = 1U;
constexpr u32 kTimeMaxStructSize = 4096U;
constexpr u64 kTimeScaleOneQ32_32 = 1ULL << 32;
constexpr u32 kTimeFlagInvariantTsc = 1U << 0;
constexpr u32 kTimeFlagMonotonicClamp = 1U << 1;
constexpr u32 kTimeFlagPaused = 1U << 2;
constexpr u32 kTimeKnownFlagMask = kTimeFlagInvariantTsc |
                                    kTimeFlagMonotonicClamp |
                                    kTimeFlagPaused;
constexpr u32 kNestedTimeDeadlineArmed = 1U << 0;
constexpr u32 kNestedTimeKnownFlagMask = kNestedTimeDeadlineArmed;

enum class TimeResultCode : u32 {
    Success = 0,
    Invalid = 1,
    Overflow = 2,
    NonMonotonic = 3,
    DriftExceeded = 4,
    GenerationMismatch = 5,
    Paused = 6,
};

enum class NestedTimeResultCode : u32 {
    Success = 0,
    Invalid = 1,
    GenerationMismatch = 2,
    NonMonotonic = 3,
    Overflow = 4,
    DeadlineExpired = 5,
    DeadlineNotArmed = 6,
};

#pragma pack(push, 8)

struct TscTransform {
    u32 size;
    u32 version;
    u64 base_tsc;
    u64 base_virtual_tsc;
    u64 scale_q32_32;
    i64 offset_ticks;
    u64 generation;
    u64 last_virtual_tsc;
    u64 max_drift_ticks;
    u32 flags;
    u32 reserved;
};

struct TscQpcSample {
    u64 source_tsc;
    u64 reference_ticks;
};

struct TimeObservation {
    u32 size;
    u32 version;
    u64 virtual_tsc;
    u64 reference_ticks;
    i64 drift_ticks;
    u64 generation;
    u32 status;
    u32 reserved;
};

struct NestedTimeState {
    u32 size;
    u32 version;
    u64 generation;
    u64 last_virtual_tsc;
    u64 deadline_virtual_tsc;
    u32 flags;
    u32 reserved;
};

struct NestedTimeSample {
    u64 generation;
    u64 virtual_tsc;
};

#pragma pack(pop)

bool IsTscTransformValid(const TscTransform* transform);
TimeResultCode ApplyTscTransform(const TscTransform* transform,
                                 u64 source_tsc, u64* virtual_tsc);
TimeResultCode ComposeTscTransforms(const TscTransform* outer,
                                    const TscTransform* inner,
                                    u64 source_tsc, u64* virtual_tsc);
TimeResultCode ObserveTimeSample(const TscTransform* transform,
                                 u64 source_tsc, u64 reference_ticks,
                                 TimeObservation* observation);
// leave the output unchanged if the endpoint drift cannot meet the bound
bool CalibrateTscTransform(const TscQpcSample* first,
                           const TscQpcSample* second, u64 generation,
                           u64 max_drift_ticks, TscTransform* transform);
// advance the monotonic floor while keeping the existing fixed-point phase
bool RebaseTscTransform(TscTransform* transform, u64 source_tsc,
                        u64 minimum_virtual_tsc);
bool NextTimeGeneration(u64 current_generation, u64* next_generation);
bool IsNestedTimeStateValid(const NestedTimeState* state);
void InitializeNestedTimeState(u64 generation, NestedTimeState* state);
NestedTimeResultCode ReadNestedTime(
    NestedTimeState* state, const TscTransform* outer,
    const TscTransform* inner, u64 source_tsc, u64* virtual_tsc);
// serialize reads with changes to the clock and its transforms
// a nonzero generation marks a sample usable after success or deadline expiry
NestedTimeResultCode ReadNestedTimeSample(
    NestedTimeState* state, const TscTransform* outer,
    const TscTransform* inner, u64 source_tsc, NestedTimeSample* sample);
NestedTimeResultCode ArmNestedTimeDeadline(NestedTimeState* state,
                                           u64 expected_generation,
                                           u64 now_virtual_tsc,
                                           u64 deadline_virtual_tsc);
bool DisarmNestedTimeDeadline(NestedTimeState* state,
                              u64 expected_generation);
NestedTimeResultCode CheckNestedTimeDeadline(const NestedTimeState* state,
                                             u64 expected_generation,
                                             u64 virtual_tsc);
// serialize both states so an expired deadline is consumed with its queue entry
// the expected generation must come from the same read as virtual_tsc
InterruptStatus QueueExpiredNestedTimeDeadline(
    NestedTimeState* state, InterruptState* interrupts, u64 expected_generation,
    u64 virtual_tsc, u32 vector, u64 source_id);
// a deferred delivery must return the sample to its original clock and interrupt queue
InterruptStatus QueueNestedTimeDeadlineFromSample(
    NestedTimeState* state, InterruptState* interrupts,
    const NestedTimeSample& sample, u32 vector, u64 source_id);
bool AdvanceNestedTimeGeneration(NestedTimeState* state,
                                 u64 expected_generation);

}  // namespace knhv

#ifdef __cplusplus
static_assert(sizeof(knhv::TscTransform) == 72,
              "TSC transform ABI changed");
static_assert(sizeof(knhv::TscQpcSample) == 16,
              "TSC sample ABI changed");
static_assert(sizeof(knhv::TimeObservation) == 48,
              "time observation ABI changed");
static_assert(sizeof(knhv::NestedTimeState) == 40,
              "nested time state ABI changed");
static_assert(sizeof(knhv::NestedTimeSample) == 16,
              "nested time sample ABI changed");
#endif
