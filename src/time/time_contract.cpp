#include "knhv_time.h"
#include "knhv_interrupt.h"

#include <intrin.h>

namespace knhv {
namespace {

constexpr i64 kI64Maximum = 9223372036854775807LL;
constexpr i64 kI64Minimum = -9223372036854775807LL - 1LL;

bool IsVersionedSizeValid(u32 version, u32 size, u32 required) {
    return version == kTimeContractVersion && size >= required &&
           size <= kTimeMaxStructSize;
}

bool AddUnsigned(u64 left, u64 right, u64* result) {
    if (result == nullptr || left > ~0ULL - right) return false;
    *result = left + right;
    return true;
}

bool AddSigned(u64 value, i64 offset, u64* result) {
    if (result == nullptr) return false;
    if (offset >= 0) {
        return AddUnsigned(value, static_cast<u64>(offset), result);
    }
    const u64 magnitude = static_cast<u64>(-(offset + 1)) + 1ULL;
    if (value < magnitude) return false;
    *result = value - magnitude;
    return true;
}

bool MultiplyShift32(u64 left, u64 right, u64* result) {
    if (result == nullptr) return false;
    u64 high = 0;
    const u64 low = _umul128(left, right, &high);
    if (high > 0xFFFFFFFFULL) return false;
    *result = (high << 32) | (low >> 32);
    return true;
}

bool DifferenceToSigned(u64 value, u64 reference, i64* result) {
    if (result == nullptr) return false;
    if (value >= reference) {
        const u64 difference = value - reference;
        if (difference > static_cast<u64>(kI64Maximum)) return false;
        *result = static_cast<i64>(difference);
        return true;
    }
    const u64 difference = reference - value;
    const u64 negative_limit = static_cast<u64>(kI64Maximum) + 1ULL;
    if (difference > negative_limit) return false;
    if (difference == negative_limit) {
        *result = kI64Minimum;
    } else {
        *result = -static_cast<i64>(difference);
    }
    return true;
}

NestedTimeResultCode MapNestedTimeResult(TimeResultCode status) {
    switch (status) {
        case TimeResultCode::Success:
            return NestedTimeResultCode::Success;
        case TimeResultCode::GenerationMismatch:
            return NestedTimeResultCode::GenerationMismatch;
        case TimeResultCode::NonMonotonic:
            return NestedTimeResultCode::NonMonotonic;
        case TimeResultCode::Overflow:
            return NestedTimeResultCode::Overflow;
        default:
            return NestedTimeResultCode::Invalid;
    }
}

TimeResultCode ProjectTscWithoutOffset(const TscTransform* transform,
                                      u64 source_tsc, u64* ticks) {
    if (source_tsc < transform->base_tsc) {
        return TimeResultCode::NonMonotonic;
    }
    const u64 delta = source_tsc - transform->base_tsc;
    u64 scaled = 0;
    if (!MultiplyShift32(delta, transform->scale_q32_32, &scaled)) {
        return TimeResultCode::Overflow;
    }
    return AddUnsigned(transform->base_virtual_tsc, scaled, ticks)
               ? TimeResultCode::Success
               : TimeResultCode::Overflow;
}

}  // namespace

bool IsTscTransformValid(const TscTransform* transform) {
    return transform != nullptr &&
           IsVersionedSizeValid(transform->version, transform->size,
                                sizeof(TscTransform)) &&
           transform->scale_q32_32 != 0 && transform->generation != 0 &&
           (transform->flags & ~kTimeKnownFlagMask) == 0 &&
           transform->reserved == 0;
}

TimeResultCode ApplyTscTransform(const TscTransform* transform,
                                 u64 source_tsc, u64* virtual_tsc) {
    if (virtual_tsc == nullptr || !IsTscTransformValid(transform)) {
        return TimeResultCode::Invalid;
    }
    if ((transform->flags & kTimeFlagPaused) != 0) {
        return TimeResultCode::Paused;
    }
    u64 candidate = 0;
    const TimeResultCode status =
        ProjectTscWithoutOffset(transform, source_tsc, &candidate);
    if (status != TimeResultCode::Success) return status;
    if (!AddSigned(candidate, transform->offset_ticks, &candidate)) {
        return TimeResultCode::Overflow;
    }
    if (transform->last_virtual_tsc != 0 &&
        candidate < transform->last_virtual_tsc) {
        if ((transform->flags & kTimeFlagMonotonicClamp) == 0) {
            return TimeResultCode::NonMonotonic;
        }
        candidate = transform->last_virtual_tsc;
    }
    *virtual_tsc = candidate;
    return TimeResultCode::Success;
}

TimeResultCode ComposeTscTransforms(const TscTransform* outer,
                                    const TscTransform* inner,
                                    u64 source_tsc, u64* virtual_tsc) {
    if (outer == nullptr || inner == nullptr ||
        outer->generation != inner->generation) {
        return TimeResultCode::GenerationMismatch;
    }
    u64 intermediate = 0;
    const TimeResultCode outer_status =
        ApplyTscTransform(outer, source_tsc, &intermediate);
    if (outer_status != TimeResultCode::Success) return outer_status;
    return ApplyTscTransform(inner, intermediate, virtual_tsc);
}

TimeResultCode ObserveTimeSample(const TscTransform* transform,
                                 u64 source_tsc, u64 reference_ticks,
                                 TimeObservation* observation) {
    if (observation == nullptr) return TimeResultCode::Invalid;
    *observation = {};
    observation->size = sizeof(*observation);
    observation->version = kTimeContractVersion;
    if (!IsTscTransformValid(transform)) {
        observation->status = static_cast<u32>(TimeResultCode::Invalid);
        return TimeResultCode::Invalid;
    }
    observation->generation = transform->generation;
    const TimeResultCode status =
        ApplyTscTransform(transform, source_tsc, &observation->virtual_tsc);
    observation->reference_ticks = reference_ticks;
    observation->status = static_cast<u32>(status);
    if (status != TimeResultCode::Success ||
        !DifferenceToSigned(observation->virtual_tsc, reference_ticks,
                            &observation->drift_ticks)) {
        if (status == TimeResultCode::Success) {
            observation->status = static_cast<u32>(TimeResultCode::Overflow);
            return TimeResultCode::Overflow;
        }
        return status;
    }
    const u64 absolute_drift = observation->drift_ticks < 0
                                   ? static_cast<u64>(-(observation->drift_ticks + 1)) +
                                         1ULL
                                   : static_cast<u64>(observation->drift_ticks);
    if (absolute_drift > transform->max_drift_ticks) {
        observation->status = static_cast<u32>(TimeResultCode::DriftExceeded);
        return TimeResultCode::DriftExceeded;
    }
    return TimeResultCode::Success;
}

bool CalibrateTscTransform(const TscQpcSample* first,
                           const TscQpcSample* second, u64 generation,
                           u64 max_drift_ticks, TscTransform* transform) {
    if (first == nullptr || second == nullptr || transform == nullptr ||
        generation == 0 || second->source_tsc <= first->source_tsc ||
        second->reference_ticks <= first->reference_ticks) {
        return false;
    }
    const u64 source_delta = second->source_tsc - first->source_tsc;
    const u64 reference_delta = second->reference_ticks - first->reference_ticks;
    const u64 high = reference_delta >> 32;
    const u64 low = reference_delta << 32;
    if (high >= source_delta) return false;
    u64 remainder = 0;
    const u64 scale = _udiv128(high, low, source_delta, &remainder);
    if (scale == 0) return false;

    TscTransform candidate = {};
    candidate.size = sizeof(candidate);
    candidate.version = kTimeContractVersion;
    candidate.base_tsc = first->source_tsc;
    candidate.base_virtual_tsc = first->reference_ticks;
    candidate.scale_q32_32 = scale;
    candidate.generation = generation;
    candidate.last_virtual_tsc = first->reference_ticks;
    candidate.max_drift_ticks = max_drift_ticks;
    candidate.flags = kTimeFlagMonotonicClamp;

    const auto endpoint_within_limit = [&] {
        TimeObservation observation = {};
        return ObserveTimeSample(&candidate, second->source_tsc,
                                 second->reference_ticks, &observation) ==
               TimeResultCode::Success;
    };
    if (!endpoint_within_limit()) {
        // the adjacent rate can fit when rounding down loses too many ticks
        if (remainder == 0 || scale == ~0ULL) return false;
        ++candidate.scale_q32_32;
        if (!endpoint_within_limit()) return false;
    }
    *transform = candidate;
    return true;
}

bool RebaseTscTransform(TscTransform* transform, u64 source_tsc,
                        u64 minimum_virtual_tsc) {
    if (!IsTscTransformValid(transform) ||
        (transform->flags & kTimeFlagPaused) != 0) {
        return false;
    }
    u64 before_offset = 0;
    const TimeResultCode status =
        ProjectTscWithoutOffset(transform, source_tsc, &before_offset);
    u64 projected = 0;
    if (status != TimeResultCode::Success ||
        !AddSigned(before_offset, transform->offset_ticks, &projected)) {
        return false;
    }
    u64 target = minimum_virtual_tsc;
    if (target < transform->last_virtual_tsc) {
        target = transform->last_virtual_tsc;
    }
    if (projected < target &&
        !DifferenceToSigned(target, before_offset, &transform->offset_ticks)) {
        return false;
    }
    transform->last_virtual_tsc = projected < target ? target : projected;
    return true;
}

bool NextTimeGeneration(u64 current_generation, u64* next_generation) {
    if (next_generation == nullptr || current_generation == ~0ULL) {
        return false;
    }
    *next_generation = current_generation == 0 ? 1ULL : current_generation + 1ULL;
    return true;
}

bool IsNestedTimeStateValid(const NestedTimeState* state) {
    if (state == nullptr ||
        !IsVersionedSizeValid(state->version, state->size,
                              sizeof(NestedTimeState)) ||
        state->generation == 0 ||
        (state->flags & ~kNestedTimeKnownFlagMask) != 0 ||
        state->reserved != 0) {
        return false;
    }
    const bool armed = (state->flags & kNestedTimeDeadlineArmed) != 0;
    if (!armed) return state->deadline_virtual_tsc == 0;
    return state->deadline_virtual_tsc != 0;
}

void InitializeNestedTimeState(u64 generation, NestedTimeState* state) {
    if (state == nullptr) return;
    *state = {};
    state->size = sizeof(*state);
    state->version = kTimeContractVersion;
    state->generation = generation;
}

NestedTimeResultCode ReadNestedTime(
    NestedTimeState* state, const TscTransform* outer,
    const TscTransform* inner, u64 source_tsc, u64* virtual_tsc) {
    if (virtual_tsc == nullptr) return NestedTimeResultCode::Invalid;
    NestedTimeSample sample{};
    const auto status = ReadNestedTimeSample(state, outer, inner, source_tsc, &sample);
    if (sample.generation != 0) *virtual_tsc = sample.virtual_tsc;
    return status;
}

NestedTimeResultCode ReadNestedTimeSample(
    NestedTimeState* state, const TscTransform* outer,
    const TscTransform* inner, u64 source_tsc, NestedTimeSample* sample) {
    if (sample == nullptr) return NestedTimeResultCode::Invalid;
    *sample = {};
    if (!IsNestedTimeStateValid(state) ||
        !IsTscTransformValid(outer) || !IsTscTransformValid(inner) ||
        outer->generation != state->generation ||
        inner->generation != state->generation) {
        return NestedTimeResultCode::Invalid;
    }
    u64 candidate = 0;
    const NestedTimeResultCode status = MapNestedTimeResult(
        ComposeTscTransforms(outer, inner, source_tsc, &candidate));
    if (status != NestedTimeResultCode::Success) return status;
    if (state->last_virtual_tsc != 0 &&
        candidate < state->last_virtual_tsc) {
        if ((outer->flags & kTimeFlagMonotonicClamp) == 0 ||
            (inner->flags & kTimeFlagMonotonicClamp) == 0) {
            return NestedTimeResultCode::NonMonotonic;
        }
        candidate = state->last_virtual_tsc;
    }
    state->last_virtual_tsc = candidate;
    *sample = {state->generation, candidate};
    if ((state->flags & kNestedTimeDeadlineArmed) != 0 &&
        candidate >= state->deadline_virtual_tsc) {
        return NestedTimeResultCode::DeadlineExpired;
    }
    return NestedTimeResultCode::Success;
}

NestedTimeResultCode ArmNestedTimeDeadline(NestedTimeState* state,
                                           u64 expected_generation,
                                           u64 now_virtual_tsc,
                                           u64 deadline_virtual_tsc) {
    if (!IsNestedTimeStateValid(state) ||
        expected_generation != state->generation ||
        deadline_virtual_tsc == 0) {
        return NestedTimeResultCode::Invalid;
    }
    if (now_virtual_tsc < state->last_virtual_tsc) {
        return NestedTimeResultCode::NonMonotonic;
    }
    if (deadline_virtual_tsc <= now_virtual_tsc) {
        return NestedTimeResultCode::DeadlineExpired;
    }
    state->last_virtual_tsc = now_virtual_tsc;
    state->deadline_virtual_tsc = deadline_virtual_tsc;
    state->flags |= kNestedTimeDeadlineArmed;
    return NestedTimeResultCode::Success;
}

bool DisarmNestedTimeDeadline(NestedTimeState* state,
                              u64 expected_generation) {
    if (!IsNestedTimeStateValid(state) ||
        expected_generation != state->generation) {
        return false;
    }
    state->deadline_virtual_tsc = 0;
    state->flags &= ~kNestedTimeDeadlineArmed;
    return true;
}

NestedTimeResultCode CheckNestedTimeDeadline(const NestedTimeState* state,
                                             u64 expected_generation,
                                             u64 virtual_tsc) {
    if (!IsNestedTimeStateValid(state) ||
        expected_generation != state->generation) {
        return NestedTimeResultCode::Invalid;
    }
    if ((state->flags & kNestedTimeDeadlineArmed) == 0) {
        return NestedTimeResultCode::DeadlineNotArmed;
    }
    if (state->last_virtual_tsc != 0 &&
        virtual_tsc < state->last_virtual_tsc) {
        return NestedTimeResultCode::NonMonotonic;
    }
    return virtual_tsc >= state->deadline_virtual_tsc
               ? NestedTimeResultCode::DeadlineExpired
               : NestedTimeResultCode::Success;
}

InterruptStatus QueueExpiredNestedTimeDeadline(
    NestedTimeState* state, InterruptState* interrupts, u64 expected_generation,
    u64 virtual_tsc, u32 vector, u64 source_id) {
    if (!IsNestedTimeStateValid(state) || !IsInterruptStateValid(interrupts) ||
        vector < kInterruptVectorFirstExternal || vector >= kInterruptVectorCount) {
        return InterruptStatus::Invalid;
    }
    if (state->generation != expected_generation ||
        interrupts->generation != expected_generation) {
        return InterruptStatus::GenerationMismatch;
    }
    const auto deadline = CheckNestedTimeDeadline(state, expected_generation, virtual_tsc);
    if (deadline == NestedTimeResultCode::Success ||
        deadline == NestedTimeResultCode::DeadlineNotArmed) {
        return InterruptStatus::NoPending;
    }
    if (deadline != NestedTimeResultCode::DeadlineExpired) return InterruptStatus::Invalid;

    NestedTimeState consumed = *state;
    if (!DisarmNestedTimeDeadline(&consumed, expected_generation)) {
        return InterruptStatus::Invalid;
    }
    consumed.last_virtual_tsc = virtual_tsc;
    InterruptEvent event = {};
    event.size = sizeof(event);
    event.version = kInterruptContractVersion;
    event.kind = static_cast<u32>(InterruptKind::Virtual);
    event.vector = vector;
    event.source_id = source_id;
    event.generation = expected_generation;
    event.sequence = interrupts->next_sequence;
    const auto status = EnqueueInterrupt(interrupts, &event);
    if (status == InterruptStatus::Ready) *state = consumed;
    return status;
}

InterruptStatus QueueNestedTimeDeadlineFromSample(
    NestedTimeState* state, InterruptState* interrupts,
    const NestedTimeSample& sample, u32 vector, u64 source_id) {
    if (sample.generation == 0) return InterruptStatus::Invalid;
    return QueueExpiredNestedTimeDeadline(
        state, interrupts, sample.generation, sample.virtual_tsc, vector, source_id);
}

bool AdvanceNestedTimeGeneration(NestedTimeState* state,
                                 u64 expected_generation) {
    if (!IsNestedTimeStateValid(state) ||
        expected_generation != state->generation) {
        return false;
    }
    u64 next_generation = 0;
    if (!NextTimeGeneration(state->generation, &next_generation)) return false;
    state->generation = next_generation;
    state->last_virtual_tsc = 0;
    state->deadline_virtual_tsc = 0;
    state->flags = 0;
    return true;
}

}  // namespace knhv
