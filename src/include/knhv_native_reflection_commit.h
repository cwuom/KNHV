#pragma once

#include "knhv_native_reflection.h"
#include "knhv_nested_entry.h"

namespace knhv {

enum class NativeReflectionCommitStep : u32 {
    None, Prepare, Current02, Model, Restore01, Current01,
    Write, Readback, Context, FinalCurrent, FinishModel, Control
};

struct NativeReflectionCommitInput {
    NestedEntryCoordinator* owner = nullptr;
    const NestedEntryTicket* ticket = nullptr;
    const NativeVmexitCapture* capture = nullptr;
    const NativeVmcsImage* update12 = nullptr;
    const NativeReflectionPlan* reflection = nullptr;
    u64 vmcs01 = 0;
    u64 vmcs02 = 0;
    u64 capture_serial = 0;
};

struct NativeReflectionCommitState {
    u32 indices[kNativeVmcsImageCapacity]{};
    u32 count = 0;
    u64 dirty_groups = 0;
    NativeReflectionCommitStep step = NativeReflectionCommitStep::Prepare;
    u32 failure_field = ~u32{0};
    u32 written = 0;
    u32 verified = 0;
    bool model_committed = false;
    bool finished = false;
    u64 source_serial = 0;
};

bool PrepareNativeReflectionCommit(const NativeReflectionCommitInput& input, NativeReflectionCommitState& state);
bool ApplyNativeReflectionModel(const NativeReflectionCommitInput& input, NativeReflectionCommitState& state);
bool FinishNativeReflectionModel(const NativeReflectionCommitInput& input, NativeReflectionCommitState& state);
bool QuarantineNativeReflection(const NativeReflectionCommitInput& input, NativeReflectionCommitState& state);

template <typename Ops>
bool CommitNativeReflection(Ops& ops, const NativeReflectionCommitInput& input, NativeReflectionCommitState& state) {
    using Step = NativeReflectionCommitStep;
    if (!PrepareNativeReflectionCommit(input, state)) return false;
    u64 current = 0;
    state.step = Step::Current02;
    if (!ops.ReadCurrent(current) || current != input.vmcs02) return QuarantineNativeReflection(input, state);
    state.step = Step::Model;
    if (!ApplyNativeReflectionModel(input, state)) return QuarantineNativeReflection(input, state);
    state.step = Step::Restore01;
    if (!ops.Restore01()) return QuarantineNativeReflection(input, state);
    state.step = Step::Current01;
    if (!ops.ReadCurrent(current) || current != input.vmcs01) return QuarantineNativeReflection(input, state);
    for (u32 index = 0; index < input.reflection->image.count; ++index) {
        const auto& field = input.reflection->image.fields[index];
        state.step = Step::Write;
        state.failure_field = field.field;
        if (!ops.WriteField(field.field, field.value)) return QuarantineNativeReflection(input, state);
        ++state.written;
    }
    for (u32 index = 0; index < input.reflection->image.count; ++index) {
        const auto& field = input.reflection->image.fields[index];
        state.step = Step::Readback;
        state.failure_field = field.field;
        u64 value = 0;
        if (!ops.ReadField(field.field, value) ||
            (value & native_vmcs_state_detail::FieldMask(field.field)) != field.value)
            return QuarantineNativeReflection(input, state);
        ++state.verified;
    }
    state.failure_field = ~u32{0};
    state.step = Step::Context;
    if (!ops.CommitContext(input.reflection->image)) return QuarantineNativeReflection(input, state);
    state.step = Step::FinalCurrent;
    if (!ops.ReadCurrent(current) || current != input.vmcs01) return QuarantineNativeReflection(input, state);
    state.step = Step::FinishModel;
    if (!FinishNativeReflectionModel(input, state)) return QuarantineNativeReflection(input, state);
    state.step = Step::Control;
    if (!ops.RestoreControl(current, input.ticket->sequence)) return QuarantineNativeReflection(input, state);
    state.step = Step::None;
    state.finished = true;
    return true;
}

}  // namespace knhv
