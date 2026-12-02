#include "nested_vmx_internal.h"
#include "native_host_memory_internal.h"
#include "knhv_native_vmcs_region.h"

namespace knhv_native {
namespace {

knhv::NativeGuestResult BackendResult(knhv::NativeMemoryStatus status, u32 transferred = 0) {
    using namespace knhv;
    NativeGuestResult result{};
    result.backend = status;
    result.transferred = transferred;
    result.outcome = status == NativeMemoryStatus::Success ? NativeGuestOutcome::Success :
        status == NativeMemoryStatus::Reentrant ? NativeGuestOutcome::Retry :
        status == NativeMemoryStatus::UnsupportedCache ? NativeGuestOutcome::Unsupported : NativeGuestOutcome::HostFailure;
    return result;
}

knhv::NativeMemoryStatus Check(void* context, const knhv::NativePhysicalSpan* spans, u32 count,
                              knhv::NativeMemoryAccess access) {
    auto& memory = *static_cast<OperandState*>(context);
    if (!memory.active || memory.window == nullptr) return knhv::NativeMemoryStatus::HostFailure;
    return ValidateNativePhysical(*memory.window, spans, count, access, memory.snapshot.space.cr0);
}

knhv::NativeMemoryResult Read(void* context, const knhv::NativePhysicalSpan* spans, u32 count,
                             void* destination, u32 length) {
    auto& memory = *static_cast<OperandState*>(context);
    if (!memory.active || memory.window == nullptr) return {knhv::NativeMemoryStatus::HostFailure, 0};
    return ReadNativePhysical(*memory.window, spans, count, destination, length, memory.snapshot.space.cr0);
}

knhv::NativeMemoryResult Write(void* context, const knhv::NativePhysicalSpan* spans, u32 count,
                              const void* source, u32 length) {
    auto& memory = *static_cast<OperandState*>(context);
    if (!memory.active || memory.window == nullptr) return {knhv::NativeMemoryStatus::HostFailure, 0};
    return WriteNativePhysical(*memory.window, spans, count, source, length, memory.snapshot.space.cr0);
}

knhv::NativeMemoryResult CompareExchange(void* context, const knhv::NativePhysicalSpan& span,
                                        u64 expected, u64 desired, u64* observed) {
    auto& memory = *static_cast<OperandState*>(context);
    if (!memory.active || memory.window == nullptr) return {knhv::NativeMemoryStatus::HostFailure, 0};
    return CompareExchangeNativePhysical(*memory.window, span, expected, desired, observed, memory.snapshot.space.cr0);
}

bool ReadOperand(void* context, u64 linear, void* destination, u32 length) {
    auto& memory = *static_cast<OperandState*>(context);
    memory.result = {};
    if (!memory.active || !memory.memory_operand || linear != memory.linear || length != memory.length) return false;
    memory.result = knhv::ReadNativeGuestMemory(memory.snapshot, memory.io, linear, destination, length, memory.segment);
    return memory.result.outcome == knhv::NativeGuestOutcome::Success;
}

bool WriteOperand(void* context, u64 linear, u64 value) {
    auto& memory = *static_cast<OperandState*>(context);
    memory.result = {};
    if (!memory.active || !memory.memory_operand || linear != memory.linear || memory.length != sizeof(value)) return false;
    memory.result = knhv::WriteNativeGuestMemory(memory.snapshot, memory.io, linear, &value, sizeof(value), memory.segment);
    return memory.result.outcome == knhv::NativeGuestOutcome::Success;
}

bool ReadRegion(void* context, u64 physical, u32* revision) {
    using namespace knhv;
    auto& memory = *static_cast<OperandState*>(context);
    memory.result = {};
    if (!memory.active || revision == nullptr || (physical & (PAGE_SIZE - 1)) != 0 ||
        (memory.opcode != VmxOpcode::Vmxon && memory.opcode != VmxOpcode::Vmptrld &&
         memory.opcode != VmxOpcode::Vmclear)) return false;
    NativePhysicalSpan span{physical, PAGE_SIZE, 6};
    const auto checked = Check(&memory, &span, 1, NativeMemoryAccess::Read);
    if (checked != NativeMemoryStatus::Success) { memory.result = BackendResult(checked); return false; }
    span.length = sizeof(*revision);
    const auto read = Read(&memory, &span, 1, revision, sizeof(*revision));
    memory.result = BackendResult(read.status, read.transferred);
    if (read.status == NativeMemoryStatus::Success && read.transferred != sizeof(*revision)) memory.result = {};
    return memory.result.outcome == NativeGuestOutcome::Success;
}

struct GuestFaultTarget {
    VcpuContext& vcpu;
    GuestContext& context;
    bool Inject(const knhv::GuestFault& fault) {
        InjectGuestException(&context, static_cast<u8>(fault.vector), fault.has_error_code, fault.error_code);
        return context.HaltVm == 0;
    }
    void SetCr2(u64 linear) {
        __writecr2(linear);
        vcpu.LastGuestCr2 = linear;
    }
};

bool ReadVmcsRegion(void* context, u64 address, void* destination, u32 length) {
    auto& memory = *static_cast<OperandState*>(context);
    memory.result = {};
    if (!memory.active || memory.window == nullptr) return false;
    memory.result = knhv::ReadNativeVmcsRegion(memory.io, memory.opcode, address, destination, length);
    return memory.result.outcome == knhv::NativeGuestOutcome::Success;
}

bool WriteVmcsRegion(void* context, u64 address, const void* source, u32 length) {
    auto& memory = *static_cast<OperandState*>(context);
    memory.result = {};
    if (!memory.active || memory.window == nullptr) return false;
    memory.result = knhv::WriteNativeVmcsRegion(memory.io, memory.opcode, address, source, length);
    return memory.result.outcome == knhv::NativeGuestOutcome::Success;
}

}  // namespace

bool BeginNativeOperand(VcpuContext& vcpu, GuestContext& context,
                        const DecodedInstruction& decoded, u64 virtual_cr4) {
    if constexpr (KNHV_NATIVE_HOST_MEMORY) {
        auto* owner = g_native_host_memory;
        const u32 cpu = vcpu.NestedCapabilitySample.logical_index;
        if (owner == nullptr || owner->ready != 1 || vcpu.NativeEntry == nullptr ||
            cpu >= owner->cpu_count || owner->windows[cpu] == nullptr ||
            owner->windows[cpu]->vcpu != &vcpu || owner->windows[cpu]->ready != 1 ||
            owner->windows[cpu]->probe_status != 2) return false;
        auto& memory = vcpu.NativeEntry->memory;
        if (memory.active) { context.HaltVm = 1; return false; }
        memory.window = owner->windows[cpu];
        memory.owner_context = &context;
        auto& snapshot = memory.snapshot;
        snapshot.space = {context.GuestCr0, context.GuestCr3, virtual_cr4, context.GuestEfer,
            context.Rflags, static_cast<u32>(context.GuestCs & 3U), vcpu.NestedState->capabilities.max_physical_address_bits,
            knhv::GuestAccessPolicy::InspectOnly, memory.window->supports_1gb, false};
        snapshot.pat = context.GuestPat;
        snapshot.supports_cet = memory.window->supports_cet;
        memory.opcode = decoded.model.opcode;
        memory.memory_operand = decoded.operand.memory_operand;
        memory.linear = decoded.model.opcode == knhv::VmxOpcode::Vmread || decoded.model.opcode == knhv::VmxOpcode::Vmptrst ?
            decoded.model.destination : decoded.model.linear_operand;
        memory.length = decoded.model.opcode == knhv::VmxOpcode::Invept || decoded.model.opcode == knhv::VmxOpcode::Invvpid ? 16 : 8;
        memory.segment = decoded.operand.segment == knhv::VmxOperandSegment::Ss ?
            knhv::GuestOperandSegment::Stack : knhv::GuestOperandSegment::Data;
        memory.io = {&memory, Check, Read, Write, CompareExchange};
        memory.callbacks = {&memory, ReadOperand, WriteOperand, ReadRegion, false};
        memory.callbacks.validate_entry = ValidateNativeEntryCandidate;
        memory.callbacks.read_entry_interruptibility = ReadNativeEntryInterruptibility;
        memory.callbacks.invalidate = InvalidateNativeTranslations;
        memory.callbacks.read_vmcs_region = ReadVmcsRegion;
        memory.callbacks.write_vmcs_region = WriteVmcsRegion;
        memory.invalidation = {};
        memory.result = {};
        memory.active = true;
        return true;
    } else {
        return false;
    }
}

void EndNativeOperand(EntryState& entry) {
    entry.memory.active = false;
    entry.memory.window = nullptr;
    entry.memory.owner_context = nullptr;
    entry.memory.snapshot = {};
    entry.memory.memory_operand = false;
    entry.memory.linear = 0;
    entry.memory.length = 0;
}

void ApplyNativeOperandFailure(VcpuContext& vcpu, GuestContext& context) {
    auto& result = vcpu.NativeEntry->memory.result;
    if (knhv::ShouldRetryNativeGuest(result)) return;
    if (result.outcome == knhv::NativeGuestOutcome::Fault) {
        GuestFaultTarget target{vcpu, context};
        if (knhv::DeliverNativeGuestFault(result, target)) return;
    }
    context.AbortVm = 0;
    context.HaltVm = 1;
}

}  // namespace knhv_native
