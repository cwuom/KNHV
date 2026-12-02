#include "native_host_memory_internal.h"
#include "knhv_native_return_validation.h"
#include "knhv_native_stop_diagnostics.h"

#if KNHV_NATIVE_HOST_MEMORY
namespace {
using namespace knhv;
using namespace knhv_native;

VcpuContext* ReturnOwner(const GuestContext* context) {
    const u32 cpu = CurrentProcessorIndex();
    if (context == nullptr || g_VcpuData == nullptr || cpu >= g_ProcessorCount) return nullptr;
    auto& vcpu = g_VcpuData[cpu];
    return vcpu.HostStackTop >= VMEXIT_FRAME_SIZE && reinterpret_cast<u64>(context) ==
        vcpu.HostStackTop - VMEXIT_FRAME_SIZE ? &vcpu : nullptr;
}

bool ReturnBinding(const VcpuContext& vcpu, NativeReturnProofBinding& binding) {
    const u32 cpu = CurrentProcessorIndex();
    const auto* control = NativeEntryControl(vcpu);
    u64 epoch = 0;
    if (control == nullptr || control->phase != NativeVmEntryPhase::Root01 ||
        !IsNativeVmEntryControlValid(*control, reinterpret_cast<u64>(&vcpu), vcpu.VmcsPhys) ||
        !ReadFrozenNativeStop(cpu, epoch)) return false;
    binding = {reinterpret_cast<u64>(&vcpu), vcpu.HostStackTop - VMEXIT_FRAME_SIZE,
        vcpu.VmcsPhys, epoch, vcpu.NativeHandoff.attempt, control->sequence, cpu};
    return native_return_proof_detail::ValidBinding(binding);
}

NativeReturnProofSnapshot ReturnSnapshot(const VcpuContext& vcpu, const GuestContext& context) {
    NativeReturnProofSnapshot source{};
    source.rip = vcpu.LastGuestRip; source.rsp = context.GuestRsp;
    source.ssp = g_CetVmcsEnabled ? context.GuestSsp : 0;
    source.cr0 = context.GuestCr0; source.cr3 = context.GuestCr3; source.cr4 = context.GuestCr4;
    source.efer = context.GuestEfer; source.pat = context.GuestPat;
    source.s_cet = g_CetVmcsEnabled ? context.GuestSCet : 0;
    source.cs = context.GuestCs; source.ss = context.GuestSs; source.rflags = context.Rflags;
    source.exit_count = static_cast<u32>(vcpu.VmExitCount); source.reason = vcpu.LastExitReasonBasic;
    source.instruction_length = static_cast<u32>(vcpu.LastExitInstructionLength);
    source.linear_bits = g_LinearAddressBits;
    source.shadow_stack = (source.cr4 & (1ULL << 23)) != 0 && (source.s_cet & 1U) != 0;
    source.entry_failure = vcpu.LastExitEntryFailure != 0;
    return source;
}

HostWindow* ReturnWindow(const VcpuContext& vcpu, u32 cpu) {
    auto* memory = g_native_host_memory;
    if (memory == nullptr || memory->ready != 1 || cpu >= memory->cpu_count || cpu >= kHostCpuCapacity ||
        memory->windows[cpu] == nullptr) return nullptr;
    auto* window = memory->windows[cpu];
    return window->ready == 1 && window->probe_status == 2 && window->vcpu == &vcpu ? window : nullptr;
}

NativeReturnMappingInput ReturnInput(const HostWindow& window, const GuestContext& context,
    const NativeReturnProofSnapshot& original) {
    const u64 supervisor = window.supports_cet ? __readmsr(MSR_IA32_S_CET) : 0;
    return {{{__readcr0(), __readcr3(), __readcr4(), __readmsr(MSR_IA32_EFER), window.host_pat,
        window.supports_1gb, supervisor}, {context.GuestCr0, context.GuestCr3, context.GuestCr4,
        context.GuestEfer, context.GuestPat, window.supports_1gb, g_CetVmcsEnabled ? context.GuestSCet : 0},
        g_native_host_memory->physical_bits}, original.rsp, original.ssp,
        original.linear_bits, original.shadow_stack};
}

struct ReturnOps {
    HostWindow& window;
    VcpuContext& vcpu;
    const GuestContext& context;
    const NativeReturnMappingInput& input;
    const NativeReturnProofBinding& binding;
    const NativeReturnProofSnapshot& source;
    bool formal;

    bool Identity() const {
        const auto* control = NativeEntryControl(vcpu);
        const auto handoff = MakeNativeHandoffBinding(vcpu, binding.cpu, formal ? binding.sequence : 0, binding.attempt);
        u64 current = 0, cr3 = 0, primary = 0;
        const u64 rip = reinterpret_cast<u64>(formal ? HvNativeCallContinuation : HvNativeReturnPreflightInstruction);
        return ReturnOwner(&context) == &vcpu && MatchesFrozenNativeStop(binding.cpu, binding.epoch) &&
            ReturnWindow(vcpu, binding.cpu) == &window &&
            context.HaltVm == 0 && context.AbortVm == (formal ? 1U : 0U) && context.GuestRip == rip &&
            context.Rcx == HYPERVISOR_MAGIC && context.Rdx == (formal ? VMCALL_UNLOAD : VMCALL_RETURN_PREFLIGHT) &&
            context.R8 == 0 && context.R9 == 0 && context.GuestRsp == source.rsp &&
            vcpu.LastGuestRip == source.rip && vcpu.LastGuestRsp == source.rsp && vcpu.LastRflags == source.rflags &&
            static_cast<u32>(vcpu.VmExitCount) == source.exit_count && vcpu.LastExitEntryFailure == 0 &&
            context.GuestCr0 == input.paging.guest.cr0 && context.GuestCr3 == input.paging.guest.cr3 &&
            context.GuestCr4 == input.paging.guest.cr4 && context.GuestEfer == input.paging.guest.efer &&
            context.GuestPat == input.paging.guest.pat &&
            (g_CetVmcsEnabled ? context.GuestSCet : 0) == input.paging.guest.s_cet &&
            vcpu.NativeHandoff.phase == (formal ? NativeHandoffPhase::Bound : NativeHandoffPhase::Armed) &&
            IsNativeHandoffOwner(vcpu.NativeHandoff, handoff) &&
            InterlockedCompareExchange(&vcpu.TeardownRequest, 0, 0) == 1 &&
            InterlockedCompareExchange(&vcpu.State, 0, 0) == VcpuTearingDown &&
            InterlockedCompareExchange(&vcpu.LaunchStage, 0, 0) == LaunchStageTeardown &&
            InterlockedCompareExchange(&vcpu.VmcsCurrent, 0, 0) == VmcsCurrentStateActive &&
            control != nullptr && control->phase == NativeVmEntryPhase::Root01 && control->sequence == binding.sequence &&
            IsNativeVmEntryControlValid(*control, binding.owner, binding.vmcs01) &&
            CheckNativePhysicalContext(window, input.paging.host.cr0) == NativeMemoryStatus::Success &&
            InterlockedCompareExchange(&window.busy, 0, 0) == 0 &&
            VmxOk(HvVmPtrSt(&current)) && current == binding.vmcs01 &&
            VmReadChecked(GUEST_CR3, &cr3) && cr3 == source.cr3 &&
            VmReadChecked(kVmcsFieldPrimaryControls, &primary) && primary <= 0xFFFFFFFFULL &&
            (primary & CPU_BASED_INVLPG_EXITING) == 0;
    }
    bool ReadTable(bool owned, u64 frame, u32 index, u64& value) const {
        if (index >= 512 || !native_host_paging_detail::ValidFrame(frame, input.paging.physical_bits)) return false;
        const volatile u64* table = FindOwnedTable(*g_native_host_memory, frame);
        if (table != nullptr) { value = table[index]; return true; }
        return !owned && ReadPhysical(frame + index * sizeof(u64), value);
    }
    bool ReadPhysical(u64 address, u64& value) const {
        const NativePhysicalSpan span{address, sizeof(u64), 6};
        const auto result = ReadNativePhysical(window, &span, 1, &value, sizeof(value), context.GuestCr0);
        return result.status == NativeMemoryStatus::Success && result.transferred == sizeof(value);
    }
};

void ClearReturnOutputs(GuestContext& context) {
    context.Rax = 0; context.R10 = 0; context.R11 = 0; context.R8 = 0; context.R9 = 0;
}
}  // namespace
#endif

bool HandleNativeReturnPreflight(GuestContext* context) {
    if (context == nullptr) return false;
    const bool arguments = context->R8 == 0 && context->R9 == 0;
    context->Rax = 0;
#if KNHV_NATIVE_HOST_MEMORY
    auto* diagnostic = NativeStopReturnDiagnosticForCpu(CurrentProcessorIndex());
    if (diagnostic != nullptr) {
        *diagnostic = {};
        diagnostic->guest_cr3 = context->GuestCr3; diagnostic->rsp = context->GuestRsp;
        diagnostic->ssp = g_CetVmcsEnabled ? context->GuestSsp : 0;
        diagnostic->stage = knhv::NativeStopReturnStage::Arguments;
    }
    ClearReturnOutputs(*context);
    auto* vcpu = ReturnOwner(context);
    NativeReturnProofBinding binding{};
    if (!arguments) return true;
    if (diagnostic != nullptr) diagnostic->stage = knhv::NativeStopReturnStage::Owner;
    if (vcpu == nullptr) return true;
    if (diagnostic != nullptr) {
        diagnostic->stage = knhv::NativeStopReturnStage::Binding;
        diagnostic->handoff_attempt = vcpu->NativeHandoff.attempt;
        diagnostic->proof_phase = static_cast<u32>(vcpu->NativeReturnProof.phase);
        diagnostic->plan_pages = vcpu->NativeReturnPlan.page_count;
    }
    if (!ReturnBinding(*vcpu, binding)) return true;
    if (diagnostic != nullptr) diagnostic->stage = knhv::NativeStopReturnStage::Window;
    auto* window = ReturnWindow(*vcpu, binding.cpu);
    if (window == nullptr) return true;
    const auto source = ReturnSnapshot(*vcpu, *context);
    if (diagnostic != nullptr) {
        diagnostic->rflags = source.rflags; diagnostic->cs = source.cs; diagnostic->ss = source.ss;
        diagnostic->instruction_length = source.instruction_length; diagnostic->exit_count = source.exit_count;
        diagnostic->reason = source.reason; diagnostic->shadow_stack = source.shadow_stack;
        diagnostic->entry_failure = source.entry_failure;
    }
    const auto input = ReturnInput(*window, *context, source);
    ReturnOps ops{*window, *vcpu, *context, input, binding, source, false};
    NativeReturnMappingPlan plan{};
    NativeReturnProof prepared = vcpu->NativeReturnProof;
    const auto mapping = CheckNativeReturnMappings(ops, input, plan);
    if (diagnostic != nullptr) {
        diagnostic->stage = knhv::NativeStopReturnStage::Mapping;
        diagnostic->mapping_status = static_cast<u32>(mapping); diagnostic->host_cr3 = input.paging.host.cr3;
    }
    if (mapping != NativeReturnMappingStatus::Success) return true;
    if (diagnostic != nullptr) {
        diagnostic->stage = knhv::NativeStopReturnStage::Proof;
        diagnostic->proof_reject = NativeReturnProofRejections(prepared, binding, source,
            reinterpret_cast<u64>(HvNativeReturnPreflightInstruction));
    }
    if (!PrepareNativeReturnProof(prepared, binding, source, reinterpret_cast<u64>(HvNativeReturnPreflightInstruction))) return true;
    if (diagnostic != nullptr) diagnostic->stage = knhv::NativeStopReturnStage::Identity;
    if (!ops.Identity()) return true;
    vcpu->NativeReturnPlan = plan;
    vcpu->NativeReturnProof = prepared;
    context->R10 = plan.pages[0]; context->R11 = plan.pages[1];
    context->R8 = plan.pages[2]; context->R9 = plan.pages[3];
    context->Rax = 1;
    if (diagnostic != nullptr) {
        diagnostic->stage = knhv::NativeStopReturnStage::Ready;
        diagnostic->proof_phase = static_cast<u32>(prepared.phase); diagnostic->plan_pages = plan.page_count;
    }
#else
    UNREFERENCED_PARAMETER(arguments);
#endif
    return true;
}

void ObserveNativeReturnPreflight(VcpuContext& vcpu) {
#if KNHV_NATIVE_HOST_MEMORY
    ObserveNativeReturnProof(vcpu.NativeReturnProof, static_cast<u32>(vcpu.VmExitCount),
        vcpu.LastExitReasonBasic, vcpu.LastGuestRip, reinterpret_cast<u64>(HvNativeCallInstruction));
#else
    UNREFERENCED_PARAMETER(vcpu);
#endif
}

knhv::NativeHandoffMappingDisposition ValidateNativeReturnPreflight(VcpuContext& vcpu, const GuestContext& context) {
    using Disposition = knhv::NativeHandoffMappingDisposition;
#if KNHV_NATIVE_HOST_MEMORY
    NativeReturnProofBinding binding{};
    if (ReturnOwner(&context) != &vcpu || !ReturnBinding(vcpu, binding)) return Disposition::Invalid;
    auto* window = ReturnWindow(vcpu, binding.cpu);
    if (window == nullptr) return Disposition::Invalid;
    const auto source = ReturnSnapshot(vcpu, context);
    const auto input = ReturnInput(*window, context, vcpu.NativeReturnProof.preflight);
    ReturnOps ops{*window, vcpu, context, input, binding, source, true};
    const auto result = ValidateNativeReturnFrame(ops, vcpu.NativeReturnProof, binding, source,
        input, vcpu.NativeReturnPlan, reinterpret_cast<u64>(HvNativeCallInstruction), reinterpret_cast<u64>(HvNativeCallFarReturn));
    if (result == NativeReturnValidationStatus::Ready) return Disposition::Ready;
    if (result == NativeReturnValidationStatus::Defer) return Disposition::Unavailable;
#else
    UNREFERENCED_PARAMETER(vcpu); UNREFERENCED_PARAMETER(context);
#endif
    return Disposition::Invalid;
}

bool ConsumeNativeReturnPreflight(VcpuContext& vcpu, const GuestContext& context) {
#if KNHV_NATIVE_HOST_MEMORY
    NativeReturnProofBinding binding{};
    return ReturnOwner(&context) == &vcpu && ReturnBinding(vcpu, binding) &&
        InterlockedCompareExchange(&vcpu.TeardownRequest, 0, 0) == 0 &&
        ConsumeNativeReturnProof(vcpu.NativeReturnProof, binding, ReturnSnapshot(vcpu, context),
            reinterpret_cast<u64>(HvNativeCallInstruction));
#else
    UNREFERENCED_PARAMETER(vcpu); UNREFERENCED_PARAMETER(context);
    return true;
#endif
}

bool NativeReturnPreflightAuthorizesCet(const VcpuContext& vcpu, const GuestContext& context) {
#if KNHV_NATIVE_HOST_MEMORY
    NativeReturnProofBinding binding{};
    return ReturnOwner(&context) == &vcpu && ReturnBinding(vcpu, binding) &&
        vcpu.NativeReturnProof.phase == NativeReturnProofPhase::Consumed &&
        native_return_proof_detail::Matches(vcpu.NativeReturnProof, binding, ReturnSnapshot(vcpu, context),
            reinterpret_cast<u64>(HvNativeCallInstruction));
#else
    UNREFERENCED_PARAMETER(vcpu); UNREFERENCED_PARAMETER(context);
    return false;
#endif
}
