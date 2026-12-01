#include "nested_vmx_internal.h"
#include "knhv_vmx_arch.h"
#include "knhv_native_nested_release.h"

namespace {

u32 QueryPhysicalAddressBits() {
    int registers[4] = {};
    __cpuidex(registers, 0x80000000, 0);
    if (static_cast<u32>(registers[0]) < 0x80000008U) return 48U;
    __cpuidex(registers, 0x80000008, 0);
    const u32 bits = static_cast<u32>(registers[0]) & 0xFFU;
    return bits >= 36U && bits <= 52U ? bits : 48U;
}

void CopyControl(const knhv::VmxControlCapability& source, u32* allowed0,
                 u32* allowed1) {
    if (allowed0 == nullptr || allowed1 == nullptr) return;
    *allowed0 = static_cast<u32>(source.mandatory_one);
    *allowed1 = static_cast<u32>(source.allowed_one);
}

bool BuildCapabilities(const knhv::VmxCapabilitySample& sample,
                        knhv::NestedCapabilities* capabilities) {
    if (capabilities == nullptr ||
        !knhv::IsVmxCapabilitySampleUsable(&sample)) {
        return false;
    }
    knhv::InitializeNestedCapabilities(capabilities);
    capabilities->feature_bits = knhv::kCapVmx | knhv::kCapNestedVmx;
    const u64 features = knhv::GetVmxCapabilityFeatureFlags(&sample);
    if ((features & knhv::kVmxFeatureEpt) != 0) {
        capabilities->feature_bits |= knhv::kCapEpt;
    }
    if ((features & knhv::kVmxFeatureVpid) != 0) {
        capabilities->feature_bits |= knhv::kCapVpid;
    }
    if ((features & knhv::kVmxFeatureInvept) != 0 ||
        (features & knhv::kVmxFeatureInvvpid) != 0) {
        capabilities->feature_bits |= knhv::kCapVirtualTlbFlush;
    }
    capabilities->vmx_revision =
        static_cast<u32>(sample.vmx_basic & knhv::kVmxBasicRevisionMask);
    capabilities->max_physical_address_bits = QueryPhysicalAddressBits();
    capabilities->linear_address_bits = g_LinearAddressBits;
    if (capabilities->linear_address_bits < 48U ||
        capabilities->linear_address_bits > 57U) {
        capabilities->linear_address_bits = 48U;
    }
    capabilities->eptp_list_entries = 1U;
    capabilities->vpid_count = 0xFFFFU;
    CopyControl(sample.pin_controls, &capabilities->pin_allowed0,
                &capabilities->pin_allowed1);
    CopyControl(sample.primary_controls, &capabilities->primary_allowed0,
                &capabilities->primary_allowed1);
    CopyControl(sample.secondary_controls,
                &capabilities->secondary_allowed0,
                &capabilities->secondary_allowed1);
    CopyControl(sample.exit_controls, &capabilities->exit_allowed0,
                &capabilities->exit_allowed1);
    CopyControl(sample.entry_controls, &capabilities->entry_allowed0,
                &capabilities->entry_allowed1);
    capabilities->cr0_fixed0 = sample.cr0_fixed0;
    capabilities->cr0_fixed1 = sample.cr0_fixed1;
    capabilities->cr4_fixed0 = sample.cr4_fixed0;
    capabilities->cr4_fixed1 = sample.cr4_fixed1;
    return capabilities->vmx_revision != 0;
}

bool SetGuestRegister(GuestContext* context, u8 index, u64 value) {
    if (context == nullptr) return false;
    switch (index) {
        case 0: context->Rax = value; return true;
        case 1: context->Rcx = value; return true;
        case 2: context->Rdx = value; return true;
        case 3: context->Rbx = value; return true;
        case 4: context->GuestRsp = value; return true;
        case 5: context->Rbp = value; return true;
        case 6: context->Rsi = value; return true;
        case 7: context->Rdi = value; return true;
        case 8: context->R8 = value; return true;
        case 9: context->R9 = value; return true;
        case 10: context->R10 = value; return true;
        case 11: context->R11 = value; return true;
        case 12: context->R12 = value; return true;
        case 13: context->R13 = value; return true;
        case 14: context->R14 = value; return true;
        case 15: context->R15 = value; return true;
        default: return false;
    }
}

void RecordNestedResult(VcpuContext* vcpu,
                        const knhv_native::DecodedInstruction& decoded,
                        const knhv::NestedResult& result) {
    if (vcpu == nullptr) return;
    InterlockedIncrement(&vcpu->NestedExitCount);
    InterlockedExchange(&vcpu->NestedLastStatus,
                        static_cast<LONG>(result.status));
    InterlockedExchange(&vcpu->NestedLastAction,
                        static_cast<LONG>(result.action));
    InterlockedExchange(&vcpu->NestedLastOpcode,
                        static_cast<LONG>(decoded.model.opcode));
    vcpu->NestedLastInstructionError = result.instruction_error;
    vcpu->NestedLastRflags = result.rflags;
    vcpu->NestedLastOperand = decoded.model.linear_operand;
    if (knhv::ShouldCountNativeEntryBlocked(decoded.model.opcode, result)) {
        InterlockedIncrement(&vcpu->NestedEntryBlockedCount);
    }
}

bool SkipAndAbort(GuestContext* context, u32 instruction_length) {
    if (context == nullptr || instruction_length == 0 ||
        instruction_length > 15U || !IsCanonical(context->GuestRip)) {
        return false;
    }
    const u64 next = context->GuestRip + instruction_length;
    if (next < context->GuestRip || !IsCanonical(next) ||
        !VmWriteChecked(GUEST_RIP, next)) {
        return false;
    }
    context->GuestRip = next;
    context->HaltVm = 0;
    context->AbortVm = 1;
    return true;
}

bool InjectUndefinedOrAbort(GuestContext* context, u32 instruction_length) {
    if (context == nullptr) return false;
    InjectGuestException(context, 6, false);
    if (context->HaltVm == 0) return false;
    return SkipAndAbort(context, instruction_length);
}

}  // namespace

bool AllocateNativeNestedEntry(VcpuContext& vcpu) {
    if (vcpu.NestedState == nullptr) return false;
    void* storage = ExAllocatePool2(POOL_FLAG_NON_PAGED, sizeof(knhv_native::EntryState), TAG_HV00);
    if (storage == nullptr) return false;
    vcpu.NativeEntry = new (storage) knhv_native::EntryState{};
    vcpu.NativeEntry->saved_l1 = static_cast<GuestContext*>(
        ExAllocatePool2(POOL_FLAG_NON_PAGED, sizeof(GuestContext), TAG_HV00));
    if constexpr (KNHV_NATIVE_HOST_MEMORY) {
        vcpu.NativeEntry->merged_msr_bitmap = AllocContiguous(PAGE_SIZE, &vcpu.NativeEntry->merged_msr_bitmap_frame);
        if (vcpu.NativeEntry->merged_msr_bitmap == nullptr) return false;
        RtlZeroMemory(vcpu.NativeEntry->merged_msr_bitmap, PAGE_SIZE);
        vcpu.NativeEntry->entry_msr_shadow_buffer = static_cast<knhv::NativeMsrListEntry*>(
            AllocContiguous(knhv::kNativeEntryMsrShadowBytes, &vcpu.NativeEntry->entry_msr_shadow_frame));
        if (vcpu.NativeEntry->entry_msr_shadow_buffer == nullptr) return false;
    }
    return vcpu.NativeEntry->saved_l1 != nullptr;
}

namespace {
knhv::NativeNestedReleaseInput NativeNestedReleaseSnapshot(const VcpuContext& vcpu) {
    knhv::NativeNestedReleaseInput state{vcpu.NestedState,
        vcpu.NativeEntry != nullptr ? &vcpu.NativeEntry->coordinator : nullptr, vcpu.NestedCapabilitySample.logical_index};
    if (vcpu.NativeEntry != nullptr) {
        state.abort_released = knhv::CanReleaseNativeVmxAbort(vcpu.NativeEntry->vmx_abort);
        state.msr_binding_released = knhv::CanReleaseNativeEntryMsrBinding(vcpu.NativeEntry->entry_msr_binding);
        state.continuation = vcpu.NativeEntry->continuation_valid;
        state.memory_active = vcpu.NativeEntry->memory.active;
        state.vmcs02_active = vcpu.NativeEntry->vmcs02_active;
        state.physical_launched = vcpu.NativeEntry->physical_launched;
    }
    return state;
}
}  // namespace

knhv::NativeNestedReleaseDisposition ClassifyNativeNestedExecution(const VcpuContext& vcpu) {
    using Disposition = knhv::NativeNestedReleaseDisposition;
    const auto* control = NativeEntryControl(vcpu);
    if (control == nullptr || knhv::IsVirginNativeVmEntryControl(*control)) {
        if (vcpu.NativeEntry != nullptr && vcpu.NativeEntry->coordinator.vcpu != nullptr) return Disposition::Invalid;
    } else if (control->phase != knhv::NativeVmEntryPhase::Root01 ||
        !knhv::IsNativeVmEntryControlValid(*control, reinterpret_cast<u64>(&vcpu), vcpu.VmcsPhys)) {
        return Disposition::Invalid;
    }
    return knhv::ClassifyNativeNestedRelease(NativeNestedReleaseSnapshot(vcpu));
}

bool CanReleaseNativeNestedExecution(const VcpuContext& vcpu) {
    return ClassifyNativeNestedExecution(vcpu) == knhv::NativeNestedReleaseDisposition::Released;
}

bool CanReleaseNativeNestedEntry(const VcpuContext& vcpu) {
    return NativeNestedReleaseFailure(vcpu) == nullptr;
}

const char* NativeNestedReleaseFailure(const VcpuContext& vcpu) {
    const char* root = NativeRootNmiReleaseFailure(vcpu);
    if (root != nullptr) return root;
    const auto execution = ClassifyNativeNestedExecution(vcpu);
    if (execution == knhv::NativeNestedReleaseDisposition::Released) return nullptr;
    return execution == knhv::NativeNestedReleaseDisposition::Active ? "nested-active" : "nested-invalid";
}

void ReleaseNativeNestedEntry(VcpuContext& vcpu) {
    if (vcpu.NativeEntry == nullptr) return;
    if (!CanReleaseNativeNestedEntry(vcpu)) HvFailVmcsClear();
    if (vcpu.NativeEntry->saved_l1 != nullptr) ExFreePoolWithTag(vcpu.NativeEntry->saved_l1, TAG_HV00);
    if (vcpu.NativeEntry->merged_msr_bitmap != nullptr) MmFreeContiguousMemory(vcpu.NativeEntry->merged_msr_bitmap);
    if (vcpu.NativeEntry->entry_msr_shadow_buffer != nullptr) MmFreeContiguousMemory(vcpu.NativeEntry->entry_msr_shadow_buffer);
    vcpu.NativeEntry->~EntryState();
    ExFreePoolWithTag(vcpu.NativeEntry, TAG_HV00);
    vcpu.NativeEntry = nullptr;
}

bool InitializeNativeNestedVcpu(VcpuContext* vcpu) {
    if (vcpu == nullptr) return false;
    // refusing a reset must leave a live L1 able to execute its own VMXOFF
    if (!CanReleaseNativeNestedEntry(*vcpu)) return false;
    if (vcpu->NestedState == nullptr || vcpu->NativeEntry == nullptr ||
        !knhv::IsVmxCapabilitySampleUsable(&vcpu->NestedCapabilitySample) || !HasNativeVmxMsrData(*vcpu)) {
        if (vcpu != nullptr) InterlockedExchange(&vcpu->NestedStateReady, 0);
        return false;
    }
    knhv::NestedCapabilities capabilities = {};
    const auto* virtual_msrs = knhv_native::NativeVirtualVmxMsrData(*vcpu);
    if (virtual_msrs == nullptr || !BuildCapabilities(virtual_msrs->capabilities, &capabilities)) {
        InterlockedExchange(&vcpu->NestedStateReady, 0);
        return false;
    }
    // physical dispatch resolves operands through the owned host mappings
    knhv::InitializeNestedVcpu(vcpu->NestedState, &capabilities, nullptr);
    auto& coordinator = vcpu->NativeEntry->coordinator;
    u64 epoch = vcpu->NestedCapabilitySample.generation;
    if (coordinator.vcpu != nullptr && epoch <= coordinator.epoch) {
        if (coordinator.epoch == ~u64{0}) {
            InterlockedExchange(&vcpu->NestedStateReady, 0);
            return false;
        }
        epoch = coordinator.epoch + 1;
    }
    if (!knhv::BindNestedEntryCoordinator(coordinator, *vcpu->NestedState, epoch,
                                          vcpu->NestedCapabilitySample.logical_index)) {
        InterlockedExchange(&vcpu->NestedStateReady, 0);
        return false;
    }
    const u64 features = knhv::GetVmxCapabilityFeatureFlags(
        &vcpu->NestedCapabilitySample);
    knhv::NestedAdmissionDecision admission = {};
    if (!knhv::BuildManagementNestedAdmission(
            vcpu->NestedCapabilitySample.generation, features,
            vcpu->NestedCapabilitySample.ept_vpid_cap, &admission) ||
        !knhv::BindNestedAdmission(vcpu->NestedState, &admission)) {
        InterlockedExchange(&vcpu->NestedStateReady, 0);
        return false;
    }
    vcpu->NestedState->vmxe_enabled = 1;
    vcpu->NestedLastInstructionError = 0;
    vcpu->NestedLastRflags = 0;
    vcpu->NestedLastOperand = 0;
    InterlockedExchange(&vcpu->NestedExitCount, 0);
    InterlockedExchange(&vcpu->NestedEntryBlockedCount, 0);
    InterlockedExchange(&vcpu->NestedLastStatus,
                        static_cast<LONG>(knhv::HvStatus::Success));
    InterlockedExchange(&vcpu->NestedLastAction,
                        static_cast<LONG>(knhv::NestedAction::ResumeL1));
    InterlockedExchange(&vcpu->NestedLastOpcode, 0);
    MemoryBarrier();
    InterlockedExchange(&vcpu->NestedStateReady, 1);
    return true;
}

void ResetNativeNestedVcpu(VcpuContext* vcpu) {
    if (vcpu == nullptr) return;
    if (!CanReleaseNativeNestedEntry(*vcpu)) return;
    InterlockedExchange(&vcpu->NestedStateReady, 0);
    if (vcpu->NestedState != nullptr &&
        !knhv::ResetReleasedNativeNestedModel(*vcpu->NestedState, NativeNestedReleaseSnapshot(*vcpu))) return;
    if (vcpu->NativeEntry != nullptr) {
        vcpu->NativeEntry->hardware_binding = {};
        vcpu->NativeEntry->hardware_grant_generation = 0;
        vcpu->NativeEntry->hardware_grant_sequence = 0;
        vcpu->NativeEntry->live01 = {};
        vcpu->NativeEntry->live02 = {};
        vcpu->NativeEntry->exit_store = {};
        vcpu->NativeEntry->exit_store_source = {};
        vcpu->NativeEntry->exit_assembly = {};
        vcpu->NativeEntry->host_runtime01 = {};
        vcpu->NativeEntry->exit_load = {};
        vcpu->NativeEntry->exit_load_source = {};
        vcpu->NativeEntry->exit_load_target = 0;
        vcpu->NativeEntry->entry_msr_shadow = {};
        vcpu->NativeEntry->exit_msr_hardware = {};
        vcpu->NativeEntry->entry_start = {};
        vcpu->NativeEntry->physical_failure = {};
        vcpu->NativeEntry->tsc_aux_commit = {};
        vcpu->NativeEntry->entry_msr_binding = {};
        vcpu->NativeEntry->entry_msr_failure = {};
        vcpu->NativeEntry->vmx_abort = {};
        vcpu->NativeEntry->live01_serial = 0;
        vcpu->NativeEntry->live02_serial = 0;
        vcpu->NativeEntry->track_live01 = false;
    }
    vcpu->NestedLastInstructionError = 0;
    vcpu->NestedLastRflags = 0;
    vcpu->NestedLastOperand = 0;
    InterlockedExchange(&vcpu->NestedExitCount, 0);
    InterlockedExchange(&vcpu->NestedEntryBlockedCount, 0);
    InterlockedExchange(&vcpu->NestedLastStatus, 0);
    InterlockedExchange(&vcpu->NestedLastAction, 0);
    InterlockedExchange(&vcpu->NestedLastOpcode, 0);
}

bool HandleNativeNestedVmexit(VcpuContext* vcpu, GuestContext* context,
                              u32 exit_reason, u32 instruction_length) {
    if (vcpu == nullptr || context == nullptr ||
        InterlockedCompareExchange(&vcpu->NestedStateReady, 0, 0) == 0 ||
        vcpu->NestedState == nullptr || vcpu->NativeEntry == nullptr) {
        return InjectUndefinedOrAbort(context, instruction_length);
    }

    u64 cr4_mask = 0;
    u64 cr4_shadow = 0;
    if (!VmReadChecked(CONTROL_CR4_GUEST_HOST_MASK, &cr4_mask) ||
        !VmReadChecked(CONTROL_CR4_READ_SHADOW, &cr4_shadow)) {
        context->AbortVm = 0;
        context->HaltVm = 1;
        return false;
    }
    const u64 virtual_cr4 = knhv::ResolveVirtualCr4(
        context->GuestCr4, cr4_mask, cr4_shadow);
    vcpu->NestedState->vmxe_enabled =
        static_cast<knhv::u8>((virtual_cr4 & CR4_VMXE) != 0);
    const knhv::VmxManagementContext privilege = {
        static_cast<knhv::u32>(context->GuestCs & 3U),
        vcpu->NestedState->vmxon_active != 0,
        vcpu->NestedState->vmxe_enabled != 0};
    const auto permission = knhv::CheckVmxManagementPermission(
        privilege, exit_reason == VM_EXIT_REASON_VMXON);
    if (permission == knhv::VmxManagementPermission::UndefinedInstruction) {
        return InjectUndefinedOrAbort(context, instruction_length);
    }
    if (permission == knhv::VmxManagementPermission::GeneralProtection) {
        InjectGuestException(context, 13, true, 0);
        return false;
    }
    knhv_native::DecodedInstruction decoded = {};
    if (!knhv_native::DecodeInstruction(context, instruction_length,
                                        exit_reason, &decoded)) {
        if (decoded.metadata_read_failed) {
            // a failed physical VMREAD is an L0 failure, not a guest fault
            context->AbortVm = 0;
            context->HaltVm = 1;
            return false;
        }
        return InjectUndefinedOrAbort(context, instruction_length);
    }
    auto& entry = *vcpu->NativeEntry;
    if (!knhv_native::BeginNativeOperand(*vcpu, *context, decoded, virtual_cr4)) {
        if (context->HaltVm != 0) return false;
        knhv::NestedResult unavailable = {};
        unavailable.status = knhv::HvStatus::NestedUnavailable;
        unavailable.action = knhv::NestedAction::InjectUndefinedInstruction;
        RecordNestedResult(vcpu, decoded, unavailable);
        InjectGuestException(context, 6, false);
        return false;
    }
    knhv::NestedResult result = knhv::nested_internal::DispatchNestedPreparedWithOperands(
        entry.coordinator, &decoded.model, entry.ticket, &entry.memory.callbacks);
    const bool operand_failed = entry.memory.callbacks.failed;
    knhv_native::EndNativeOperand(entry);
    if (operand_failed) {
        RecordNestedResult(vcpu, decoded, result);
        if (entry.coordinator.pending) { context->HaltVm = 1; return false; }
        knhv_native::ApplyNativeOperandFailure(*vcpu, *context);
        return false;
    }
    const bool management_entry_blocked =
        (decoded.model.opcode == knhv::VmxOpcode::Vmlaunch ||
         decoded.model.opcode == knhv::VmxOpcode::Vmresume) &&
        (vcpu->NestedState->admission.flags &
         knhv::kNestedAdmissionDecisionManagementOnly) != 0;

    if (result.action == knhv::NestedAction::EnterL2 ||
        result.action == knhv::NestedAction::ReflectVmexit) {
        if (result.action == knhv::NestedAction::EnterL2 && entry.coordinator.pending) {
            entry.plan_status = knhv_native::StageNativeNestedVmcs02(*vcpu, *context, instruction_length);
            if (entry.plan_status == knhv::NativeVmcs02Status::Success) {
                RecordNestedResult(vcpu, decoded, result);
                return true;
            }
            if (entry.vmcs02_active && !knhv_native::RestoreNativeNestedVmcs01(*vcpu)) context->HaltVm = 1;
        }
        if (entry.coordinator.pending &&
            !knhv::CompleteNestedEntry(entry.coordinator, entry.ticket,
                                         knhv::NestedEntryCompletion::Cancelled)) {
            context->AbortVm = 0;
            context->HaltVm = 1;
            return false;
        }
        if (context->HaltVm != 0) return false;
        result.status = knhv::HvStatus::NestedUnavailable;
        result.action = knhv::NestedAction::VirtualUnsupported;
        result.rflags = knhv::kRflagsCarry;
        result.instruction_error = 0;
        InterlockedExchange(&vcpu->NestedLastStatus,
                            static_cast<LONG>(result.status));
        InterlockedExchange(&vcpu->NestedLastAction,
                            static_cast<LONG>(result.action));
    }

    if (!management_entry_blocked &&
        (result.status == knhv::HvStatus::NestedUnavailable ||
         result.status == knhv::HvStatus::VirtualUnsupported ||
         result.status == knhv::HvStatus::CapabilityMismatch)) {
        // an unsupported management operation must not look like a successful
        // instruction merely because the software model has no hardware path
        result.status = knhv::HvStatus::NestedUnavailable;
        result.action = knhv::NestedAction::VirtualUnsupported;
        result.instruction_error = 0;
        result.rflags = knhv::kRflagsCarry;
    }

    RecordNestedResult(vcpu, decoded, result);

    if (result.action == knhv::NestedAction::InjectUndefinedInstruction) {
        return InjectUndefinedOrAbort(context, instruction_length);
    }
    if (result.action == knhv::NestedAction::QuarantineSession) {
        InterlockedExchange(&vcpu->NestedStateReady, 0);
        context->AbortVm = 0;
        context->HaltVm = 1;
        return false;
    }
    if (result.status == knhv::HvStatus::InvalidParameter ||
        result.status == knhv::HvStatus::Busy ||
        result.status == knhv::HvStatus::ArchUnsupported) {
        return InjectUndefinedOrAbort(context, instruction_length);
    }

    if (decoded.writes_register && result.status == knhv::HvStatus::Success &&
        !SetGuestRegister(context, decoded.destination_register,
                          result.value)) {
        return InjectUndefinedOrAbort(context, instruction_length);
    }
    vcpu->NestedLastRflags = result.rflags;
    vcpu->LastVmInstructionError = result.instruction_error;
    return knhv_native::CompleteNativeVmxInstruction(*vcpu, *context, instruction_length, result.rflags);
}
