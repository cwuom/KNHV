#include "nested_vmx_internal.h"
#include "native_host_memory_internal.h"

namespace knhv_native {
bool ReadNativeRoot01Current(VcpuContext& vcpu, u64& frame) {
    const auto* entry = vcpu.NativeEntry;
    const auto* control = NativeEntryControl(vcpu);
    return entry != nullptr && !entry->coordinator.pending && !entry->coordinator.quarantined &&
        !entry->vmcs02_active && !entry->continuation_valid && !entry->physical_launched &&
        control != nullptr && control->phase == knhv::NativeVmEntryPhase::Root01 &&
        VmxOk(HvVmPtrSt(&frame)) && frame == vcpu.VmcsPhys &&
        knhv::IsNativeVmEntryControlValid(*control, reinterpret_cast<u64>(&vcpu), frame);
}

bool ReadNativeEntryInterruptibility(void* context, u64& value) {
    if (context == nullptr) return false;
    const auto& memory = *static_cast<const OperandState*>(context);
    if (!memory.active || memory.window == nullptr || memory.window->vcpu == nullptr ||
        (memory.opcode != knhv::VmxOpcode::Vmlaunch && memory.opcode != knhv::VmxOpcode::Vmresume)) return false;
    u64 current = 0;
    return ReadNativeRoot01Current(*memory.window->vcpu, current) &&
        VmxOk(HvVmReadChecked(knhv::kVmcsFieldGuestInterruptibilityInfo, &value));
}

bool ReadVmcs12Image(void* context, u32 field, u64& value) {
    const auto& vmcs = *static_cast<const knhv::NestedVmcs12*>(context);
    const auto* rule = knhv::nested_internal::FindFieldRule(field);
    if (rule == nullptr) return false;
    const u32 index = knhv::nested_internal::FieldIndex(rule);
    if (index >= knhv::kNestedVmcsFields) return false;
    value = vmcs.fields[index] & knhv::native_vmcs_state_detail::FieldMask(field);
    return true;
}

namespace {

struct PhysicalVmcsAccess {
    bool ReadCurrent(u64& frame) { return VmxOk(HvVmPtrSt(&frame)); }
    bool Clear(u64 frame) { return VmxOk(HvVmClear(&frame)); }
    bool Load(u64 frame) { return VmxOk(HvVmPtrLd(&frame)); }
    bool WriteField(u32 field, u64 value) { return VmxOk(HvVmWrite(field, value)); }
    bool ReadField(u32 field, u64& value) { return VmxOk(HvVmReadChecked(field, &value)); }
    bool InvalidateEpt(u64 pointer) {
        alignas(16) const u64 descriptor[] = {pointer, 0};
        return VmxOk(HvInveptSingleContext(descriptor));
    }
};

bool CaptureSource(PhysicalVmcsAccess& hardware, EntryState& entry) {
    knhv::NativeVmcsStateResult captured{};
    entry.source01.count = 0;
    if (!knhv::native_vmcs_state_detail::CaptureState(hardware, entry.source_capture, captured)) {
        entry.plan02.failure_field = captured.failure_field;
        return false;
    }
    for (u32 index = 0; index < captured.captured_fields; ++index) {
        if (!entry.source01.Put(entry.source_capture.fields[index], entry.source_capture.values[index])) return false;
    }
    return true;
}

knhv::NativeVmcs02Status ValidateHostProfile(EntryState& entry, const knhv::NativeVmcs02Input& input) {
    return knhv::ValidateNativeVmcs02HostProfile(entry.source01, input, entry.host_capabilities.capabilities,
        entry.plan_status, entry.plan02, entry.host_validation);
}

knhv::NativeVmcs02Status CheckCandidateState(VcpuContext& vcpu, const knhv::NestedVmcs12& candidate,
                                            PhysicalVmcsAccess& hardware) {
    using Status = knhv::NativeVmcs02Status;
    auto& entry = *vcpu.NativeEntry;
    const auto& host = entry.host_capabilities;
    entry.host_validation = {};
    if (!entry.coordinator.pending) {
        entry.msr_preflight = {};
        entry.entry_start = {};
        entry.physical_failure = {};
        entry.tsc_aux_commit = {};
        entry.exit_msr_hardware = {};
        entry.msr_identity = {};
        entry.entry_msr_shadow = {};
        entry.entry_msr_binding = {};
        entry.entry_msr_failure = {};
        entry.vmx_abort = {};
    }
    if (!host.ready || !host.vmx_misc_known || host.generation != vcpu.NestedCapabilitySample.generation ||
        host.logical_index != vcpu.NestedCapabilitySample.logical_index) return Status::CapabilitiesUnavailable;
    const u32 bits = host.capabilities.physical_bits;
    if (bits < 32 || bits > 52) return Status::PhysicalFailure;
    if ((vcpu.VmcsPhys >> bits) != 0 || (vcpu.NativeVmcs02Phys >> bits) != 0) return Status::InvalidBinding;
    u64 current = 0;
    if (!hardware.ReadCurrent(current) || current != vcpu.VmcsPhys || !CaptureSource(hardware, entry))
        return Status::PhysicalFailure;
    u64 root_bitmap = 0;
    if (!entry.source01.Get(knhv::kVmcsFieldMsrBitmap, root_bitmap) || root_bitmap != vcpu.MsrBitmapPhys)
        return Status::PhysicalFailure;
    knhv::NativeMsrEntryArea area{};
    knhv::NativeMsrExitArea exits{};
    knhv::NativeVmcs02Input input{&vcpu.NestedCapabilitySample, const_cast<knhv::NestedVmcs12*>(&candidate),
        ReadVmcs12Image, entry.merged_msr_bitmap_frame, bits, host.vmx_misc, host.vmx_misc_known};
    input.virtual_vmx_msrs = &entry.virtual_vmx_msrs;
    u64 entry_count = 0, store_count = 0, load_count = 0;
    if (!ReadVmcs12Image(const_cast<knhv::NestedVmcs12*>(&candidate), knhv::kVmcsFieldVmentryMsrLoadCount, entry_count) ||
        !ReadVmcs12Image(const_cast<knhv::NestedVmcs12*>(&candidate), knhv::kVmcsFieldExitMsrStoreCount, store_count) ||
        !ReadVmcs12Image(const_cast<knhv::NestedVmcs12*>(&candidate), knhv::kVmcsFieldExitMsrLoadCount, load_count))
        return Status::SourceReadFailed;
    if (entry.coordinator.pending && entry_count != 0) {
        if (!SealPreparedNativeEntryMsrs01(vcpu) || !DescribeNativeEntryMsrs01(vcpu, area)) return Status::PhysicalFailure;
        input.entry_msrs = &area;
    }
    if (entry.coordinator.pending && (store_count != 0 || load_count != 0)) {
        if (!DescribeNativeExitMsrs01(vcpu, exits)) return Status::InvalidBinding;
        input.exit_msrs = &exits;
    }
    entry.plan_status = knhv::BuildNativeVmcs02Plan(entry.source01, input, entry.plan02);
    if (!entry.coordinator.pending && knhv::NeedsNativeMsrListPreflight(entry.plan_status, entry.plan02)) {
        const auto checked = PreflightNativeMsrListCandidate(vcpu, candidate);
        if (checked != Status::Success) return entry.plan_status = checked;
        if (entry.plan02.msr_lists.ranges[0].count != 0) {
            const auto prepared = PrepareNativeEntryMsrShadowCandidate(vcpu, candidate);
            if (prepared != Status::Success) return entry.plan_status = prepared;
            if (!DescribeNativeEntryMsrs01(vcpu, area)) return entry.plan_status = Status::InvalidBinding;
            input.entry_msrs = &area;
        }
        if (store_count != 0 || load_count != 0) {
            if (!DescribeNativeExitMsrs01(vcpu, exits)) return entry.plan_status = Status::InvalidBinding;
            input.exit_msrs = &exits;
        }
        entry.plan_status = knhv::BuildNativeVmcs02Plan(entry.source01, input, entry.plan02);
    }
    return ValidateHostProfile(entry, input);
}

bool PrepareBitmaps(VcpuContext& vcpu, HostWindow& window, u64 guest_cr0) {
    auto& entry = *vcpu.NativeEntry;
    const bool enabled = (entry.plan02.virtual_primary & CPU_BASED_USE_MSR_BITMAPS) != 0;
    if (!enabled) RtlFillMemory(entry.msr_bitmap12, PAGE_SIZE, 0xFF);
    else {
        const knhv::NativePhysicalSpan span{entry.plan02.virtual_msr_bitmap, PAGE_SIZE, 6};
        const auto copied = ReadNativePhysical(window, &span, 1, entry.msr_bitmap12, PAGE_SIZE, guest_cr0);
        if (copied.status != knhv::NativeMemoryStatus::Success || copied.transferred != PAGE_SIZE) return false;
    }
    return knhv::MergeNativeMsrBitmaps(entry.msr_bitmap12, static_cast<const u8*>(vcpu.MsrBitmapVirt),
                                       static_cast<u8*>(entry.merged_msr_bitmap));
}

bool CheckBorrowedPages(EntryState& entry, HostWindow& window, u64 guest_cr0) {
    constexpr u32 fields[] = {knhv::kVmcsFieldIoBitmapA, knhv::kVmcsFieldIoBitmapB, knhv::kVmcsFieldEptPointer};
    for (const auto field : fields) {
        u64 address = 0;
        if (!entry.plan02.image.Get(field, address)) continue;
        const knhv::NativePhysicalSpan span{address & ~0xFFFULL, PAGE_SIZE, 6};
        if (ValidateNativePhysical(window, &span, 1, knhv::NativeMemoryAccess::Read, guest_cr0) !=
            knhv::NativeMemoryStatus::Success) return false;
    }
    return true;
}

bool ReadyToStage(const VcpuContext& vcpu, const EntryState& entry) {
    const auto* control = NativeEntryControl(vcpu);
    const u32 cpu = vcpu.NestedCapabilitySample.logical_index;
    return !entry.memory.active && !entry.vmcs02_active && !entry.continuation_valid && !entry.physical_launched &&
        entry.saved_l1 != nullptr && entry.merged_msr_bitmap != nullptr && vcpu.MsrBitmapVirt != nullptr &&
        vcpu.NativeVmcs02Virt != nullptr && vcpu.NativeVmcs02Verified == 1 && vcpu.NativeL2ProbeStatus != 1 &&
        knhv::IsVmxCapabilitySampleUsable(&vcpu.NestedCapabilitySample) &&
        vcpu.NestedProbeAddressSample.logical_index == cpu &&
        vcpu.NestedProbeAddressSample.generation == vcpu.NestedCapabilitySample.generation &&
        control != nullptr && control->phase == knhv::NativeVmEntryPhase::Root01 &&
        knhv::IsNativeVmEntryControlValid(*control, reinterpret_cast<u64>(&vcpu), vcpu.VmcsPhys) &&
        HasNativeNestedHardwareGrant(vcpu) && knhv::ValidatePreparedNestedEntry(entry.coordinator, entry.ticket);
}

knhv::NativeVmcs02Status StageOwnedVmcs02(VcpuContext& vcpu, GuestContext& context, u32 length) {
    using Status = knhv::NativeVmcs02Status;
    if (vcpu.NativeEntry == nullptr || !ReadyToStage(vcpu, *vcpu.NativeEntry) || length == 0 || length > 15 ||
        context.HaltVm != 0 || context.AbortVm != 0)
        return Status::InvalidInput;
    auto& entry = *vcpu.NativeEntry;
    auto* memory = g_native_host_memory;
    const u32 cpu = vcpu.NestedCapabilitySample.logical_index;
    if (memory == nullptr || memory->ready != 1 || cpu >= memory->cpu_count ||
        memory->windows[cpu] == nullptr || memory->windows[cpu]->vcpu != &vcpu ||
        memory->windows[cpu]->probe_status != 2) return Status::InvalidBinding;
    PhysicalVmcsAccess hardware;
    entry.plan_status = CheckCandidateState(vcpu, entry.coordinator.frozen, hardware);
    if (entry.plan_status != Status::Success) {
        if (entry.plan_status == Status::PhysicalFailure || entry.plan_status == Status::SourceReadFailed) context.HaltVm = 1;
        return entry.plan_status;
    }
    auto& window = *memory->windows[cpu];
    if (!CheckBorrowedPages(entry, window, context.GuestCr0) || !PrepareBitmaps(vcpu, window, context.GuestCr0)) {
        context.HaltVm = 1;
        return entry.plan_status = Status::InvalidBinding;
    }
    RtlCopyMemory(entry.saved_l1, &context, sizeof(context));
    entry.instruction_length = length;
    entry.programming = knhv::ProgramNativeVmcs02(hardware, vcpu.VmcsPhys, vcpu.NativeVmcs02Phys, entry.plan02);
    entry.vmcs02_active = entry.programming.touched && !entry.programming.ownership.probe_released;
    if (!entry.programming.Succeeded()) {
        context.HaltVm = 1;
        if (!entry.programming.ownership.original_current || entry.vmcs02_active) HvFailVmcsClear();
        if (!knhv::RetireNativeEntryMsrBinding(entry.entry_msr_binding, vcpu.VmcsPhys,
            entry.programming.ownership.original_current && entry.programming.ownership.probe_released)) HvFailVmcsClear();
        return entry.plan_status = Status::PhysicalFailure;
    }
    if (!VerifyNativeExitMsrLists02(vcpu, knhv::NativeExitMsrScope::Stage) ||
        (entry.plan02.msr_lists.ranges[0].count != 0 && !ArmPreparedNativeEntryMsrs02(vcpu))) {
        context.HaltVm = 1;
        if (!RestoreNativeNestedVmcs01(vcpu)) HvFailVmcsClear();
        return entry.plan_status = Status::PhysicalFailure;
    }
    entry.runtime02 = entry.plan02.image;
    if (!CommitStagedNativeEntry02(vcpu, context)) {
        context.HaltVm = 1;
        return entry.plan_status = Status::PhysicalFailure;
    }
    entry.physical_launched = false;
    entry.continuation_valid = true;
    return Status::Success;
}

}  // namespace

bool CheckNativeNestedRootProfile(VcpuContext& vcpu) {
    if (vcpu.NativeEntry == nullptr || !HasNativeFirstExitCanonicalRoot(vcpu) || !HasNativeVmxMsrData(vcpu)) return false;
    auto& entry = *vcpu.NativeEntry;
    auto& diagnostic = entry.hardware_prepare;
    diagnostic.root_capture_stage = 1;
    const auto& host = entry.host_capabilities;
    if (!host.ready || !host.vmx_misc_known || host.generation != vcpu.NestedCapabilitySample.generation ||
        host.logical_index != vcpu.NestedCapabilitySample.logical_index) return false;
    PhysicalVmcsAccess hardware;
    u64 current = 0, bitmap = 0;
    diagnostic.root_capture_stage = 2;
    if (!ReadNativeRoot01Current(vcpu, current)) return false;
    diagnostic.root_capture_stage = 3;
    if (!CaptureSource(hardware, entry)) {
        diagnostic.root_status = knhv::NativeVmcs02Status::SourceReadFailed;
        diagnostic.root_failure_field = entry.plan02.failure_field;
        return false;
    }
    diagnostic.root_capture_stage = 4;
    if (!entry.source01.Get(knhv::kVmcsFieldMsrBitmap, bitmap) || bitmap != vcpu.MsrBitmapPhys) return false;
    u64 root_entry = 0;
    // the virtual profile offers the CET loads exactly when the root switches CET state
    if (!entry.source01.Get(knhv::kVmcsFieldEntryControls, root_entry) ||
        ((root_entry & VM_ENTRY_LOAD_CET_STATE) != 0) != (g_CetVmcsEnabled != 0)) {
        diagnostic.root_status = knhv::NativeVmcs02Status::UnsupportedControl;
        diagnostic.root_failure_field = knhv::kVmcsFieldEntryControls;
        return false;
    }
    const knhv::NativeVmcs02Input input{&vcpu.NestedCapabilitySample, nullptr, nullptr,
        entry.merged_msr_bitmap_frame, host.capabilities.physical_bits, host.vmx_misc, host.vmx_misc_known};
    diagnostic.root_capture_stage = 5;
    diagnostic.root_status = knhv::BuildNativeNestedRootPlan(entry.source01, input, entry.plan02);
    diagnostic.root_failure_field = entry.plan02.failure_field;
    const bool supported = diagnostic.root_status == knhv::NativeVmcs02Status::Success;
    entry.plan02 = {};
    if (!supported) return false;
    diagnostic.root_capture_stage = 6;
    if (!ReadNativeRoot01Current(vcpu, current)) return false;
    diagnostic.root_capture_stage = 7;
    return true;
}

knhv::nested_internal::NativeEntryDecision ValidateNativeEntryCandidate(void* context,
    const knhv::NestedVcpu& model, const knhv::NestedVmcs12& candidate) {
    using Decision = knhv::nested_internal::NativeEntryDecision;
    using Status = knhv::NativeVmcs02Status;
    if (context == nullptr) return Decision::Failure;
    const auto& operand = *static_cast<OperandState*>(context);
    if (!operand.active || operand.window == nullptr || operand.window->vcpu == nullptr ||
        (operand.opcode != knhv::VmxOpcode::Vmlaunch && operand.opcode != knhv::VmxOpcode::Vmresume)) return Decision::Failure;
    auto& vcpu = *operand.window->vcpu;
    if (vcpu.NativeEntry == nullptr || vcpu.NestedState != &model ||
        knhv::nested_internal::CurrentVmcs(&model) != &candidate) return Decision::Failure;
    auto& entry = *vcpu.NativeEntry;
    entry.hardware_grant_generation = 0;
    entry.hardware_grant_sequence = 0;
    const u64 hardware_generation = NativeNestedHardwareGeneration(vcpu, operand.owner_context);
    if (hardware_generation == 0 || entry.coordinator.sequence == ~u64{0}) return Decision::Unsupported;
    const auto* control = NativeEntryControl(vcpu);
    if (entry.coordinator.pending || entry.coordinator.quarantined || entry.vmcs02_active || entry.continuation_valid ||
        entry.physical_launched || vcpu.NativeVmcs02Verified != 1 ||
        !knhv::IsVmxCapabilitySampleUsable(&vcpu.NestedCapabilitySample) ||
        control == nullptr || control->phase != knhv::NativeVmEntryPhase::Root01 ||
        !knhv::IsNativeVmEntryControlValid(*control, reinterpret_cast<u64>(&vcpu), vcpu.VmcsPhys)) return Decision::Failure;
    PhysicalVmcsAccess hardware;
    entry.plan_status = CheckCandidateState(vcpu, candidate, hardware);
    switch (entry.plan_status) {
        case Status::Success:
            entry.hardware_grant_generation = hardware_generation;
            entry.hardware_grant_sequence = entry.coordinator.sequence + 1;
            return Decision::Ready;
        case Status::InvalidControl: return Decision::InvalidControl;
        case Status::InvalidHost: return Decision::InvalidHost;
        case Status::UnsupportedControl:
        case Status::CapabilitiesUnavailable: return Decision::Unsupported;
        default: return Decision::Failure;
    }
}

knhv::NativeVmcs02Status StageNativeNestedVmcs02(VcpuContext& vcpu, GuestContext& context, u32 length) {
    if constexpr (KNHV_NATIVE_HOST_MEMORY) return StageOwnedVmcs02(vcpu, context, length);
    else return knhv::NativeVmcs02Status::InvalidInput;
}

bool RestoreNativeNestedVmcs01(VcpuContext& vcpu) {
    if (vcpu.NativeEntry == nullptr || !vcpu.NativeEntry->vmcs02_active) return false;
    auto& entry = *vcpu.NativeEntry;
    if (!knhv::CanReleaseNativeVmxAbort(entry.vmx_abort)) return false;
    PhysicalVmcsAccess hardware;
    u64 current = 0;
    const bool expected = hardware.ReadCurrent(current) && current == vcpu.NativeVmcs02Phys;
    const bool invalidated = entry.plan02.ept_pointer == 0 || hardware.InvalidateEpt(entry.plan02.ept_pointer);
    const auto ownership = knhv::native_vmcs_switch_detail::RecoverOriginalVmcs(
        hardware, vcpu.VmcsPhys, vcpu.NativeVmcs02Phys, knhv::NativeVmcsSwitchStep::None);
    if (!ownership.original_current || !ownership.probe_released) HvFailVmcsClear();
    entry.programming.ownership = ownership;
    entry.programming.selected = false;
    entry.vmcs02_active = false;
    entry.physical_launched = false;
    entry.continuation_valid = false;
    const bool restored = expected && invalidated && ownership.Succeeded();
    if (!knhv::RetireNativeEntryMsrBinding(entry.entry_msr_binding, vcpu.VmcsPhys,
        ownership.original_current && ownership.probe_released)) return false;
    entry.programming.invalidation_failed |= !invalidated;
    if (!expected) entry.programming.failure = knhv::NativeVmcsSwitchStep::VerifyProbe;
    if (!restored) entry.plan_status = knhv::NativeVmcs02Status::PhysicalFailure;
    return restored;
}

}  // namespace knhv_native
