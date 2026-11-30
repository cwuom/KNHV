#include "native_l2_probe_internal.h"
#include "knhv_native_l2_root.h"

namespace {

bool WriteAndVerify(u32 field, u64 value) {
    u64 observed = 0;
    return VmxOk(HvVmWrite(field, value)) && VmxOk(HvVmReadChecked(field, &observed)) &&
           observed == value;
}

bool HasSafeEntryBoundary(const VcpuContext& vcpu, knhv::NativeL2Probe& owner) {
    // MOV DR itself faults when the restored host state has general detect enabled
    if (vcpu.HostDr7 != 0x400 || vcpu.HostDebugctl != 0) return false;
    constexpr u32 emptyFields[] = {CONTROL_VM_ENTRY_INTR_INFO_FIELD,
        GUEST_INTERRUPTIBILITY_INFO, GUEST_ACTIVITY_STATE, GUEST_PENDING_DBG_EXCEPTIONS};
    for (const auto field : emptyFields) {
        u64 value = 0;
        if (!VmxOk(HvVmReadChecked(field, &value)) || value != 0) return false;
    }
    knhv::NativeL2RootProfile profile{};
    profile.observed_vmexit = true;
    profile.rflags = GetRflags();
    profile.dr7 = GetDr7();
    profile.debugctl = __readmsr(MSR_IA32_DEBUGCTL);
    profile.user_cet_contract = GetNativeCetUserContract();
    if (profile.user_cet_contract.shadow_stack || profile.user_cet_contract.ibt) {
        if (!HvRootReadMsr(MSR_IA32_U_CET, &profile.user_cet) ||
            (profile.user_cet_contract.shadow_stack && !HvRootReadMsr(MSR_IA32_PL3_SSP, &profile.pl3_ssp))) return false;
    }
    if (g_CetVmcsEnabled) {
        profile.supervisor_cet = __readmsr(MSR_IA32_S_CET);
        if (!IsSupervisorCetStateVmcsSafe(profile.supervisor_cet,
                __readmsr(MSR_IA32_PL0_SSP), __readmsr(MSR_IA32_PL1_SSP),
                __readmsr(MSR_IA32_PL2_SSP), __readmsr(MSR_IA32_INTERRUPT_SSP_TABLE))) return false;
    }
    const u64 selectors[] = {GetCs(), GetSs(), GetDs(), GetEs(), GetFs(), GetGs(), GetLdtr(), GetTr()};
    constexpr u32 hostFields[] = {HOST_CS_SELECTOR, HOST_SS_SELECTOR, HOST_DS_SELECTOR,
        HOST_ES_SELECTOR, HOST_FS_SELECTOR, HOST_GS_SELECTOR, 0, HOST_TR_SELECTOR};
    for (u32 index = 0; index < 8; ++index) {
        profile.selectors[index] = selectors[index];
        if (hostFields[index] == 0) continue;
        bool found = false;
        for (u32 slot = 0; slot < owner.host_count; ++slot) {
            if (owner.host[slot].field == hostFields[index]) {
                profile.host_selectors[index] = owner.host[slot].value;
                found = true;
                break;
            }
        }
        if (!found) return false;
    }
    constexpr u64 forbiddenCr0 = (1U << 2) | (1U << 3);
    if (g_XstateMode != XstateSaveFxsave && _xgetbv(0) != vcpu.HostXcr0) return false;
    if (g_XsavesEnabled && __readmsr(MSR_IA32_XSS) != vcpu.HostXss) return false;
    return (__readcr0() & forbiddenCr0) == 0 &&
           knhv::IsNativeL2RootProfileSafe(profile);
}

class NativeL2Hardware {
public:
    NativeL2Hardware(VcpuContext& vcpu, knhv::NativeL2Probe& owner) : vcpu_(vcpu), owner_(owner) {}

    bool ReadCurrent(u64& frame) { return VmxOk(HvVmPtrSt(&frame)); }
    bool Clear(u64 frame) { return VmxOk(HvVmClear(&frame)); }
    bool Load(u64 frame) { return VmxOk(HvVmPtrLd(&frame)); }
    u64 ReadPhysicalTsc() const { return __rdtsc(); }

    bool Configure(const knhv::VmxProbeHardwareBinding& binding) {
        for (u32 index = 0; index < owner_.host_count; ++index) {
            const auto& field = owner_.host[index];
            if (!WriteAndVerify(field.field, field.value)) return false;
        }
        for (u32 index = 0; index < owner_.guest.count; ++index) {
            const auto& field = owner_.guest.fields[index];
            if (!WriteAndVerify(field.field, field.value)) return false;
        }
        const auto& controls = owner_.controls.controls;
        const knhv::NativeL2VmcsField fields[] = {
            {CONTROL_PIN_BASED_VM_EXECUTION_CONTROLS, controls.pin_controls},
            {CONTROL_PRIMARY_PROCESSOR_BASED_VM_EXECUTION_CONTROLS, controls.primary_controls},
            {CONTROL_SECONDARY_PROCESSOR_BASED_VM_EXECUTION_CONTROLS, controls.secondary_controls},
            {CONTROL_VM_ENTRY_CONTROLS, controls.entry_controls},
            {CONTROL_VM_EXIT_CONTROLS, controls.exit_controls},
            {CONTROL_EXCEPTION_BITMAP, 0xFFFFFFFFU},
            {CONTROL_PAGE_FAULT_ERROR_CODE_MASK, 0}, {CONTROL_PAGE_FAULT_ERROR_CODE_MATCH, 0},
            {CONTROL_CR3_TARGET_COUNT, 0}, {CONTROL_VM_EXIT_MSR_STORE_COUNT, 0},
            {CONTROL_VM_EXIT_MSR_LOAD_COUNT, 0}, {CONTROL_VM_ENTRY_MSR_LOAD_COUNT, 0},
            {CONTROL_VM_ENTRY_INTR_INFO_FIELD, 0}, {CONTROL_VM_ENTRY_EXCEPTION_ERROR_CODE, 0},
            {CONTROL_VM_ENTRY_INSTRUCTION_LENGTH, 0}, {CONTROL_TSC_OFFSET, 0},
            {0x201A, binding.ept_pointer}, {0x6000, 0}, {0x6002, 0},
            {0x6004, owner_.guest.hardware_space.cr0}, {0x6006, owner_.guest.hardware_space.cr4}
        };
        for (const auto& field : fields) {
            if (!WriteAndVerify(field.field, field.value)) return false;
        }
        return true;
    }

    bool ProgramEntry(const knhv::VmxProbeRoundDecision& permit) {
        return WriteAndVerify(GUEST_RIP, permit.next_rip) &&
               WriteAndVerify(0x482E, permit.timer.initial_count);
    }

    knhv::NativeL2Return Enter(knhv::NativeL2Transition& transition, knhv::VmxProbeRoundEntry entry) {
        InterlockedIncrement(&owner_.active_entries);
        const auto returned = static_cast<knhv::NativeL2Return>(
            knhv::HvEnterNativeL2(&transition, static_cast<u32>(entry)));
        if (knhv::NativeL2NeedsNmiHandoff(transition)) InterlockedExchange(&vcpu_.NativeL2NmiPending, 1);
        InterlockedDecrement(&owner_.active_entries);
        return returned;
    }

    bool Invalidate(u64 eptp) {
        alignas(16) const u64 descriptor[2] = {eptp, 0};
        return VmxOk(HvInveptSingleContext(descriptor));
    }

    bool ReferencesDrained() const { return InterlockedCompareExchange(&owner_.active_entries, 0, 0) == 0; }

private:
    VcpuContext& vcpu_;
    knhv::NativeL2Probe& owner_;
};

void HandoffNmi(VcpuContext& vcpu) {
    u64 current = 0;
    constexpr u32 emptyFields[] = {CONTROL_VM_ENTRY_INTR_INFO_FIELD,
        GUEST_INTERRUPTIBILITY_INFO, GUEST_ACTIVITY_STATE};
    if (!VmxOk(HvVmPtrSt(&current)) || current != vcpu.VmcsPhys) HvFailVmcsClear();
    for (const auto field : emptyFields) {
        u64 value = 0;
        if (!VmxOk(HvVmReadChecked(field, &value)) || value != 0) HvFailVmcsClear();
    }
    // publish the event last; pending stays set until an actual VMCS01 exit proves delivery
    if (!WriteAndVerify(CONTROL_VM_ENTRY_EXCEPTION_ERROR_CODE, 0) ||
        !WriteAndVerify(CONTROL_VM_ENTRY_INSTRUCTION_LENGTH, 0) ||
        !WriteAndVerify(CONTROL_VM_ENTRY_INTR_INFO_FIELD, 0x80000202U)) HvFailVmcsClear();
}

void ExecuteProbe(VcpuContext& vcpu, u32 cpu) {
    auto& owner = *vcpu.NativeL2;
    u64 current = 0;
    if (!VmxOk(HvVmPtrSt(&current)) || current != vcpu.VmcsPhys) HvFailVmcsClear();
    if (!knhv::PrepareNativeL2Backing(vcpu, owner, cpu) || !HasSafeEntryBoundary(vcpu, owner)) {
        InterlockedExchange(&vcpu.NativeL2ProbeStatus, 2);
        return;
    }
    const knhv::VmxProbeVmcsBacking vmcs{vcpu.NativeVmcs02Phys, owner.observation,
        *static_cast<const knhv::VmxProbeVmcsPage*>(vcpu.NativeVmcs02Virt)};
    const knhv::Ept12Memory readback{&owner, knhv::ReadNativeL2Backing};
    const knhv::VmxProbeResidentBacking backing{owner.inventory, owner.image, owner.frames,
        owner.guest.hardware_space, owner.guest_tables, readback, knhv::LookupNativeL2Payload, true, &vmcs};
    const knhv::NativeL2ExecutionInput input{owner.request, owner.binding, vcpu.VmcsPhys,
        owner.payload[0], owner.payload[2], backing, owner.transition};
    NativeL2Hardware hardware(vcpu, owner);
    owner.safe_to_release = false;
    owner.result = knhv::RunNativeL2Execution(hardware, owner.trial, input);
    owner.safe_to_release = owner.result.safe_to_release;
    vcpu.NativeL2ProbeExits = owner.result.exit_count;
    vcpu.NativeL2ProbeFailure = static_cast<u32>(owner.result.failure);
    if (!owner.safe_to_release || owner.result.fatal_required) HvFailVmcsClear();
    if (owner.result.needs_nmi_handoff) HandoffNmi(vcpu);
    InterlockedExchange(&vcpu.NativeL2ProbeStatus, owner.result.passed ? 3 : 4);
}

}  // namespace

void RunNativeL2ProbeAfterFirstExit(VcpuContext& vcpu, u32 cpu, u32 reason) {
    if constexpr (KNHV_RUN_NATIVE_L2_PROBE) {
        if (vcpu.NativeL2 == nullptr || !CanPrepareNativeStartupOnCpu(vcpu, cpu, reason) ||
            InterlockedCompareExchange(&vcpu.NativeL2ProbeStatus, 0, 0) != 0) return;
        knhv::NativeStartupEntryState preflight{};
        preflight.nmi_idle = CanReleaseNativeNestedEntry(vcpu) && CanReleaseNativeL2Probe(vcpu);
        if (preflight.nmi_idle) {
            preflight.fields_read =
                VmxOk(HvVmReadChecked(CONTROL_VM_ENTRY_INTR_INFO_FIELD, &preflight.entry_info)) &&
                VmxOk(HvVmReadChecked(GUEST_INTERRUPTIBILITY_INFO, &preflight.interruptibility)) &&
                VmxOk(HvVmReadChecked(GUEST_ACTIVITY_STATE, &preflight.activity)) &&
                VmxOk(HvVmReadChecked(GUEST_PENDING_DBG_EXCEPTIONS, &preflight.pending_debug));
        }
        const auto boundary = knhv::ClassifyNativeStartupProbeBoundary(preflight);
        if (boundary == knhv::NativeStartupProbeBoundary::Deferred) return;
        if (boundary == knhv::NativeStartupProbeBoundary::ReadFailed) {
            InterlockedCompareExchange(&vcpu.NativeL2ProbeStatus, 2, 0);
            return;
        }
        if (InterlockedCompareExchange(&vcpu.NativeL2ProbeStatus, 1, 0) != 0) return;
        __try {
            ExecuteProbe(vcpu, cpu);
        }
        __except (EXCEPTION_EXECUTE_HANDLER) {
            // an exception cannot prove that VMCS02 and its translations were released
            vcpu.NativeL2->safe_to_release = false;
            HvFailVmcsClear();
        }
    }
}
