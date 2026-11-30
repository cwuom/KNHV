#include "nested_vmx_internal.h"
#include "native_host_memory_internal.h"

namespace {

using knhv_native::EntryState;
using knhv_native::HostMemory;
using knhv_native::HostWindow;

alignas(8) volatile LONG64 g_native_nested_hardware_generation = 0;

LONG ReadState(const volatile LONG& state) {
    return InterlockedCompareExchange(const_cast<volatile LONG*>(&state), 0, 0);
}

u64 OwnerFrame(const VcpuContext& vcpu) {
    return vcpu.HostStackTop >= VMEXIT_FRAME_SIZE ? vcpu.HostStackTop - VMEXIT_FRAME_SIZE : 0;
}

bool IsProtectedRange(const HostMemory& memory, u64 physical, u64 length) {
    if (physical == 0 || length == 0 || physical > ~u64{0} - length ||
        memory.protected_bytes == nullptr || memory.protected_count > knhv_native::kHostProofCapacity) return false;
    u32 first = 0, last = memory.protected_count;
    while (first < last) {
        const u32 middle = first + (last - first) / 2;
        if (memory.protected_bytes[middle].end <= physical) first = middle + 1;
        else last = middle;
    }
    return first < memory.protected_count && memory.protected_bytes[first].begin <= physical &&
        physical + length <= memory.protected_bytes[first].end;
}

bool IsRegisteredRange(const HostMemory& memory, const void* buffer, u64 length, u64 expected_physical = 0) {
    const u64 begin = reinterpret_cast<u64>(buffer);
    if (begin == 0 || length == 0 || begin > ~u64{0} - length || memory.proofs == nullptr ||
        memory.proof_count == 0 || memory.proof_count > knhv_native::kHostProofCapacity ||
        (expected_physical != 0 && expected_physical > ~u64{0} - length)) return false;
    u64 offset = 0;
    while (offset < length) {
        bool covered = false;
        for (u32 index = 0; index < memory.proof_count; ++index) {
            const auto& proof = memory.proofs[index];
            const u64 address = begin + offset;
            if (address < proof.linear || address - proof.linear >= proof.length || (proof.flags & 1U) == 0) continue;
            const u64 delta = address - proof.linear;
            const u64 remaining = proof.length - delta;
            const u64 chunk = length - offset < remaining ? length - offset : remaining;
            if (proof.physical > ~u64{0} - delta) return false;
            const u64 physical = proof.physical + delta;
            if (!IsProtectedRange(memory, physical, chunk) ||
                (expected_physical != 0 && physical != expected_physical + offset)) return false;
            offset += chunk;
            covered = true;
            break;
        }
        if (!covered) return false;
    }
    return true;
}

bool HasRegisteredBuffers(const HostMemory& memory, const VcpuContext& vcpu, u32& missing) {
    missing = 0;
    const auto& entry = *vcpu.NativeEntry;
    const u32 physical_bits = entry.host_capabilities.capabilities.physical_bits;
    if (physical_bits < 32 || physical_bits > 52 || !knhv::IsNativeVmcsFrame(vcpu.VmcsPhys) ||
        !knhv::IsNativeVmcsFrame(vcpu.NativeVmcs02Phys) || !knhv::IsNativeVmcsFrame(vcpu.MsrBitmapPhys) ||
        !knhv::IsNativeVmcsFrame(entry.merged_msr_bitmap_frame) ||
        !knhv::IsNativeVmcsFrame(entry.entry_msr_shadow_frame) ||
        (vcpu.VmcsPhys >> physical_bits) != 0 || (vcpu.NativeVmcs02Phys >> physical_bits) != 0 ||
        (vcpu.MsrBitmapPhys >> physical_bits) != 0 || (entry.merged_msr_bitmap_frame >> physical_bits) != 0 ||
        entry.entry_msr_shadow_frame > (1ULL << physical_bits) - knhv::kNativeEntryMsrShadowBytes) {
        missing = 1U << 31;
        return false;
    }
    struct Buffer { const void* address; u64 length; u64 physical; };
    const Buffer buffers[] = {
        {&vcpu, sizeof(vcpu), 0}, {&entry, sizeof(entry), 0},
        {vcpu.NestedState, sizeof(*vcpu.NestedState), 0},
        {NativeEntryControl(vcpu), sizeof(knhv::NativeVmEntryControl), 0},
        {reinterpret_cast<const void*>(OwnerFrame(vcpu)), sizeof(GuestContext), 0},
        {entry.saved_l1, sizeof(GuestContext), 0},
        {vcpu.VmcsVirt, PAGE_SIZE, vcpu.VmcsPhys},
        {vcpu.NativeVmcs02Virt, PAGE_SIZE, vcpu.NativeVmcs02Phys},
        {vcpu.MsrBitmapVirt, PAGE_SIZE, vcpu.MsrBitmapPhys},
        {entry.merged_msr_bitmap, PAGE_SIZE, entry.merged_msr_bitmap_frame},
        {entry.entry_msr_shadow_buffer, knhv::kNativeEntryMsrShadowBytes, entry.entry_msr_shadow_frame}
    };
    for (u32 index = 0; index < RTL_NUMBER_OF(buffers); ++index) {
        const auto& buffer = buffers[index];
        if (!IsRegisteredRange(memory, buffer.address, buffer.length, buffer.physical)) missing |= 1U << index;
    }
    return missing == 0;
}

bool HasCapabilityIdentity(const HostMemory& memory, const VcpuContext& vcpu, u64 generation, u32 cpu) {
    const auto& entry = *vcpu.NativeEntry;
    const auto& sample = vcpu.NestedCapabilitySample;
    const auto& address = vcpu.NestedProbeAddressSample;
    const auto& host = entry.host_capabilities;
    return generation != 0 && sample.generation == generation && sample.logical_index == cpu &&
        knhv::IsVmxCapabilitySampleUsable(&sample) &&
        knhv::IsNativeVmxMsrBankUsable(&entry.vmx_msrs, generation, cpu) &&
        RtlCompareMemory(&entry.vmx_msrs.capabilities, &sample, sizeof(sample)) == sizeof(sample) &&
        host.ready && host.vmx_misc_known && host.generation == generation && host.logical_index == cpu &&
        host.vmx_misc == entry.vmx_msrs.values[0x485U - knhv::kNativeVmxMsrFirst] &&
        address.generation == generation && address.logical_index == cpu &&
        address.nx == knhv::VmxProbeNxState::Supported && address.physical_bits == host.raw_physical_bits &&
        address.physical_bits == memory.physical_bits && host.capabilities.physical_bits >= 32 &&
        host.capabilities.physical_bits <= host.raw_physical_bits;
}

bool HasIdleWindow(const HostWindow& window, const VcpuContext& vcpu, u32 cpu) {
    if (window.cpu != cpu || window.vcpu != &vcpu || ReadState(window.ready) != 1 ||
        ReadState(window.probe_status) != 2 || window.probe_failure != 0 || ReadState(window.busy) != 0) return false;
    for (u32 slot = 0; slot < 2; ++slot) {
        if (window.ptes[slot] == nullptr || InterlockedCompareExchange64(window.ptes[slot], 0, 0) != 0) return false;
    }
    return true;
}

knhv::NativeNestedEngineSource BuildEngineSource(VcpuContext& vcpu, GuestContext& context,
    HostMemory& memory, HostWindow& window, u64 generation, u32 cpu) {
    auto& entry = *vcpu.NativeEntry;
    knhv::NativeNestedEngineSource source{&entry.coordinator, NativeEntryControl(vcpu), &entry.virtual_vmx_msrs,
        reinterpret_cast<u64>(&vcpu), reinterpret_cast<u64>(&context), vcpu.VmcsPhys, vcpu.NativeVmcs02Phys,
        0, generation, cpu, CurrentProcessorIndex(), 0};
    if (ReadState(memory.ready) == 1 && knhv::IsNativeVmcsFrame(memory.root) && vcpu.HostCr3 == memory.root &&
        (__readcr3() & knhv::kNativePagingAddressMask) == memory.root) source.resources |= knhv::kNativeNestedHostMemory;
    if (HasIdleWindow(window, vcpu, cpu)) source.resources |= knhv::kNativeNestedWindowProbed;
    if (ReadState(vcpu.NativeVmcs02Verified) == 1 && ReadState(vcpu.VmcsCurrent) == VmcsCurrentStateActive &&
        knhv_native::ReadNativeRoot01Current(vcpu, source.current_vmcs)) source.resources |= knhv::kNativeNestedVmcsVerified;
    if (HasRegisteredBuffers(memory, vcpu, entry.hardware_prepare.buffers_missing))
        source.resources |= knhv::kNativeNestedBuffersRegistered;
    if (CanReleaseNativeNestedEntry(vcpu) && CanReleaseNativeL2Probe(vcpu) &&
        ReadState(vcpu.NativeL2NmiPending) == 0) source.resources |= knhv::kNativeNestedNmiReusable;
    if (HasCapabilityIdentity(memory, vcpu, generation, cpu)) source.resources |= knhv::kNativeNestedCapabilityIdentity;
    if (knhv::IsNativeVmxMsrBankUsable(&entry.virtual_vmx_msrs, generation, cpu))
        source.resources |= knhv::kNativeNestedProjectionValid;
    if (source.resources == (knhv::kNativeNestedRequiredResources & ~knhv::kNativeNestedRootProfile) &&
        knhv_native::CheckNativeNestedRootProfile(vcpu)) source.resources |= knhv::kNativeNestedRootProfile;
    return source;
}

bool BindHardwareAdmission(EntryState& entry) {
    const auto& sample = entry.virtual_vmx_msrs.capabilities;
    const u64 features = knhv::GetVmxCapabilityFeatureFlags(&sample);
    knhv::NestedLayerOffer offer{};
    offer.size = sizeof(offer);
    offer.version = knhv::kNestedLayerContractVersion;
    offer.flags = knhv::kNestedLayerEngineReady | knhv::kNestedLayerForwardsNested;
    offer.generation = entry.coordinator.epoch;
    offer.exposed_features = offer.forwarded_features = features;
    offer.exposed_ept_vpid_caps = offer.forwarded_ept_vpid_caps = sample.ept_vpid_cap;
    knhv::NestedAdmissionRequest request{};
    request.size = sizeof(request);
    request.version = knhv::kNestedLayerContractVersion;
    request.child_layer = 1;
    request.expected_generation = entry.coordinator.epoch;
    request.required_features = features;
    request.required_ept_vpid_caps = sample.ept_vpid_cap;
    knhv::NestedAdmissionDecision admission{};
    const auto result = knhv::EvaluateNestedAdmission(&offer, &request, &admission);
    entry.hardware_prepare.admission_state = admission.state;
    entry.hardware_prepare.admission_reason = admission.reason;
    entry.hardware_prepare.admission_flags = admission.flags;
    return result == knhv::NestedAdmissionState::Admitted &&
        admission.flags == 0 && knhv::BindNestedAdmission(entry.coordinator.vcpu, &admission);
}

bool IsBindingLive(const VcpuContext& vcpu, u64 generation, u32 cpu) {
    if (vcpu.NativeEntry == nullptr || vcpu.NestedState == nullptr || ReadState(vcpu.NestedStateReady) != 1 ||
        vcpu.NestedCapabilitySample.generation != generation || vcpu.NestedCapabilitySample.logical_index != cpu) return false;
    const auto& entry = *vcpu.NativeEntry;
    const auto& binding = entry.hardware_binding;
    return binding.coordinator == &entry.coordinator && binding.model == vcpu.NestedState && binding.cpu == cpu &&
        binding.vmcs01 == vcpu.VmcsPhys && binding.vmcs02 == vcpu.NativeVmcs02Phys && binding.frame == OwnerFrame(vcpu) &&
        knhv::IsNativeNestedEngineLive(binding, entry.virtual_vmx_msrs, reinterpret_cast<u64>(&vcpu), generation);
}

bool ReportBindingFailure(const VcpuContext& vcpu, u32 cpu, u64 generation) {
    KNHV_PASSIVE_PRINT("[KNHV] nested engine CPU rejected: cpu=%u generation=%llu "
                       "state=%ld nested_ready=%ld vmexits=%ld\n",
        cpu, generation, ReadState(vcpu.State), ReadState(vcpu.NestedStateReady), ReadState(vcpu.VmExitCount));
    if (vcpu.NativeEntry == nullptr) return false;
    const auto& entry = *vcpu.NativeEntry;
    const auto& diagnostic = entry.hardware_prepare;
    const auto* control = NativeEntryControl(vcpu);
    KNHV_PASSIVE_PRINT("[KNHV] nested engine prepare: stage=%u resources=0x%X required=0x%X "
                       "buffers_missing=0x%X bound=%u\n",
        static_cast<u32>(diagnostic.stage), diagnostic.resources, knhv::kNativeNestedRequiredResources,
        diagnostic.buffers_missing, entry.hardware_binding.ready ? 1U : 0U);
    KNHV_PASSIVE_PRINT("[KNHV] nested engine frame: captured=0x%llX expected=0x%llX "
                       "control_phase=%llu action=%llu sequence=%llu\n",
        diagnostic.context, OwnerFrame(vcpu), control != nullptr ? static_cast<u64>(control->phase) : ~u64{0},
        control != nullptr ? static_cast<u64>(control->action) : ~u64{0}, control != nullptr ? control->sequence : 0);
    KNHV_PASSIVE_PRINT("[KNHV] nested engine root: capture=%u status=%u field=0x%X "
                       "admission=%u/%u flags=0x%X\n",
        diagnostic.root_capture_stage, static_cast<u32>(diagnostic.root_status), diagnostic.root_failure_field,
        diagnostic.admission_state, diagnostic.admission_reason, diagnostic.admission_flags);
    KNHV_PASSIVE_PRINT("[KNHV] nested engine banks: raw=%u/%u/0x%X projected=%u/%u/0x%X "
                       "host_ready=%u host_generation=%llu host_cpu=%u\n",
        entry.vmx_msrs.data_ready ? 1U : 0U, static_cast<u32>(entry.vmx_msrs.capture_status), entry.vmx_msrs.present,
        entry.virtual_vmx_msrs.data_ready ? 1U : 0U, static_cast<u32>(entry.virtual_vmx_msrs.capture_status),
        entry.virtual_vmx_msrs.present, entry.host_capabilities.ready ? 1U : 0U,
        entry.host_capabilities.generation, entry.host_capabilities.logical_index);
    constexpr u32 fields[] = {knhv::kVmcsFieldPinControls, knhv::kVmcsFieldPrimaryControls,
        knhv::kVmcsFieldSecondaryControls, knhv::kVmcsFieldEntryControls, knhv::kVmcsFieldExitControls};
    for (const auto field : fields) {
        u64 value = 0;
        const bool captured = entry.source01.Get(field, value);
        KNHV_PASSIVE_PRINT("[KNHV] nested engine source field: field=0x%X captured=%u value=0x%llX\n",
            field, captured ? 1U : 0U, value);
    }
    const knhv::VmxControlCapability* controls[] = {&entry.vmx_msrs.capabilities.pin_controls,
        &entry.vmx_msrs.capabilities.primary_controls, &entry.vmx_msrs.capabilities.secondary_controls,
        &entry.vmx_msrs.capabilities.entry_controls, &entry.vmx_msrs.capabilities.exit_controls};
    for (u32 index = 0; index < RTL_NUMBER_OF(controls); ++index) {
        KNHV_PASSIVE_PRINT("[KNHV] nested engine physical capability: field=0x%X mandatory=0x%llX allowed=0x%llX\n",
            fields[index], controls[index]->mandatory_one, controls[index]->allowed_one);
    }
    const auto* memory = knhv_native::g_native_host_memory;
    const auto* window = memory != nullptr && cpu < memory->cpu_count ? memory->windows[cpu] : nullptr;
    KNHV_PASSIVE_PRINT("[KNHV] nested engine live checks: binding=%u releasable=%u "
                       "window_ready=%ld window_probe=%ld window_busy=%ld\n",
        IsBindingLive(vcpu, generation, cpu) ? 1U : 0U, CanReleaseNativeNestedEntry(vcpu) ? 1U : 0U,
        window != nullptr ? ReadState(window->ready) : -1,
        window != nullptr ? ReadState(window->probe_status) : -1,
        window != nullptr ? ReadState(window->busy) : -1);
    if (g_VcpuData != nullptr && g_VcpuData[0].NativeEntry != nullptr) {
        const auto& first = g_VcpuData[0].NativeEntry->virtual_vmx_msrs;
        KNHV_PASSIVE_PRINT("[KNHV] nested engine uniform profile: equal=%u\n",
            knhv::AreNativeNestedProfilesEqual(first, entry.virtual_vmx_msrs) ? 1U : 0U);
        for (u32 index = 0; index < knhv::kNativeVmxMsrCount; ++index) {
            if (first.values[index] == entry.virtual_vmx_msrs.values[index]) continue;
            KNHV_PASSIVE_PRINT("[KNHV] nested engine profile mismatch: msr=0x%X first=0x%llX actual=0x%llX\n",
                knhv::kNativeVmxMsrFirst + index, first.values[index], entry.virtual_vmx_msrs.values[index]);
            break;
        }
    }
    return false;
}

bool IsCurrentOwner(const VcpuContext& vcpu, u32 cpu) {
    return g_VcpuData != nullptr && cpu < g_ProcessorCount && &g_VcpuData[cpu] == &vcpu && CurrentProcessorIndex() == cpu;
}

bool BuildProjectedHardwareRuntimeProfile(u32 expected, knhv::NestedRuntimeProfile& candidate) {
    knhv::InitializeNestedRuntimeProfile(&candidate);
    const SIZE_T bytes = sizeof(knhv::VmxCapabilitySample) * expected;
    auto* samples = static_cast<knhv::VmxCapabilitySample*>(ExAllocatePool2(
        POOL_FLAG_NON_PAGED, bytes, TAG_HV00));
    if (samples == nullptr) {
        KNHV_PASSIVE_PRINT("[KNHV] nested engine projected samples unavailable: processors=%u bytes=%llu\n",
            expected, static_cast<u64>(bytes));
        return false;
    }
    // the caller checks whole bank equality before summarizing the contract exposed to L1
    for (u32 cpu = 0; cpu < expected; ++cpu)
        samples[cpu] = g_VcpuData[cpu].NativeEntry->virtual_vmx_msrs.capabilities;
    const bool built = knhv::BuildNativeNestedProjectedRuntimeProfile(
        g_NestedCapabilityMatrix, samples, expected, candidate);
    ExFreePoolWithTag(samples, TAG_HV00);
    return built;
}

}  // namespace

void PrepareNativeNestedHardwareAfterFirstExit(VcpuContext& vcpu, GuestContext& context) {
    if constexpr (KNHV_NATIVE_HOST_MEMORY) {
        if (vcpu.NativeEntry == nullptr || vcpu.NativeEntry->hardware_binding.ready) return;
        const u32 cpu = vcpu.NestedCapabilitySample.logical_index;
        if (!CanPrepareNativeStartupOnCpu(vcpu, cpu, vcpu.LastExitReasonRaw)) return;
        auto& diagnostic = vcpu.NativeEntry->hardware_prepare;
        diagnostic.stage = knhv_native::HardwarePrepareStage::FirstExitGate;
        diagnostic.context = reinterpret_cast<u64>(&context);
        if (ReadState(g_HvLifecycle) != kHvLifecycleStarting || vcpu.NestedState == nullptr ||
            context.HaltVm != 0 || context.AbortVm != 0 || reinterpret_cast<u64>(&context) != OwnerFrame(vcpu)) return;
        auto* memory = knhv_native::g_native_host_memory;
        diagnostic.stage = knhv_native::HardwarePrepareStage::OwnerGate;
        if (!IsCurrentOwner(vcpu, cpu) || memory == nullptr || memory->cpu_count != g_ProcessorCount ||
            cpu >= memory->cpu_count || cpu >= knhv_native::kHostCpuCapacity || memory->windows[cpu] == nullptr ||
            ReadState(vcpu.State) != VcpuLaunched || ReadState(vcpu.NestedStateReady) != 1) return;
        const u64 generation = static_cast<u64>(InterlockedCompareExchange64(&g_NestedCapabilityGeneration, 0, 0));
        diagnostic.stage = knhv_native::HardwarePrepareStage::Resources;
        auto source = BuildEngineSource(vcpu, context, *memory, *memory->windows[cpu], generation, cpu);
        diagnostic.resources = source.resources;
        knhv::NativeNestedEngineBinding binding{};
        diagnostic.stage = knhv_native::HardwarePrepareStage::EngineBinding;
        if (!knhv::BindNativeNestedEngine(source, binding)) return;
        diagnostic.stage = knhv_native::HardwarePrepareStage::HardwareAdmission;
        if (!BindHardwareAdmission(*vcpu.NativeEntry)) return;
        binding.ready = false;
        vcpu.NativeEntry->hardware_binding = binding;
        MemoryBarrier();
        vcpu.NativeEntry->hardware_binding.ready = true;
        diagnostic.stage = knhv_native::HardwarePrepareStage::Ready;
    }
}

bool PublishNativeNestedHardwareRuntime() {
    if constexpr (KNHV_NATIVE_HOST_MEMORY) {
        if (ReadState(g_HvLifecycle) != kHvLifecycleStarting) {
            KNHV_PASSIVE_PRINT("[KNHV] nested engine publication rejected: lifecycle=%ld\n", ReadState(g_HvLifecycle));
            return false;
        }
        WithdrawNativeNestedHardwareRuntime();
        const u32 expected = ExpectedLaunchProcessorCount();
        const u64 generation = static_cast<u64>(InterlockedCompareExchange64(&g_NestedCapabilityGeneration, 0, 0));
        const auto* memory = knhv_native::g_native_host_memory;
        if (g_VcpuData == nullptr || expected == 0 || expected != g_ProcessorCount || generation == 0 ||
            expected != KeQueryActiveProcessorCountEx(ALL_PROCESSOR_GROUPS) || memory == nullptr ||
            ReadState(memory->ready) != 1 || memory->cpu_count != expected || expected > knhv_native::kHostCpuCapacity ||
            !knhv::IsVmxCapabilityMatrixValid(&g_NestedCapabilityMatrix) ||
            g_NestedCapabilityMatrix.expected_count != expected || g_NestedCapabilityMatrix.valid_count != expected ||
            g_NestedCapabilityMatrix.generation != generation) {
            KNHV_PASSIVE_PRINT("[KNHV] nested engine global rejected: expected=%u allocated=%u "
                               "generation=%llu memory=%u matrix=%u/%u/%llu\n",
                expected, g_ProcessorCount, generation, memory != nullptr && ReadState(memory->ready) == 1 ? 1U : 0U,
                g_NestedCapabilityMatrix.valid_count, g_NestedCapabilityMatrix.expected_count,
                g_NestedCapabilityMatrix.generation);
            return false;
        }
        for (u32 cpu = 0; cpu < expected; ++cpu) {
            const auto& vcpu = g_VcpuData[cpu];
            if (!ShouldLaunchOnThisProcessor(cpu) || ReadState(vcpu.State) != VcpuLaunched ||
                !IsBindingLive(vcpu, generation, cpu) || memory->windows[cpu] == nullptr ||
                !HasIdleWindow(*memory->windows[cpu], vcpu, cpu) || !CanReleaseNativeNestedEntry(vcpu) ||
                !knhv::AreNativeNestedProfilesEqual(g_VcpuData[0].NativeEntry->virtual_vmx_msrs,
                    vcpu.NativeEntry->virtual_vmx_msrs)) return ReportBindingFailure(vcpu, cpu, generation);
        }
        knhv::NestedRuntimeProfile candidate{};
        if (!BuildProjectedHardwareRuntimeProfile(expected, candidate) ||
            !knhv::IsNestedRuntimeProfileValid(&candidate) ||
            candidate.state != static_cast<u32>(knhv::NestedRuntimeState::ExecutableCandidate) ||
            ReadState(g_HvLifecycle) != kHvLifecycleStarting ||
            expected != KeQueryActiveProcessorCountEx(ALL_PROCESSOR_GROUPS)) {
            KNHV_PASSIVE_PRINT("[KNHV] nested engine profile rejected: state=%u reason=%u lifecycle=%ld\n",
                candidate.state, candidate.reason, ReadState(g_HvLifecycle));
            return false;
        }
        g_NestedRuntimeProfile = candidate;
        MemoryBarrier();
        InterlockedExchange64(&g_native_nested_hardware_generation, static_cast<LONG64>(generation));
        return true;
    } else {
        return false;
    }
}

void WithdrawNativeNestedHardwareRuntime() {
    InterlockedExchange64(&g_native_nested_hardware_generation, 0);
}

u64 NativeNestedHardwareGeneration(const VcpuContext& vcpu, const GuestContext* context) {
    if constexpr (KNHV_NATIVE_HOST_MEMORY) {
        if (ReadState(g_HvLifecycle) != kHvLifecycleRunning) return 0;
        const u64 generation = static_cast<u64>(InterlockedCompareExchange64(&g_native_nested_hardware_generation, 0, 0));
        if (generation == 0 || !IsCurrentOwner(vcpu, vcpu.NestedCapabilitySample.logical_index) ||
            !IsBindingLive(vcpu, generation, vcpu.NestedCapabilitySample.logical_index) ||
            (context != nullptr && vcpu.NativeEntry->hardware_binding.frame != reinterpret_cast<u64>(context))) return 0;
        MemoryBarrier();
        return ReadState(g_HvLifecycle) == kHvLifecycleRunning &&
            InterlockedCompareExchange64(&g_native_nested_hardware_generation, 0, 0) == static_cast<LONG64>(generation)
                ? generation : 0;
    } else {
        return 0;
    }
}

bool HasNativeNestedHardwareGrant(const VcpuContext& vcpu) {
    if constexpr (KNHV_NATIVE_HOST_MEMORY) {
        if (vcpu.NativeEntry == nullptr) return false;
        const auto& entry = *vcpu.NativeEntry;
        const auto& ticket = entry.ticket;
        return knhv::IsNativeNestedPreparedGrant(entry.hardware_binding, entry.virtual_vmx_msrs,
            reinterpret_cast<u64>(&vcpu), entry.hardware_grant_generation, entry.hardware_grant_sequence,
            entry.coordinator, ticket) && IsCurrentOwner(vcpu, ticket.logical_index) &&
            IsBindingLive(vcpu, entry.hardware_grant_generation, ticket.logical_index);
    } else {
        return false;
    }
}
