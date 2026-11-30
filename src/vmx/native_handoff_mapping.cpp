#include "native_host_memory_internal.h"
#include "knhv_native_handoff_mapping.h"
#include "knhv_native_call.h"

#if KNHV_NATIVE_HOST_MEMORY
namespace {
using namespace knhv;
using namespace knhv_native;
struct MappingOps {
    HostMemory& memory;
    HostWindow& window;
    VcpuContext& vcpu;
    const GuestContext& context;
    NativeHandoffMappingInput input;
    bool Identity() const {
        u64 current = 0, cr3 = 0;
        return g_VcpuData != nullptr && CurrentProcessorIndex() == window.cpu && window.cpu < g_ProcessorCount &&
            &g_VcpuData[window.cpu] == &vcpu && window.vcpu == &vcpu && g_native_host_memory == &memory &&
            context.HaltVm == 0 && context.AbortVm == 1 && context.GuestCr0 == input.guest.cr0 &&
            context.GuestCr3 == input.guest.cr3 && context.GuestCr4 == input.guest.cr4 &&
            context.GuestEfer == input.guest.efer && context.GuestPat == input.guest.pat &&
            context.GuestSCet == input.guest.s_cet && InterlockedCompareExchange(&window.busy, 0, 0) == 0 &&
            window.ptes[0] != nullptr && window.ptes[1] != nullptr &&
            InterlockedCompareExchange64(window.ptes[0], 0, 0) == 0 && InterlockedCompareExchange64(window.ptes[1], 0, 0) == 0 &&
            vcpu.LastGuestRip == reinterpret_cast<u64>(HvNativeCallInstruction) &&
            context.GuestRip == reinterpret_cast<u64>(HvNativeCallContinuation) && vcpu.LastExitInstructionLength == 3 &&
            reinterpret_cast<u64>(&context) == vcpu.HostStackTop - VMEXIT_FRAME_SIZE &&
            InterlockedCompareExchange(&vcpu.TeardownRequest, 0, 0) == 1 &&
            InterlockedCompareExchange(&vcpu.State, 0, 0) == VcpuTearingDown &&
            InterlockedCompareExchange(&vcpu.LaunchStage, 0, 0) == LaunchStageTeardown &&
            CheckNativePhysicalContext(window, input.host.cr0) == NativeMemoryStatus::Success &&
            VmxOk(HvVmPtrSt(&current)) && current == vcpu.VmcsPhys && VmReadChecked(GUEST_CR3, &cr3) && cr3 == input.guest.cr3;
    }
    bool ReadTable(bool owned, u64 frame, u32 index, u64& value) const {
        if (index >= 512 || !native_host_paging_detail::ValidFrame(frame, memory.physical_bits)) return false;
        const volatile u64* table = FindOwnedTable(memory, frame);
        if (table != nullptr) { value = table[index]; return true; }
        if (owned) return false;
        const NativePhysicalSpan span{frame + index * sizeof(u64), sizeof(u64), 6};
        const auto read = ReadNativePhysical(window, &span, 1, &value, sizeof(value), context.GuestCr0);
        return read.status == NativeMemoryStatus::Success && read.transferred == sizeof(value);
    }
};

bool CodeRange(const u8* begin, const u8* end, NativeHandoffRange& range) {
    const u64 first = reinterpret_cast<u64>(begin), last = reinterpret_cast<u64>(end);
    if (last <= first) return false;
    range = {first, last - first, kNativeHandoffExecute};
    return true;
}
}  // namespace

knhv::NativeHandoffMappingDisposition ValidateNativeTeardownMappings(VcpuContext& vcpu, const GuestContext& context) {
    using Disposition = knhv::NativeHandoffMappingDisposition;
    const auto preflight = ValidateNativeReturnPreflight(vcpu, context);
    if (preflight != Disposition::Ready) return preflight;
    auto* memory = knhv_native::g_native_host_memory;
    const u32 cpu = CurrentProcessorIndex();
    if (memory == nullptr || memory->ready != 1 || memory->cpu_count > knhv_native::kHostCpuCapacity ||
        cpu >= memory->cpu_count || cpu >= knhv_native::kHostCpuCapacity || memory->windows[cpu] == nullptr ||
        memory->windows[cpu]->ready != 1 || memory->windows[cpu]->probe_status != 2 ||
        vcpu.HostStack == nullptr || vcpu.HostStackTop < VMEXIT_FRAME_SIZE ||
        vcpu.HostGdtLimit > 0xFFFF || vcpu.HostIdtLimit > 0xFFF || vcpu.HostTrLimit > 0xFFFF) return Disposition::Invalid;
    knhv::NativeCallLayout call{};
    if (!knhv::BuildNativeCallLayout(context.GuestRsp, g_LinearAddressBits, call)) return Disposition::Invalid;
    auto& window = *memory->windows[cpu];
    MappingOps ops{*memory, window, vcpu, context, {
        {__readcr0(), __readcr3(), __readcr4(), __readmsr(MSR_IA32_EFER), window.host_pat, window.supports_1gb},
        {context.GuestCr0, context.GuestCr3, context.GuestCr4, context.GuestEfer, context.GuestPat, window.supports_1gb, context.GuestSCet}, memory->physical_bits}};
    if (!ops.Identity()) return Disposition::Invalid;
    knhv::NativeHandoffRange ranges[8]{};
    if (!CodeRange(HvNativeRestoreMappingBegin, HvNativeRestoreMappingEnd, ranges[0]) ||
        !CodeRange(HvNativeCallMappingBegin, HvNativeCallMappingEnd, ranges[1])) return Disposition::Invalid;
    ranges[2] = {reinterpret_cast<u64>(vcpu.HostStack), kVmxHostStackSize, knhv::kNativeHandoffWrite};
    ranges[3] = {call.stack_base, knhv::kNativeCallStackBytes, knhv::kNativeHandoffWrite};
    ranges[4] = {call.caller_return, sizeof(u64), 0};
    ranges[5] = {vcpu.HostGdtBase, static_cast<u64>(vcpu.HostGdtLimit) + 1, 0};
    ranges[6] = {vcpu.HostIdtBase, static_cast<u64>(vcpu.HostIdtLimit) + 1, 0};
    ranges[7] = {vcpu.HostTrBase, static_cast<u64>(vcpu.HostTrLimit) + 1, knhv::kNativeHandoffWrite};
    auto checked = ops.input;
    // the frozen return proof already checked the real supervisor CET stack permissions
    checked.guest.s_cet = 0;
    const auto result = knhv::CheckNativeHandoffMappings(ops, checked, ranges, RTL_NUMBER_OF(ranges));
    const auto disposition = knhv::ClassifyNativeHandoffMapping(result.status);
    if (disposition != Disposition::Ready)
        WriteHvTrace(&vcpu, cpu, HvTraceEventContractFail, static_cast<u64>(result.status), result.range_index, result.linear, result.checked_pages);
    return disposition;
}
#else
knhv::NativeHandoffMappingDisposition ValidateNativeTeardownMappings(VcpuContext& vcpu, const GuestContext& context) {
    UNREFERENCED_PARAMETER(vcpu);
    UNREFERENCED_PARAMETER(context);
    return knhv::NativeHandoffMappingDisposition::Unavailable;
}
#endif
