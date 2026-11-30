#include "nested_vmx_internal.h"
#include "knhv_native_msr_fault.h"

namespace {

void Halt(VcpuContext* vcpu, GuestContext* context) {
    if (context != nullptr) { context->AbortVm = 0; context->HaltVm = 1; }
    if (vcpu != nullptr && vcpu->NativeEntry != nullptr) vcpu->NativeEntry->coordinator.quarantined = true;
}

struct FaultOps {
    VcpuContext& vcpu;
    GuestContext& context;
    bool ReadCurrent(u64& frame) {
        return HasNativeVmxMsrData(vcpu) && knhv_native::ReadNativeRoot01Current(vcpu, frame);
    }
    bool ReadField(u32 field, u64& value) { return VmReadChecked(field, &value); }
    bool WriteField(u32 field, u64 value) { return VmWriteChecked(field, value); }
    bool CommitContext(const knhv::NativeMsrFaultPlan& plan) { context.Rflags = plan.rflags; return true; }
};

bool InjectGp(VcpuContext& vcpu, GuestContext& context) {
    FaultOps ops{vcpu, context};
    knhv::NativeMsrFaultInput input{context.Rflags, 0, context.GuestDebugctl, context.GuestCr0,
        static_cast<u32>(vcpu.LastVmEntryIntrInfo), static_cast<u32>(vcpu.LastVmExitIntrInfo),
        static_cast<u32>(vcpu.LastIdtVectoringInfo), InterlockedCompareExchange(&vcpu.LastEventSnapshotValid, 0, 0) != 0};
    knhv::NativeMsrFaultPlan plan{};
    u64 current = 0;
    return ops.ReadCurrent(current) && current == vcpu.VmcsPhys &&
        ops.ReadField(knhv::kVmcsFieldGuestInterruptibilityInfo, input.blocking) &&
        knhv::BuildNativeMsrFault(input, plan) && knhv::CommitNativeMsrFault(ops, vcpu.VmcsPhys, plan);
}

}  // namespace

const knhv::NativeVmxMsrBank* knhv_native::NativeVirtualVmxMsrData(const VcpuContext& vcpu) {
    if (vcpu.NativeEntry == nullptr) return nullptr;
    return knhv::SelectNativeNestedVmxMsrs(vcpu.NativeEntry->vmx_msrs, vcpu.NativeEntry->virtual_vmx_msrs,
        vcpu.NestedCapabilitySample.generation, vcpu.NestedCapabilitySample.logical_index,
        vcpu.NativeEntry->hardware_binding.ready);
}

bool HasNativeVmxMsrData(const VcpuContext& vcpu) {
    return vcpu.NativeEntry != nullptr && knhv::IsNativeVmxMsrBankUsable(&vcpu.NativeEntry->vmx_msrs,
        vcpu.NestedCapabilitySample.generation, vcpu.NestedCapabilitySample.logical_index);
}

bool ConfigureNativeVmxMsrBitmap(VcpuContext& vcpu) {
    if (!HasNativeVmxMsrData(vcpu) || vcpu.MsrBitmapVirt == nullptr) return false;
    if (!SetMsrBitmapIntercept(vcpu.MsrBitmapVirt, knhv::kNativeFeatureControlMsr, true, true)) return false;
    for (u32 msr = knhv::kNativeVmxMsrFirst; msr <= knhv::kNativeVmxMsrLast; ++msr)
        if (!SetMsrBitmapIntercept(vcpu.MsrBitmapVirt, msr, true, true)) return false;
    return true;
}

bool HandleNativeVmxMsr(VcpuContext* vcpu, GuestContext* context, u32 length, bool writing) {
    if (vcpu == nullptr || context == nullptr || vcpu->NativeEntry == nullptr) {
        Halt(vcpu, context);
        return false;
    }
    FaultOps ops{*vcpu, *context};
    u64 current = 0, ss = 0;
    if (!ops.ReadCurrent(current) || current != vcpu->VmcsPhys || !ops.ReadField(knhv::kVmcsFieldGuestSsArBytes, ss)) {
        Halt(vcpu, context);
        return false;
    }
    const u32 cpl = (context->GuestCr0 & 1U) == 0 ? 0 :
        (context->Rflags & (1U << 17)) != 0 ? 3 : static_cast<u32>((ss >> 5) & 3U);
    const auto query = knhv::QueryNativeVmxMsr(knhv_native::NativeVirtualVmxMsrData(*vcpu),
        vcpu->NestedCapabilitySample.generation, vcpu->NestedCapabilitySample.logical_index,
        static_cast<u32>(context->Rcx), writing, cpl);
    if (query.disposition == knhv::NativeVmxMsrDisposition::GuestGp) {
        if (!InjectGp(*vcpu, *context)) Halt(vcpu, context);
        return false;
    }
    if (query.disposition != knhv::NativeVmxMsrDisposition::Value ||
        !knhv_native::CompleteNativeMsrInstruction(*vcpu, *context, length)) {
        Halt(vcpu, context);
        return false;
    }
    context->Rax = static_cast<u32>(query.value);
    context->Rdx = static_cast<u32>(query.value >> 32);
    return true;
}
