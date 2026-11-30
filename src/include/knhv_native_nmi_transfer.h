#pragma once

#include "knhv_native_nmi_injection.h"

namespace knhv {
inline bool IsNativeNmiTransferSource(const NativeNmiInjectionView& view, const NativeVmexitCapture& physical,
    const NativeNmiTransferPolicy& policy) {
    if (view.state == nullptr) return false;
    const auto& state = *view.state;
    return native_nmi_injection_detail::Bound(state, view.binding) &&
        (state.phase == NativeNmiInjectionPhase::TransferPending || state.phase == NativeNmiInjectionPhase::Transferred) &&
        state.origin_capture != 0 && view.serial > state.origin_capture && view.serial == state.last_capture &&
        IsNativeNmiVectoringCapture(physical, policy);
}

template <typename Ops>
bool MarkNativeNmiInjectionTransferred(Ops& ops, NativeNmiInjection& state, const NativeNmiKickBinding& binding,
    const NativeVmexitCapture& physical, u64 serial, const NativeNmiTransferPolicy& policy) {
    using namespace native_nmi_injection_detail;
    const auto frozen = state;
    const NativeNmiInjectionView view{&state, binding, serial};
    u64 current = 0;
    if (state.phase != NativeNmiInjectionPhase::TransferPending || !IsNativeNmiTransferSource(view, physical, policy) ||
        !ops.TransferReflectionComplete(binding.sequence, serial) || !ops.ReadCurrent(current) || current != binding.vmcs01 ||
        !ops.TransferReflectionComplete(binding.sequence, serial) || !Same(state, frozen) ||
        !IsNativeNmiTransferSource(view, physical, policy)) { Fail(state); return false; }
    state.phase = NativeNmiInjectionPhase::Transferred;
    return true;
}

template <typename Ops>
NativeNmiInjectionResult ConfirmNativeNmiTransferHostEntry(Ops& ops, NativeNmiInjection& state,
    const NativeNmiKickBinding& binding, const NativeVmexitCapture& physical, u64 serial, const NativeNmiTransferPolicy& policy) {
    using namespace native_nmi_injection_detail;
    const auto frozen = state;
    const NativeNmiInjectionView view{&state, binding, serial};
    const auto stable = [&]() {
        return ops.TransferReflectionComplete(binding.sequence, serial) && Same(state, frozen) &&
            IsNativeNmiTransferSource(view, physical, policy);
    };
    u64 current = 0, reason = 0, vectoring = 0, event = 0;
    if (state.phase != NativeNmiInjectionPhase::Transferred || !IsNativeNmiTransferSource(view, physical, policy) ||
        !stable() || !ops.ReadCurrent(current) || current != binding.vmcs01 ||
        !ops.Read(kVmcsFieldExitReason, reason) || reason > 0xFFFFFFFFULL) return Fail(state);
    if ((reason & (1U << 31)) != 0) {
        if (!ops.ReadCurrent(current) || current != binding.vmcs01 || !stable()) return Fail(state);
        return NativeNmiInjectionResult::Incomplete;
    }
    const u32 basic = static_cast<u32>(reason & 0xFFFFU);
    if (basic == 2 || basic == 33 || basic == 34 || basic == 41 ||
        !ops.Read(kVmcsFieldVmExitIdtVectoringInfo, vectoring) || vectoring > 0xFFFFFFFFULL || (vectoring & (1U << 31)) != 0 ||
        !ops.Read(kVmcsFieldVmExitIntrInfo, event) || event > 0xFFFFFFFFULL ||
        (basic == 0 && ((event & (1U << 31)) == 0 || (event & 0x800007FFU) == 0x80000308U)) ||
        !ops.ReadCurrent(current) || current != binding.vmcs01 || !stable()) return Fail(state);
    // this confirms transfer to L1, not completion of the interrupted L2 delivery
    state.origin_capture = 0;
    state.phase = NativeNmiInjectionPhase::Idle;
    return NativeNmiInjectionResult::Transferred;
}
}  // namespace knhv
