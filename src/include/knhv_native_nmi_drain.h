#pragma once

#include "knhv_native_nmi_window.h"

namespace knhv {

inline bool NeedsNativeNmiDrain(const NativeRootNmiControl& capture,
    const NativeNmiDelivery& delivery, const NativeNmiBinding& binding) {
    using Phase = NativeNmiDeliveryPhase;
    using namespace native_nmi_detail;
    if (!IsNativeRootNmiControlValid(capture, binding.owner, binding.idt_base, binding.cpu) ||
        !Owner(delivery, binding) || !IsNativeNmiWindowReady(delivery)) return false;
    const auto ticket = Freeze(delivery);
    const u64 pending = capture.pending;
    if (pending > 1 || ticket.event_id > ticket.attempts ||
        (ticket.event_id == 0) != (ticket.attempts == 0)) return false;
    const bool active = ticket.phase == Phase::Armed || ticket.phase == Phase::Retry;
    if (active) {
        if (ticket.event_id == 0 || ticket.armed_attempt == 0 ||
            ticket.armed_attempt != ticket.attempts || ticket.sequence != binding.sequence) return false;
    } else if (ticket.phase != Phase::Idle || ticket.armed_attempt != 0) return false;
    if ((pending != 0 || ticket.phase == Phase::Retry) && ticket.attempts == ~u64{0}) return false;
    if (pending != 0 && ticket.event_id == ~u64{0}) return false;
    // this only authorizes a local exit; the strict release query must still pass afterwards
    return (active || pending != 0 || ticket.window_armed != 0) &&
        Match(delivery, ticket) && capture.pending == pending;
}

}  // namespace knhv
