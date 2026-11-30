#pragma once

#include "knhv_native_call.h"
#include "knhv_native_handoff.h"
#include "knhv_native_vmexit.h"
#include "knhv_native_vm_entry.h"
#include "knhv_nested_entry.h"

namespace knhv {
constexpr u64 kNativePrivateStopMagic = 0x13371337;
constexpr u64 kNativePrivateStopCommand = 0xDEADBEEF;
struct NativePrivateStopView {
    const NativeHandoffState* handoff = nullptr;
    const NativeVmexitCapture* capture = nullptr;
    const NestedEntryCoordinator* coordinator = nullptr;
    const NestedEntryTicket* ticket = nullptr;
    const NativeVmEntryControl* control = nullptr;
    const u64* live_serial = nullptr;
    void* context = nullptr;
    bool (*validate)(const NativePrivateStopView&) = nullptr;
    NativeHandoffBinding stop{};
    u64 vmcs02 = 0, epoch = 0, sequence = 0, serial = 0;
    u64 instruction = 0, continuation = 0, rcx = 0, rdx = 0, r8 = 0, r9 = 0;
    u32 linear_bits = 0;
    bool claimed = false;
};
struct NativePrivateStopStamp {
    u64 owner = 0, frame = 0, vmcs01 = 0, vmcs02 = 0, epoch = 0, sequence = 0;
    u64 attempt = 0, serial = 0, rip = 0, rsp = 0, continuation = 0;
    u32 cpu = 0;
};
enum class NativePrivateStopDisposition { NotPrivate, Authorized, Invalid };

inline bool IsNativePrivateStopSource(const NativePrivateStopView& source, const NativeVmexitCapture& capture) {
    if (!source.claimed || source.handoff == nullptr || source.capture != &capture || source.live_serial == nullptr ||
        source.coordinator == nullptr || source.ticket == nullptr || source.control == nullptr || source.validate == nullptr ||
        source.serial == 0 || *source.live_serial != source.serial || source.epoch == 0 || source.sequence == 0 ||
        source.stop.sequence != 0 || !IsNativeHandoffOwner(*source.handoff, source.stop) ||
        source.handoff->phase != NativeHandoffPhase::Armed || source.handoff->sequence != 0 ||
        source.handoff->completed_attempt != 0 || source.handoff->vmxoff_flags != 0 ||
        source.handoff->raw_cr4 != 0 || source.handoff->mask != 0 || source.handoff->shadow != 0 ||
        source.handoff->target_cr4 != 0 || source.handoff->applied_cr4 != 0 ||
        !IsNativeVmcsFrame(source.vmcs02) || source.vmcs02 == source.stop.vmcs01 ||
        !ValidatePreparedNestedEntry(*source.coordinator, *source.ticket) ||
        source.ticket->epoch != source.epoch || source.ticket->sequence != source.sequence || source.ticket->logical_index != source.stop.cpu ||
        !IsNativeVmEntryControlValid(*source.control, source.stop.owner, source.vmcs02) ||
        source.control->phase != NativeVmEntryPhase::Pending02 || source.control->original_vmcs != source.stop.vmcs01 ||
        source.control->sequence != source.sequence || !capture.Succeeded() || capture.entry_failure ||
        (capture.raw_reason & 0x8000FFFFU) != 18 ||
        !capture.physical_entry_known || (capture.physical_entry_controls & (1U << 9)) == 0 ||
        capture.guest.count == 0 || capture.guest.count > kNativeVmcsImageCapacity ||
        capture.metadata.count == 0 || capture.metadata.count > kNativeVmcsImageCapacity ||
        source.rcx != kNativePrivateStopMagic || source.rdx != kNativePrivateStopCommand || source.r8 != 0 || source.r9 != 0)
        return false;
    u64 reason = 0, rip = 0, rsp = 0, length = 0, cs = 0, access = 0, efer = 0, activity = 0, event = 0, vectoring = 0;
    NativeCallLayout call{};
    if (!capture.metadata.Get(kVmcsFieldExitReason, reason) || reason != capture.raw_reason ||
        !capture.metadata.Get(kVmcsFieldVmExitInstructionLength, length) || length != 3 ||
        !capture.metadata.Get(kVmcsFieldVmExitIntrInfo, event) || event > 0xFFFFFFFFULL || (event & (1U << 31)) != 0 ||
        !capture.metadata.Get(kVmcsFieldVmExitIdtVectoringInfo, vectoring) || vectoring > 0xFFFFFFFFULL || (vectoring & (1U << 31)) != 0 ||
        !capture.guest.Get(kVmcsFieldGuestRip, rip) || !capture.guest.Get(kVmcsFieldGuestRsp, rsp) ||
        !capture.guest.Get(kVmcsFieldGuestCsSelector, cs) || cs > 0xFFFF || cs == 0 || (cs & 3U) != 0 ||
        !capture.guest.Get(kVmcsFieldGuestCsArBytes, access) || access > 0xFFFFFFFFULL ||
        (access & 0x16000U) != 0x2000U || (access & 0xF9U) != 0x99U ||
        !capture.guest.Get(kVmcsFieldGuestEfer, efer) || (efer & (1U << 10)) == 0 ||
        !capture.guest.Get(kVmcsFieldGuestActivityState, activity) || activity != 0 ||
        !BuildNativeCallLayout(rsp, source.linear_bits, call) ||
        !IsNativeCallUpperAddress(rip, source.linear_bits) || !IsNativeCallUpperAddress(source.continuation, source.linear_bits) ||
        !IsNativeCallSource(rip, source.continuation, static_cast<u32>(length), source.instruction, source.continuation)) return false;
    return source.validate(source) && *source.live_serial == source.serial;
}
inline NativePrivateStopDisposition ClassifyNativePrivateStop(const NativePrivateStopView& source,
    const NativeVmexitCapture& capture) {
    u64 rip = 0;
    if ((capture.raw_reason & 0xFFFFU) != 18 || !source.claimed) return NativePrivateStopDisposition::NotPrivate;
    if (!capture.Succeeded() || capture.entry_failure || (capture.raw_reason & 0x80000000U) != 0 ||
        !capture.guest.Get(kVmcsFieldGuestRip, rip)) return NativePrivateStopDisposition::Invalid;
    if (rip != source.instruction) return NativePrivateStopDisposition::NotPrivate;
    return IsNativePrivateStopSource(source, capture) ? NativePrivateStopDisposition::Authorized : NativePrivateStopDisposition::Invalid;
}
inline NativePrivateStopStamp MakeNativePrivateStopStamp(const NativePrivateStopView& source) {
    u64 rip = 0, rsp = 0;
    if (source.capture != nullptr) {
        source.capture->guest.Get(kVmcsFieldGuestRip, rip);
        source.capture->guest.Get(kVmcsFieldGuestRsp, rsp);
    }
    return {source.stop.owner, source.stop.frame, source.stop.vmcs01, source.vmcs02, source.epoch, source.sequence,
        source.stop.attempt, source.serial, rip, rsp, source.continuation, source.stop.cpu};
}
inline bool SameNativePrivateStopStamp(const NativePrivateStopStamp& a, const NativePrivateStopStamp& b) {
    return a.owner == b.owner && a.frame == b.frame && a.vmcs01 == b.vmcs01 && a.vmcs02 == b.vmcs02 &&
        a.epoch == b.epoch && a.sequence == b.sequence && a.attempt == b.attempt && a.serial == b.serial &&
        a.rip == b.rip && a.rsp == b.rsp && a.continuation == b.continuation && a.cpu == b.cpu;
}
}  // namespace knhv
