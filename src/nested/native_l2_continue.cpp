#include "knhv_native_l2_continue.h"

namespace knhv {
namespace {

constexpr u64 kRf = 1ULL << 16;
constexpr u64 kBs = 1ULL << 14;

struct Builder {
    const NativeContinueInput& input;
    NativeContinuePlan& plan;
    u64 flags = 0, blocking = 0, pending = 0, debugctl = 0, cr0 = 0;

    bool Fail(NativeContinueStatus status, u32 field = ~u32{0}) {
        plan.status = status;
        plan.failure_field = field;
        plan.writes.count = 0;
        plan.context.count = 0;
        return false;
    }
    bool Read(const NativeVmcsImage& image, u32 field, u64& value) {
        return image.Get(field, value) || Fail(NativeContinueStatus::ReadFailed, field);
    }
    bool Write(u32 field, u64 value) {
        if (!plan.writes.Put(field, value)) return Fail(NativeContinueStatus::InvalidInput, field);
        return ((field >> 10) & 3U) != 2 || plan.context.Put(field, value) || Fail(NativeContinueStatus::InvalidInput, field);
    }
    bool Event(u32 info) {
        return Write(kVmcsFieldVmentryIntrInfo, info) && Write(kVmcsFieldVmentryExceptionErrorCode, 0) &&
            Write(kVmcsFieldVmentryInstructionLength, 0);
    }
    bool SingleStep() const { return (flags & (1U << 8)) != 0 && (debugctl & (1U << 1)) == 0; }

    bool Snapshot() {
        u64 vectoring = 0, activity = 0, entry = 0, exit = 0;
        if (!Read(input.capture->metadata, kVmcsFieldVmExitIdtVectoringInfo, vectoring) ||
            !Read(input.capture->guest, kVmcsFieldGuestActivityState, activity)) return false;
        const bool step = IsNativeNmiStepSource(input.nmi_step, *input.capture);
        const bool wake = IsNativeNmiWakeSource(input.nmi_step, *input.capture);
        if ((vectoring & (1ULL << 31)) != 0 || (activity != 0 && !(step && activity == 1) && !(wake && activity <= 2)))
            return Fail(NativeContinueStatus::UnsupportedState);
        if (!Read(*input.runtime02, kVmcsFieldEntryControls, entry) ||
            !Read(*input.runtime02, kVmcsFieldExitControls, exit)) return false;
        if ((exit & (1U << 12)) != 0) return Fail(NativeContinueStatus::UnsupportedState, kVmcsFieldGuestPerfGlobalCtrl);
        plan.refresh_perf = (entry & (1U << 13)) != 0;
        u64 efer = 0;
        if (!Read(input.capture->guest, kVmcsFieldGuestEfer, efer) ||
            !Write(kVmcsFieldEntryControls, (entry & ~(1ULL << 9)) | ((efer & (1U << 10)) >> 1))) return false;
        return Read(input.capture->guest, kVmcsFieldGuestRflags, flags) &&
            Read(input.capture->guest, kVmcsFieldGuestInterruptibilityInfo, blocking) &&
            Read(input.capture->guest, kVmcsFieldGuestPendingDebugExceptions, pending) &&
            Read(input.capture->guest, kVmcsFieldGuestDebugctl, debugctl) &&
            Read(input.capture->guest, kVmcsFieldGuestCr0, cr0);
    }

    bool Inject(u32 vector) {
        const u64 entry_pending = (blocking & 3U) != 0 && SingleStep() ? kBs : 0;
        const u32 error = (cr0 & 1U) != 0 ? (1U << 11) : 0;
        return Write(kVmcsFieldGuestPendingDebugExceptions, entry_pending) &&
            Event(0x80000300U | error | vector);
    }

    bool Gp() {
        u64 rip = 0;
        if (!Read(input.capture->guest, kVmcsFieldGuestRip, rip) ||
            !Write(kVmcsFieldGuestRip, rip) || !Write(kVmcsFieldGuestRflags, flags | kRf)) return false;
        if ((input.exception_bitmap & (1U << 13)) != 0) {
            plan.action = NativeContinueAction::ReflectGp;
            if ((blocking & 2U) == 0 && !plan.context.Put(kVmcsFieldGuestPendingDebugExceptions, 0))
                return Fail(NativeContinueStatus::InvalidInput);
            return true;
        }
        return Inject(13);
    }

    bool Retire() {
        u64 rip = 0, length = 0, cs = 0, efer = 0;
        if (!Read(input.capture->guest, kVmcsFieldGuestRip, rip) ||
            !Read(input.capture->metadata, kVmcsFieldVmExitInstructionLength, length) ||
            !Read(input.capture->guest, kVmcsFieldGuestCsArBytes, cs) ||
            !Read(input.capture->guest, kVmcsFieldGuestEfer, efer)) return false;
        if (length == 0 || length > 15) return Fail(NativeContinueStatus::InvalidInput, kVmcsFieldVmExitInstructionLength);
        rip += length;
        if ((efer & (1U << 10)) == 0 || (cs & (1U << 13)) == 0) rip &= 0xFFFFFFFFULL;
        if (SingleStep()) pending |= kBs;
        const u32 mtf = (input.initial02->virtual_primary & (1U << 27)) != 0 ? 0x80000700U : 0;
        return Write(kVmcsFieldGuestRip, rip) && Write(kVmcsFieldGuestRflags, flags & ~kRf) &&
            Write(kVmcsFieldGuestInterruptibilityInfo, blocking & ~3ULL) &&
            Write(kVmcsFieldGuestPendingDebugExceptions, pending) && Event(mtf);
    }

    bool Msr(bool writing) {
        u64 event = 0, ss = 0;
        if (!Read(input.capture->metadata, kVmcsFieldVmExitIntrInfo, event) ||
            !Read(input.capture->guest, kVmcsFieldGuestSsArBytes, ss)) return false;
        if ((event & (1ULL << 31)) != 0) return Fail(NativeContinueStatus::UnsupportedState);
        const u64 value = (input.registers.rax & 0xFFFFFFFFULL) | ((input.registers.rdx & 0xFFFFFFFFULL) << 32);
        const bool cpl = (cr0 & 1U) != 0 && (((ss >> 5) & 3U) != 0 || (flags & (1U << 17)) != 0);
        if (cpl) return Gp();
        const u32 msr = static_cast<u32>(input.registers.rcx);
        if (msr != 0xDA0) {
            const auto query = QueryNativeVmxMsr(input.vmx_msrs, input.msr_generation, input.msr_cpu, msr, writing, 0);
            if (query.disposition == NativeVmxMsrDisposition::GuestGp) return Gp();
            if (query.disposition == NativeVmxMsrDisposition::BackendFailure) return Fail(NativeContinueStatus::BackendFailure);
            if (query.disposition != NativeVmxMsrDisposition::Value) return Fail(NativeContinueStatus::UnsupportedState);
            plan.registers.rax = static_cast<u32>(query.value);
            plan.registers.rdx = static_cast<u32>(query.value >> 32);
            return Retire();
        }
        if (!input.xss_available || (writing && (value & ~input.xss_arch_mask) != 0)) return Gp();
        if ((input.registers.xss & ~input.xss_frame_mask) != 0 ||
            (writing && (value & ~input.xss_frame_mask) != 0)) return Fail(NativeContinueStatus::UnsupportedState);
        if (writing) plan.registers.xss = value;
        else {
            plan.registers.rax = static_cast<u32>(input.registers.xss);
            plan.registers.rdx = static_cast<u32>(input.registers.xss >> 32);
        }
        return Retire();
    }

    bool Execute() {
        const u32 reason = input.capture->raw_reason & 0xFFFFU;
        // the hardware boundary has already updated guest state, including any new shadow
        if (reason == 37) return IsNativeNmiStepSource(input.nmi_step, *input.capture) ?
            Event(0) : Fail(NativeContinueStatus::UnsupportedState);
        if (reason == 52) {
            if (!IsNativeNmiWakeSource(input.nmi_step, *input.capture)) return Fail(NativeContinueStatus::UnsupportedState);
            if (input.nmi_step.state->phase == NativeNmiKickPhase::AckBoundary) return Event(0);
            if (!IsNativeNmiInjectionSource(input.nmi_injection, input.nmi_step, *input.capture))
                return Fail(NativeContinueStatus::UnsupportedState);
            // vNMI0 injection needs explicit real blocking before the event becomes valid
            return Write(kVmcsFieldGuestInterruptibilityInfo, blocking | 8U) &&
                Write(kVmcsFieldVmentryExceptionErrorCode, 0) && Write(kVmcsFieldVmentryInstructionLength, 0) &&
                Write(kVmcsFieldVmentryIntrInfo, 0x80000202U);
        }
        if (reason == 31 || reason == 32) return Msr(reason == 32);
        if (reason == 18) {
            if (!IsNativePrivateStopSource(input.private_stop, *input.capture) ||
                input.registers.rcx != input.private_stop.rcx || input.registers.rdx != input.private_stop.rdx)
                return Fail(NativeContinueStatus::InvalidInput);
            if (!Retire() || !IsNativePrivateStopSource(input.private_stop, *input.capture))
                return Fail(NativeContinueStatus::InvalidInput);
            plan.private_stop = MakeNativePrivateStopStamp(input.private_stop);
            return true;
        }
        u64 event = 0;
        if (reason != 0) return Fail(NativeContinueStatus::UnsupportedState);
        if (!Read(input.capture->metadata, kVmcsFieldVmExitIntrInfo, event)) return false;
        if ((event & 0x800007FFU) != 0x80000308U || (input.exception_bitmap & (1U << 8)) != 0)
            return Fail(NativeContinueStatus::UnsupportedState);
        return Write(kVmcsFieldGuestInterruptibilityInfo, blocking) && Inject(8);
    }
};

}  // namespace

NativeContinueStatus BuildNativeContinuePlan(const NativeContinueInput& input, NativeContinuePlan& plan) {
    plan.writes.count = 0;
    plan.context.count = 0;
    plan.status = NativeContinueStatus::InvalidInput;
    plan.failure_field = ~u32{0};
    plan.action = NativeContinueAction::Resume02;
    plan.refresh_perf = false;
    plan.private_stop = {};
    plan.registers = input.registers;
    if (input.capture == nullptr || input.initial02 == nullptr || input.runtime02 == nullptr ||
        !input.capture->Succeeded() || input.capture->entry_failure || input.capture->guest.count == 0 ||
        input.capture->guest.count > kNativeVmcsImageCapacity) return plan.status;
    plan.context = input.capture->guest;
    Builder builder{input, plan};
    if (builder.Snapshot() && builder.Execute()) plan.status = NativeContinueStatus::Success;
    return plan.status;
}

bool BuildNativeContinueGpExit(const NativeContinuePlan& plan, NativeVmexitCapture& capture) {
    if (!plan.Succeeded() || plan.action != NativeContinueAction::ReflectGp || !capture.Succeeded() ||
        capture.entry_failure || plan.context.count == 0 || plan.context.count > kNativeVmcsImageCapacity) return false;
    u64 cr0 = 0;
    if (!plan.context.Get(kVmcsFieldGuestCr0, cr0)) return false;
    capture.guest = plan.context;
    capture.metadata.count = 0;
    capture.raw_reason = 0;
    const u32 event = 0x8000030DU | ((cr0 & 1U) != 0 ? 1U << 11 : 0);
    return capture.metadata.Put(kVmcsFieldExitReason, 0) && capture.metadata.Put(kVmcsFieldExitQualification, 0) &&
        capture.metadata.Put(kVmcsFieldVmExitIntrInfo, event) && capture.metadata.Put(kVmcsFieldVmExitIntrErrorCode, 0) &&
        capture.metadata.Put(kVmcsFieldVmExitIdtVectoringInfo, 0);
}

}  // namespace knhv
