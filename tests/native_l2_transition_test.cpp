#include "test_support.h"

#include "knhv_native_l2_transition.h"

extern "C" {
volatile unsigned char g_CetVmcsEnabled = 0;
}

namespace knhv_tests {
namespace {

using namespace knhv;

NativeL2Transition ExitObservation() {
    NativeL2Transition result{};
    result.expected_vmcs = result.observed_vmcs = 0xA000;
    result.expected_eptp = result.observed_eptp = 0x1801E;
    result.entry_sequence = 17;
    result.result = NativeL2Return::Exited;
    result.read_mask = kNativeL2ExitReadMask;
    result.raw_exit_reason = 10;
    result.guest_rip = 0x100A;
    result.instruction_length = 2;
    result.observed_tsc = 1000;
    return result;
}

void CheckObservations(TestState& state) {
    const auto valid = ExitObservation();
    Check(state, "physical L2 observations require complete reads and the bound VMCS and EPTP",
          IsNativeL2ExitObservationValid(valid));
    bool missing_rejected = true;
    for (u32 index = 0; index < 10; ++index) {
        auto missing = valid;
        missing.read_mask &= ~(1ULL << index);
        missing_rejected &= !IsNativeL2ExitObservationValid(missing);
    }
    auto foreign = valid;
    ++foreign.observed_vmcs;
    auto wrong_ept = valid;
    ++wrong_ept.observed_eptp;
    auto failed_entry = valid;
    failed_entry.raw_exit_reason |= 1ULL << 31;
    Check(state, "partial, foreign and failed-entry data cannot certify a normal physical exit",
          missing_rejected && !IsNativeL2ExitObservationValid(foreign) &&
              !IsNativeL2ExitObservationValid(wrong_ept) &&
              !IsNativeL2ExitObservationValid(failed_entry));

    auto stale = valid;
    stale.result = NativeL2Return::VmfailInvalid;
    auto nmi = valid;
    nmi.pending_nmi = 1;
    Check(state, "VMfail and pending root NMIs cannot reuse a previous normal exit snapshot",
          !IsNativeL2ExitObservationValid(stale) && !IsNativeL2ExitObservationValid(nmi));
}

void CheckNmiHandoff(TestState& state) {
    auto guest_nmi = ExitObservation();
    guest_nmi.raw_exit_reason = 0;
    guest_nmi.interruption_info = 0x80000202;
    auto root_nmi = ExitObservation();
    root_nmi.result = NativeL2Return::RootNmi;
    root_nmi.read_mask = 0;
    root_nmi.pending_nmi = 1;
    Check(state, "both L2 NMI exits and root NMI aborts retain an event for Windows",
          NativeL2NeedsNmiHandoff(guest_nmi) && NativeL2NeedsNmiHandoff(root_nmi));
    guest_nmi.interruption_info = 0x80000302;
    root_nmi.pending_nmi = 0;
    Check(state, "only a valid NMI event or an actual root NMI latch requests handoff",
          !NativeL2NeedsNmiHandoff(guest_nmi) && !NativeL2NeedsNmiHandoff(root_nmi));
    Check(state, "01 accepts NMI ownership only after successful entry and completed vectoring",
          IsNativeL2NmiHandoffAcknowledged(10, 0) &&
              !IsNativeL2NmiHandoffAcknowledged(0x80000021U, 0) &&
              !IsNativeL2NmiHandoffAcknowledged(10, 0x80000202U));

    auto partial = ExitObservation();
    partial.result = NativeL2Return::ExitReadFailure;
    partial.pending_nmi = 1;
    partial.read_mask = kNativeL2ReadReason | kNativeL2ReadInterruption;
    Check(state, "a latched NMI survives a later failure to read probe data",
          ClassifyNativeL2Event(partial) == NativeL2EventDisposition::Nmi &&
              NativeL2NeedsNmiHandoff(partial));
    partial.pending_nmi = 0;
    partial.read_mask = 0;
    Check(state, "unreadable physical event data is unknown rather than no-event",
          ClassifyNativeL2Event(partial) == NativeL2EventDisposition::Unknown);
}

bool Unwind(CONTEXT& context) {
    DWORD64 image_base = 0;
    const auto function = RtlLookupFunctionEntry(context.Rip, &image_base, nullptr);
    if (function == nullptr) return false;
    PVOID handler_data = nullptr;
    DWORD64 establisher = 0;
    KNONVOLATILE_CONTEXT_POINTERS pointers{};
    (void)RtlVirtualUnwind(UNW_FLAG_NHANDLER, image_base, context.Rip, function,
                           &context, &handler_data, &establisher, &pointers);
    return true;
}

void CheckRealUnwindMetadata(TestState& state) {
    alignas(16) unsigned char stack[0x600]{};
    const auto base = reinterpret_cast<DWORD64>(stack);
    constexpr DWORD64 caller = 0x123456789;
    constexpr DWORD64 saved_r13 = 0x13131313;
    auto& frame = *reinterpret_cast<NativeL2RootFrame*>(stack);
    frame.rbx = 0xB0B0;
    frame.rbp = 0xBEBE;
    frame.r13 = saved_r13;
    *reinterpret_cast<DWORD64*>(stack + 0x180) = 2;
    *reinterpret_cast<DWORD64*>(stack + 0x188) = caller;
    CONTEXT after_flags{};
    after_flags.ContextFlags = CONTEXT_FULL;
    after_flags.Rip = reinterpret_cast<DWORD64>(&HvEnterNativeL2) + 1;
    after_flags.Rsp = base + 0x180;
    after_flags.R13 = saved_r13;
    Check(state, "real unwind metadata accounts for the first saved RFLAGS slot",
          Unwind(after_flags) && after_flags.Rip == caller &&
              after_flags.Rsp == base + 0x190 && after_flags.R13 == saved_r13);

    *reinterpret_cast<DWORD64*>(stack + 0x180) = saved_r13;
    CONTEXT body{};
    body.ContextFlags = CONTEXT_FULL;
    body.Rip = reinterpret_cast<DWORD64>(&HvNativeL2Vmexit);
    body.Rsp = base;
    body.R13 = base + 0x80;
    Check(state, "real body unwind restores the native caller from the independent frame",
          Unwind(body) && body.Rip == caller && body.Rsp == base + 0x190 &&
              body.Rbx == 0xB0B0 && body.Rbp == 0xBEBE && body.R13 == saved_r13);

    const auto* code = reinterpret_cast<const unsigned char*>(&HvNativeL2Epilog);
    const bool legal_epilog = code[0] == 0x49 && code[1] == 0x8D && code[2] == 0xA5 &&
        code[3] == 0 && code[4] == 1 && code[5] == 0 && code[6] == 0 &&
        code[7] == 0x41 && code[8] == 0x5D && code[9] == 0xC3;
    bool unwound_epilog = false;
    if (legal_epilog) {
        CONTEXT epilog{};
        epilog.ContextFlags = CONTEXT_FULL;
        epilog.Rip = reinterpret_cast<DWORD64>(&HvNativeL2Epilog) + 7;
        epilog.Rsp = base + 0x180;
        epilog.R13 = base + 0x80;
        unwound_epilog = Unwind(epilog) && epilog.Rip == caller &&
            epilog.Rsp == base + 0x190 && epilog.R13 == saved_r13;
    }
    Check(state, "real epilog unwind preserves the caller after stack deallocation",
          legal_epilog && unwound_epilog);
}

}  // namespace

void RunNativeL2TransitionContract(TestState& state) {
    CheckObservations(state);
    CheckNmiHandoff(state);
    CheckRealUnwindMetadata(state);
}

}  // namespace knhv_tests
