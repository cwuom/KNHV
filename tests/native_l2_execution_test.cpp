#include "test_support.h"

#include "knhv_native_l2_execution.h"
#include "vmx_probe_backing_fixture.h"

#include <cstring>
#include <memory>

namespace knhv_tests {
namespace {

using namespace knhv;
constexpr VmxProbeEptIdentity kIdentity{{123, 5, 0}, 91, 2};
constexpr VmxProbeRoundRequest kRequest{kIdentity, 17, 0xA123B456U, 100, 10000, 91};
constexpr VmxProbeHardwareBinding kBinding{kIdentity, 17, kProbeVmcsFrame, kProbeBackingEptPointer};
constexpr u64 kOriginal = 0x3000;

struct ExecutionFixture {
    VmxProbePayloadPage code{};
    VmxProbePayloadPage result{};
    std::unique_ptr<ProbeBackingFixture> backing;
    VmxProbeRoundTrip trip;
    NativeL2Transition transition{};
    u64 current = kOriginal;
    u64 clock = 100;
    u32 clears = 0;
    u32 restores = 0;
    u32 invalidations = 0;
    u32 initial_invalidations = 0;
    u32 entries = 0;
    u32 stale_result_markers[2]{};
    bool configured = false;
    bool stale_ept_mapping = false;
    bool fail_configuration = false;
    bool fail_entry = false;
    bool fail_clear = false;
    bool fail_restore = false;
    bool fail_initial_invalidation = false;
    bool fail_recovery_invalidation = false;
    bool fail_references = false;
    bool bad_marker = false;
    bool nmi = false;
    bool unknown_event = false;

    ExecutionFixture() {
        (void)PrepareVmxProbePayload(kRequest.ticket, code, result);
        backing = std::make_unique<ProbeBackingFixture>(kIdentity, code, result);
    }

    bool ReadCurrent(u64& frame) { frame = current; return true; }
    bool Clear(u64 frame) {
        if (frame != kProbeVmcsFrame) return false;
        if (++clears == 2 && fail_clear) return false;
        if (clears == 1) backing->vmcs_page.data[0] = 0xA5;
        if (current == frame) current = ~u64{0};
        return true;
    }
    bool Load(u64 frame) {
        if (frame == kOriginal && ++restores != 0 && fail_restore) return false;
        current = frame;
        return true;
    }
    bool Configure(const VmxProbeHardwareBinding& binding) {
        configured = !fail_configuration && current == binding.vmcs_frame;
        return configured;
    }
    bool ProgramEntry(const VmxProbeRoundDecision& permit) {
        return permit.timer.initial_count >= 2 &&
            (permit.action == VmxProbeRoundAction::Launch || permit.action == VmxProbeRoundAction::Resume);
    }
    u64 ReadPhysicalTsc() { return ++clock; }
    bool Invalidate(u64 eptp) {
        ++invalidations;
        const bool initial = current == kProbeVmcsFrame && entries == 0;
        if (initial) ++initial_invalidations;
        if (eptp != kBinding.ept_pointer ||
            (initial ? fail_initial_invalidation : fail_recovery_invalidation)) return false;
        if (initial && configured) stale_ept_mapping = false;
        return true;
    }
    bool ReferencesDrained() const { return !fail_references; }

    NativeL2Return Enter(NativeL2Transition& output, VmxProbeRoundEntry entry) {
        ++entries;
        if (fail_entry) {
            output.result = NativeL2Return::VmfailInvalid;
            output.vmx_flags = 1;
            return output.result;
        }
        if (unknown_event) {
            output.result = NativeL2Return::ExitReadFailure;
            return output.result;
        }
        output.read_mask = kNativeL2ExitReadMask;
        output.observed_vmcs = current;
        output.observed_eptp = kBinding.ept_pointer;
        output.raw_exit_reason = nmi ? 0 : 10;
        output.interruption_info = nmi ? 0x80000202 : 0;
        output.pending_nmi = nmi ? 1 : 0;
        output.guest_rip = entry == VmxProbeRoundEntry::Launch ? 0x100A : 0x1016;
        output.instruction_length = 2;
        output.observed_tsc = clock += 10;
        output.result = NativeL2Return::Exited;
        if (!nmi) {
            const u32 slots[] = {bad_marker ? 0U : kRequest.ticket,
                                entry == VmxProbeRoundEntry::Launch ? 0U : ~kRequest.ticket};
            if (stale_ept_mapping) {
                std::memcpy(stale_result_markers, slots, sizeof(slots));
            } else {
                std::memcpy(result, slots, sizeof(slots));
            }
        }
        return output.result;
    }

    NativeL2ExecutionResult Run() {
        const auto view = backing->View();
        const NativeL2ExecutionInput input{kRequest, kBinding, kOriginal, code, result, view, transition};
        return RunNativeL2Execution(*this, trip, input);
    }
};

void CheckRoundTrip(TestState& state) {
    ExecutionFixture fixture;
    const auto result = fixture.Run();
    Check(state, "the hardware owner runs launch and resume before acknowledging actual recovery",
          result.passed && result.safe_to_release && !result.fatal_required &&
              result.exit_count == 2 && fixture.entries == 2 && fixture.current == kOriginal &&
              fixture.clears == 2 && fixture.invalidations == 2 &&
              result.original_current && result.probe_released && result.ept_invalidated);
}

void CheckInitialInvalidation(TestState& state) {
    ExecutionFixture reused_root;
    reused_root.stale_ept_mapping = true;
    const auto completed = reused_root.Run();
    Check(state, "a reused EPT root cannot direct payload writes to a previously cached page",
          completed.passed && completed.safe_to_release && reused_root.entries == 2 &&
              reused_root.initial_invalidations == 1 && reused_root.invalidations == 2 &&
              reused_root.stale_result_markers[0] == 0 && reused_root.stale_result_markers[1] == 0);

    ExecutionFixture rejected;
    rejected.fail_initial_invalidation = true;
    const auto stopped = rejected.Run();
    Check(state, "a failed initial EPT invalidation prevents entry and still performs recovery invalidation",
          !stopped.passed && stopped.safe_to_release && !stopped.fatal_required &&
              rejected.configured && rejected.entries == 0 && rejected.initial_invalidations == 1 &&
              rejected.invalidations == 2 && rejected.current == kOriginal &&
              stopped.probe_released && stopped.ept_invalidated);
}

void CheckStoppedEntries(TestState& state) {
    ExecutionFixture configuration;
    configuration.fail_configuration = true;
    const auto setup = configuration.Run();
    Check(state, "failed VMCS programming performs recovery without any entry",
          !setup.passed && setup.safe_to_release && configuration.entries == 0 &&
              configuration.current == kOriginal && configuration.invalidations == 1);
    ExecutionFixture entry;
    entry.fail_entry = true;
    const auto failed = entry.Run();
    Check(state, "physical VMfail cannot be counted as a hardware L2 exit",
          !failed.passed && failed.safe_to_release && failed.exit_count == 0 &&
              entry.entries == 1 && entry.current == kOriginal);
    ExecutionFixture marker;
    marker.bad_marker = true;
    const auto corrupted = marker.Run();
    Check(state, "an invalid marker prevents the second physical entry",
          !corrupted.passed && corrupted.safe_to_release && marker.entries == 1 &&
              marker.current == kOriginal);
}

void CheckRecoveryGates(TestState& state) {
    bool retained = true;
    for (u32 mode = 0; mode < 4; ++mode) {
        ExecutionFixture fixture;
        fixture.fail_clear = mode == 0;
        fixture.fail_restore = mode == 1;
        fixture.fail_recovery_invalidation = mode == 2;
        fixture.fail_references = mode == 3;
        const auto result = fixture.Run();
        retained &= !result.passed && !result.safe_to_release && result.recovery_failed &&
            result.fatal_required && fixture.restores == 1 && fixture.invalidations == 2;
    }
    Check(state, "every unconfirmed hardware recovery retains pages and attempts the remaining steps", retained);
}

void CheckEventOwnership(TestState& state) {
    ExecutionFixture nmi;
    nmi.nmi = true;
    const auto event = nmi.Run();
    Check(state, "a physical NMI ends the probe and survives until VMCS01 can accept it",
          !event.passed && event.safe_to_release && event.needs_nmi_handoff &&
              !event.fatal_required && nmi.entries == 1 && nmi.current == kOriginal);
    ExecutionFixture unknown;
    unknown.unknown_event = true;
    const auto unsafe = unknown.Run();
    Check(state, "unknown physical event ownership cannot produce a normal release",
          !unsafe.passed && !unsafe.safe_to_release && unsafe.fatal_required && unknown.entries == 1);
    ExecutionFixture foreign;
    foreign.current = kProbeVmcsFrame;
    const auto rejected = foreign.Run();
    Check(state, "foreign VMCS ownership is rejected before touching probe hardware",
          !rejected.passed && !rejected.safe_to_release && rejected.fatal_required &&
              foreign.clears == 0 && foreign.entries == 0);
}

}  // namespace

void RunNativeL2ExecutionContract(TestState& state) {
    CheckRoundTrip(state);
    CheckInitialInvalidation(state);
    CheckStoppedEntries(state);
    CheckRecoveryGates(state);
    CheckEventOwnership(state);
}

}  // namespace knhv_tests
