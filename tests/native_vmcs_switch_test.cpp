#include "test_support.h"

#include <array>

#include "knhv_native_vmcs_switch.h"

namespace knhv_tests {
namespace {

using knhv::NativeVmcsSwitchStep;
using knhv::RunNativeVmcsSwitch;
using knhv::u64;

constexpr u64 kOriginal = 0x3000;
constexpr u64 kProbe = 0xA000;
constexpr u64 kForeign = 0xB000;
constexpr u64 kNoCurrent = ~u64{0};

enum class Call { ReadCurrent, ClearProbe, LoadProbe, WriteLink, ReadLink, LoadOriginal, Foreign };

struct SwitchOps {
    std::array<Call, 9> calls{};
    std::size_t count = 0;
    std::size_t fail_at = 0;
    std::size_t wrong_current_at = 0;
    u64 current = kOriginal;
    u64 link = 0;
    bool probe_active = false;
    bool corrupt_link = false;
    bool change_current_on_failed_restore = false;

    bool CallSucceeds(Call call) {
        if (count < calls.size()) calls[count] = call;
        ++count;
        return fail_at != count;
    }

    bool ReadCurrent(u64& value) {
        if (!CallSucceeds(Call::ReadCurrent)) return false;
        value = wrong_current_at == count ? kForeign : current;
        return true;
    }

    bool Clear(u64 physical) {
        const auto call = physical == kProbe ? Call::ClearProbe : Call::Foreign;
        if (!CallSucceeds(call) || physical != kProbe) return false;
        if (current == physical) current = kNoCurrent;
        probe_active = false;
        return true;
    }

    bool Load(u64 physical) {
        const auto call = physical == kOriginal ? Call::LoadOriginal :
                          physical == kProbe ? Call::LoadProbe : Call::Foreign;
        if (!CallSucceeds(call)) {
            if (physical == kOriginal && change_current_on_failed_restore) current = kOriginal;
            return false;
        }
        if (call == Call::Foreign) return false;
        current = physical;
        if (physical == kProbe) probe_active = true;
        return true;
    }

    bool WriteLink(u64 value) {
        if (!CallSucceeds(Call::WriteLink) || current != kProbe) return false;
        link = value;
        return true;
    }

    bool ReadLink(u64& value) {
        if (!CallSucceeds(Call::ReadLink) || current != kProbe) return false;
        value = corrupt_link ? 0 : link;
        return true;
    }

    bool Restored() const {
        return current == kOriginal && !probe_active && count <= calls.size() && count >= 3 &&
               calls[count - 3] == Call::ClearProbe && calls[count - 2] == Call::LoadOriginal &&
               calls[count - 1] == Call::ReadCurrent;
    }
};

void CheckRoundTrip(TestState& state) {
    SwitchOps ops;
    const auto result = RunNativeVmcsSwitch(ops, kOriginal, kProbe);
    constexpr std::array expected{
        Call::ReadCurrent, Call::ClearProbe, Call::LoadProbe, Call::ReadCurrent,
        Call::WriteLink, Call::ReadLink, Call::ClearProbe, Call::LoadOriginal, Call::ReadCurrent};
    Check(state, "native VMCS selection confirms both owned pages and disables the link",
          result.Succeeded() && result.original_current && result.probe_released &&
              ops.Restored() && ops.count == expected.size() && ops.calls == expected &&
              ops.link == ~u64{0});
}

void CheckRejectedPages(TestState& state) {
    SwitchOps ops;
    const auto rejects_shape = [&](u64 original, u64 probe) {
        const auto result = RunNativeVmcsSwitch(ops, original, probe);
        return result.failure == NativeVmcsSwitchStep::ValidatePages && !result.Succeeded() &&
               !result.probe_released;
    };
    Check(state, "native VMCS selection rejects zero, misaligned and duplicate pages before using them",
          rejects_shape(0, kProbe) && rejects_shape(kOriginal, 0) &&
              rejects_shape(kOriginal + 1, kProbe) && rejects_shape(kOriginal, kProbe + 1) &&
              rejects_shape(kOriginal, kOriginal) && ops.count == 0);

    ops.current = kForeign;
    const auto foreign = RunNativeVmcsSwitch(ops, kOriginal, kProbe);
    Check(state, "native VMCS selection refuses an unexpected current VMCS without changing it",
          foreign.failure == NativeVmcsSwitchStep::VerifyOriginal && !foreign.original_current &&
              !foreign.probe_released && ops.count == 1 && ops.current == kForeign);

    SwitchOps probe_current;
    probe_current.current = kProbe;
    probe_current.probe_active = true;
    const auto already_selected = RunNativeVmcsSwitch(probe_current, kOriginal, kProbe);
    Check(state, "native VMCS selection preserves a probe already current on entry",
          already_selected.failure == NativeVmcsSwitchStep::VerifyOriginal &&
              !already_selected.original_current && !already_selected.probe_released &&
              probe_current.count == 1 && probe_current.probe_active);

    SwitchOps unreadable;
    unreadable.fail_at = 1;
    const auto read_failed = RunNativeVmcsSwitch(unreadable, kOriginal, kProbe);
    Check(state, "native VMCS selection stops when the original current pointer is unreadable",
          read_failed.failure == NativeVmcsSwitchStep::ReadOriginal &&
              !read_failed.original_current && !read_failed.probe_released && unreadable.count == 1);
}

void CheckProbeFailures(TestState& state) {
    constexpr std::array steps{
        NativeVmcsSwitchStep::ClearProbe, NativeVmcsSwitchStep::LoadProbe,
        NativeVmcsSwitchStep::ReadProbe, NativeVmcsSwitchStep::WriteLink, NativeVmcsSwitchStep::ReadLink};
    bool all_restored = true;
    for (std::size_t index = 0; index < steps.size(); ++index) {
        SwitchOps ops;
        ops.fail_at = index + 2;
        const auto result = RunNativeVmcsSwitch(ops, kOriginal, kProbe);
        all_restored &= result.failure == steps[index] &&
            result.recovery_failure == NativeVmcsSwitchStep::None && result.original_current &&
            result.probe_released && ops.Restored() && !result.Succeeded();
    }
    Check(state, "native VMCS selection restores the original after each probe operation fails", all_restored);

    SwitchOps foreign;
    foreign.wrong_current_at = 4;
    const auto foreign_probe = RunNativeVmcsSwitch(foreign, kOriginal, kProbe);
    Check(state, "a mismatched probe pointer prevents any field write and clears only the owned page",
          foreign_probe.failure == NativeVmcsSwitchStep::VerifyProbe && foreign_probe.original_current &&
              foreign_probe.probe_released && foreign.Restored() && foreign.count == 7 && foreign.link == 0);

    SwitchOps corrupt;
    corrupt.corrupt_link = true;
    const auto corrupt_link = RunNativeVmcsSwitch(corrupt, kOriginal, kProbe);
    Check(state, "native VMCS selection detects an incorrect link readback and restores the original",
          corrupt_link.failure == NativeVmcsSwitchStep::VerifyLink && corrupt_link.original_current &&
              corrupt_link.probe_released && corrupt.Restored());
}

void CheckRecoveryFailures(TestState& state) {
    SwitchOps uncleared;
    uncleared.fail_at = 7;
    const auto clear_failed = RunNativeVmcsSwitch(uncleared, kOriginal, kProbe);
    Check(state, "native VMCS recovery confirms the original and retains a probe that failed to clear",
          clear_failed.recovery_failure == NativeVmcsSwitchStep::ClearProbeAfterUse &&
              clear_failed.original_current && !clear_failed.probe_released &&
              uncleared.count == 9 && uncleared.current == kOriginal && uncleared.probe_active);

    SwitchOps unrestored;
    unrestored.fail_at = 8;
    const auto restore_failed = RunNativeVmcsSwitch(unrestored, kOriginal, kProbe);
    Check(state, "native VMCS recovery treats an unconfirmed original as uncertain after load failure",
          restore_failed.recovery_failure == NativeVmcsSwitchStep::RestoreOriginal &&
              !restore_failed.original_current && restore_failed.probe_released &&
              unrestored.count == 9 && unrestored.current == kNoCurrent);

    SwitchOps verified;
    verified.fail_at = 8;
    verified.change_current_on_failed_restore = true;
    const auto restored = RunNativeVmcsSwitch(verified, kOriginal, kProbe);
    Check(state, "native VMCS recovery reads back the original even when the restore reports failure",
          restored.recovery_failure == NativeVmcsSwitchStep::RestoreOriginal &&
              restored.original_current && restored.probe_released && verified.Restored());

    SwitchOps unreadable;
    unreadable.fail_at = 9;
    const auto read_failed = RunNativeVmcsSwitch(unreadable, kOriginal, kProbe);
    Check(state, "native VMCS recovery requires an original pointer readback even after load success",
          read_failed.recovery_failure == NativeVmcsSwitchStep::ReadRestored &&
              !read_failed.original_current && read_failed.probe_released && unreadable.Restored());

    SwitchOps mismatched;
    mismatched.wrong_current_at = 9;
    const auto mismatch = RunNativeVmcsSwitch(mismatched, kOriginal, kProbe);
    Check(state, "native VMCS recovery rejects an unexpected pointer after restoration",
          mismatch.recovery_failure == NativeVmcsSwitchStep::VerifyRestored &&
              !mismatch.original_current && mismatch.probe_released && mismatched.Restored());
}

}  // namespace

void RunNativeVmcsSwitchContract(TestState& state) {
    CheckRoundTrip(state);
    CheckRejectedPages(state);
    CheckProbeFailures(state);
    CheckRecoveryFailures(state);
}

}  // namespace knhv_tests
