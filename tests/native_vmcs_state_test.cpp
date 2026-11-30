#include "test_support.h"

#include "knhv_native_vmcs_state.h"

#include <array>
#include <map>

namespace knhv_tests {
namespace {

using namespace knhv;
using Step = NativeVmcsSwitchStep;
constexpr u64 kSource = 0x3000;
constexpr u64 kProbe = 0xA000;
constexpr u64 kForeign = 0xB000;

struct StateOps {
    std::map<u32, u64> source;
    std::map<u32, u64> probe;
    u64 current = kSource;
    u32 reads = 0;
    u32 writes = 0;
    u32 mutations = 0;
    u32 clears = 0;
    u32 restores = 0;
    u32 current_reads = 0;
    u32 failing_source = ~u32{0};
    u32 failing_write = ~u32{0};
    u32 failing_readback = ~u32{0};
    u32 corrupt_readback = ~u32{0};
    u32 fail_clear = 0;
    u32 fail_current_read = 0;
    bool fail_probe_load = false;
    bool fail_restore = false;
    bool wrong_probe = false;
    bool wrong_restored = false;
    bool source_written = false;
    bool probe_active = false;
    bool alias_write = false;

    StateOps() {
        // distinct values expose missing writes and accidental source mutation
        constexpr std::array ranges{
            std::array{0x0800U, 0x080EU}, std::array{0x0C00U, 0x0C0CU},
            std::array{0x2000U, 0x2034U}, std::array{0x2800U, 0x2810U},
            std::array{0x2C00U, 0x2C04U}, std::array{0x4000U, 0x401EU},
            std::array{0x4800U, 0x482AU}, std::array{0x4C00U, 0x4C00U},
            std::array{0x6000U, 0x600EU}, std::array{0x6800U, 0x682CU},
            std::array{0x6C00U, 0x6C1CU}};
        for (const auto& range : ranges) {
            for (u32 field = range[0]; field <= range[1]; field += 2) {
                source[field] = 0x1234000000000000ULL | field;
            }
        }
        source[kVmcsFieldPrimaryControls] = 0;
        source[kVmcsFieldEntryControls] = 0;
        source[kVmcsFieldExitControls] = 0;
    }

    bool ReadCurrent(u64& frame) {
        if (++current_reads == fail_current_read) return false;
        frame = wrong_probe && current == kProbe ? kForeign :
                wrong_restored && restores != 0 ? kForeign : current;
        return true;
    }

    bool Clear(u64 frame) {
        ++mutations;
        if (frame != kProbe || ++clears == fail_clear) return false;
        if (current == frame) current = ~u64{0};
        probe_active = false;
        return true;
    }

    bool Load(u64 frame) {
        ++mutations;
        if (frame == kSource) {
            ++restores;
            if (fail_restore) return false;
        } else if (frame != kProbe || fail_probe_load) {
            return false;
        }
        current = frame;
        if (frame == kProbe) probe_active = true;
        return true;
    }

    bool ReadField(u32 field, u64& value) {
        ++reads;
        if (current == kSource) {
            if (field == failing_source || source.count(field) == 0) return false;
            value = source.at(field);
            return true;
        }
        if (current != kProbe || field == failing_readback ||
            probe.find(field) == probe.end()) return false;
        value = probe.at(field);
        if (field == corrupt_readback) value ^= 1;
        return true;
    }

    bool WriteField(u32 field, u64 value) {
        ++writes;
        if (current == kSource) source_written = true;
        if (current != kProbe || field == failing_write) return false;
        probe[field] = value;
        if (alias_write && field == kVmcsFieldHostRip) probe[kVmcsFieldGuestRip] = 0;
        return true;
    }

    bool Restored() const {
        return current == kSource && !probe_active && !source_written;
    }
};

void CheckStateTransfer(TestState& state) {
    StateOps ops;
    const auto source = ops.source;
    const auto result = RunNativeVmcsStateCheck(ops, kSource, kProbe);
    std::map<u32, u64> expected;
    const auto expect_range = [&](u32 first, u32 last, u64 mask) {
        for (u32 field = first; field <= last; field += 2) {
            expected[field] = source.at(field) & mask;
        }
    };
    // these architectural ranges independently describe the native setup contract
    expect_range(0x0800, 0x080E, 0xFFFF);
    expect_range(0x0C00, 0x0C0C, 0xFFFF);
    expect_range(0x2004, 0x2004, ~u64{0});
    expect_range(0x2010, 0x2010, ~u64{0});
    expect_range(0x2800, 0x2806, ~u64{0});
    expect_range(0x2C00, 0x2C02, ~u64{0});
    expect_range(0x4000, 0x401A, 0xFFFFFFFFULL);
    expect_range(0x4800, 0x482A, 0xFFFFFFFFULL);
    expect_range(0x4C00, 0x4C00, 0xFFFFFFFFULL);
    expect_range(0x6000, 0x6006, ~u64{0});
    expect_range(0x6800, 0x6826, ~u64{0});
    expect_range(0x6C00, 0x6C16, ~u64{0});
    Check(state, "native state transfer preserves the complete independent core field inventory",
          result.Succeeded() && expected.size() == 96 && ops.probe == expected);
    Check(state, "native VMCS state check copies guest, host, controls and time fields",
          result.Succeeded() && ops.Restored() && ops.source == source &&
              ops.probe.size() == result.captured_fields &&
              result.captured_fields == result.verified_fields && result.verified_fields == 96 &&
              ops.probe[kVmcsFieldGuestRip] == source.at(kVmcsFieldGuestRip) &&
              ops.probe[kVmcsFieldGuestCr3] == source.at(kVmcsFieldGuestCr3) &&
              ops.probe[kVmcsFieldHostRip] == source.at(kVmcsFieldHostRip) &&
              ops.probe[kVmcsFieldHostGsBase] == source.at(kVmcsFieldHostGsBase) &&
              ops.probe[kVmcsFieldTscOffset] == source.at(kVmcsFieldTscOffset) &&
              ops.probe[kVmcsFieldGuestVmcsLinkPointer] == source.at(kVmcsFieldGuestVmcsLinkPointer));
    Check(state, "native VMCS state check respects architectural field widths",
          result.Succeeded() && ops.probe[kVmcsFieldGuestCsSelector] == 0x802 &&
              ops.probe[kVmcsFieldGuestCsArBytes] == 0x4816 &&
              ops.probe[kVmcsFieldGuestPat] == 0x1234000000002804ULL &&
              ops.probe[kVmcsFieldGuestRsp] == 0x123400000000681CULL);
    Check(state, "disabled VMCS controls do not touch optional fields",
          result.Succeeded() && ops.probe.count(kVmcsFieldSecondaryControls) == 0 &&
              ops.probe.count(kVmcsFieldTertiaryControls) == 0 &&
              ops.probe.count(kVmcsFieldXssExitingBitmap) == 0 &&
              ops.probe.count(kVmcsFieldGuestSCet) == 0 &&
              ops.probe.count(kVmcsFieldHostSCet) == 0);
}

void CheckOptionalFields(TestState& state) {
    StateOps ops;
    ops.source[kVmcsFieldPrimaryControls] = (1ULL << 31) | (1ULL << 17);
    ops.source[kVmcsFieldSecondaryControls] = 1ULL << 20;
    ops.source[kVmcsFieldEntryControls] = 1ULL << 20;
    ops.source[kVmcsFieldExitControls] = 1ULL << 28;
    const auto result = RunNativeVmcsStateCheck(ops, kSource, kProbe);
    Check(state, "enabled native controls transfer XSAVES, tertiary and paired CET state",
          result.Succeeded() && ops.Restored() && result.verified_fields == 105 &&
              ops.probe.count(kVmcsFieldSecondaryControls) == 1 &&
              ops.probe.count(kVmcsFieldTertiaryControls) == 1 &&
              ops.probe.count(kVmcsFieldXssExitingBitmap) == 1 &&
              ops.probe[kVmcsFieldGuestSCet] == ops.source[kVmcsFieldGuestSCet] &&
              ops.probe[kVmcsFieldGuestSsp] == ops.source[kVmcsFieldGuestSsp] &&
              ops.probe[kVmcsFieldGuestInterruptSspTable] == ops.source[kVmcsFieldGuestInterruptSspTable] &&
              ops.probe[kVmcsFieldHostSCet] == ops.source[kVmcsFieldHostSCet] &&
              ops.probe[kVmcsFieldHostSsp] == ops.source[kVmcsFieldHostSsp] &&
              ops.probe[kVmcsFieldHostInterruptSspTable] == ops.source[kVmcsFieldHostInterruptSspTable]);

    StateOps guest_only;
    guest_only.source[kVmcsFieldEntryControls] = 1ULL << 20;
    const auto guest = RunNativeVmcsStateCheck(guest_only, kSource, kProbe);
    StateOps host_only;
    host_only.source[kVmcsFieldExitControls] = 1ULL << 28;
    const auto host = RunNativeVmcsStateCheck(host_only, kSource, kProbe);
    Check(state, "guest and host CET controls gate their own fields independently",
          guest.Succeeded() && host.Succeeded() &&
              guest_only.probe.count(kVmcsFieldGuestSCet) == 1 &&
              guest_only.probe.count(kVmcsFieldHostSCet) == 0 &&
              host_only.probe.count(kVmcsFieldGuestSCet) == 0 &&
              host_only.probe.count(kVmcsFieldHostSCet) == 1);
}

void CheckPageValidation(TestState& state) {
    constexpr std::array invalid{
        std::array<u64, 2>{0, kProbe}, std::array<u64, 2>{kSource, 0},
        std::array<u64, 2>{kSource, kSource},
        std::array<u64, 2>{kSource + 1, kProbe},
        std::array<u64, 2>{kSource, kProbe + 1}};
    bool rejected = true;
    for (const auto& pair : invalid) {
        StateOps ops;
        const auto result = RunNativeVmcsStateCheck(ops, pair[0], pair[1]);
        rejected &= result.switch_result.failure == Step::ValidatePages &&
            !result.Succeeded() && !result.probe_touched &&
            ops.current_reads == 0 && ops.reads == 0 && ops.mutations == 0;
    }
    Check(state, "state check rejects invalid page pairs before any VMX access", rejected);
}

void CheckSourceFailures(TestState& state) {
    StateOps ops;
    ops.failing_source = kVmcsFieldGuestRip;
    const auto result = RunNativeVmcsStateCheck(ops, kSource, kProbe);
    Check(state, "a source VMREAD failure leaves both VMCS ownership and target contents untouched",
          !result.Succeeded() && result.switch_result.original_current && !result.probe_touched &&
              result.switch_result.failure == Step::ReadSourceField &&
              result.failure_field == kVmcsFieldGuestRip && ops.mutations == 0 &&
              ops.writes == 0 && ops.probe.empty() && ops.current == kSource);

    StateOps foreign;
    foreign.current = kForeign;
    const auto rejected = RunNativeVmcsStateCheck(foreign, kSource, kProbe);
    Check(state, "native state capture refuses foreign current VMCS before reading fields",
          !rejected.Succeeded() && rejected.switch_result.failure == Step::VerifyOriginal &&
              foreign.reads == 0 && foreign.mutations == 0);

    StateOps unreadable;
    unreadable.fail_current_read = 1;
    const auto pointer = RunNativeVmcsStateCheck(unreadable, kSource, kProbe);
    Check(state, "state check stops when original ownership cannot be read",
          pointer.switch_result.failure == Step::ReadOriginal && !pointer.Succeeded() &&
              !pointer.switch_result.original_current && !pointer.probe_touched &&
              unreadable.reads == 0 && unreadable.mutations == 0);

    StateOps optional;
    optional.source[kVmcsFieldEntryControls] = 1ULL << 20;
    optional.failing_source = kVmcsFieldGuestSsp;
    const auto missing = RunNativeVmcsStateCheck(optional, kSource, kProbe);
    Check(state, "optional state must also be fully captured before target mutation",
          missing.switch_result.failure == Step::ReadSourceField &&
              missing.failure_field == kVmcsFieldGuestSsp && !missing.Succeeded() &&
              !missing.probe_touched && optional.mutations == 0);
}

void CheckTargetFailures(TestState& state) {
    for (u32 mode = 0; mode < 3; ++mode) {
        StateOps ops;
        if (mode == 0) ops.failing_write = kVmcsFieldHostRip;
        if (mode == 1) ops.failing_readback = kVmcsFieldHostRip;
        if (mode == 2) ops.corrupt_readback = kVmcsFieldHostRip;
        const auto result = RunNativeVmcsStateCheck(ops, kSource, kProbe);
        const std::array expected{Step::WriteProbeField, Step::ReadProbeField, Step::VerifyProbeField};
        Check(state, "target field failure is diagnosed and restores the source VMCS",
              !result.Succeeded() && result.switch_result.failure == expected[mode] &&
                  result.failure_field == kVmcsFieldHostRip && result.probe_touched &&
                  result.switch_result.probe_released && ops.Restored() && ops.restores == 1);
    }

    StateOps wrong;
    wrong.wrong_probe = true;
    const auto result = RunNativeVmcsStateCheck(wrong, kSource, kProbe);
    Check(state, "unconfirmed target selection prevents every field write",
          result.switch_result.failure == Step::VerifyProbe && !result.Succeeded() &&
              wrong.writes == 0 && wrong.Restored());

    StateOps alias;
    alias.alias_write = true;
    const auto clobber = RunNativeVmcsStateCheck(alias, kSource, kProbe);
    Check(state, "readback detects a later write that corrupts an earlier guest field",
          !clobber.Succeeded() && clobber.switch_result.failure == Step::VerifyProbeField &&
              clobber.failure_field == kVmcsFieldGuestRip && alias.Restored());
}

void CheckSelectionFailures(TestState& state) {
    bool recovered = true;
    for (u32 mode = 0; mode < 3; ++mode) {
        StateOps ops;
        if (mode == 0) ops.fail_clear = 1;
        if (mode == 1) ops.fail_probe_load = true;
        if (mode == 2) ops.fail_current_read = 2;
        const std::array expected{Step::ClearProbe, Step::LoadProbe, Step::ReadProbe};
        const auto result = RunNativeVmcsStateCheck(ops, kSource, kProbe);
        recovered &= !result.Succeeded() && result.switch_result.failure == expected[mode] &&
            result.probe_touched && result.switch_result.probe_released &&
            ops.writes == 0 && ops.Restored() && ops.restores == 1;
    }
    Check(state, "every failed target selection still clears and restores its owned pages", recovered);
}

void CheckRecoveryFailures(TestState& state) {
    StateOps uncleared;
    uncleared.fail_clear = 2;
    const auto clear = RunNativeVmcsStateCheck(uncleared, kSource, kProbe);
    Check(state, "state check keeps an uncleared VMCS owned while attempting original restoration",
          !clear.Succeeded() && !clear.switch_result.probe_released &&
              clear.switch_result.original_current && clear.probe_touched && uncleared.probe_active &&
              clear.switch_result.recovery_failure == Step::ClearProbeAfterUse && uncleared.restores == 1);

    StateOps unrestored;
    unrestored.fail_restore = true;
    const auto restore = RunNativeVmcsStateCheck(unrestored, kSource, kProbe);
    Check(state, "state check does not claim original ownership after a restore failure",
          !restore.Succeeded() && !restore.switch_result.original_current &&
              restore.switch_result.probe_released &&
              restore.switch_result.recovery_failure == Step::RestoreOriginal);

    StateOps unreadable;
    unreadable.fail_current_read = 3;
    const auto read = RunNativeVmcsStateCheck(unreadable, kSource, kProbe);
    StateOps mismatched;
    mismatched.wrong_restored = true;
    const auto mismatch = RunNativeVmcsStateCheck(mismatched, kSource, kProbe);
    Check(state, "restoration requires an actual matching pointer readback",
          !read.Succeeded() && !read.switch_result.original_current &&
              read.switch_result.recovery_failure == Step::ReadRestored &&
              !mismatch.Succeeded() && !mismatch.switch_result.original_current &&
              mismatch.switch_result.recovery_failure == Step::VerifyRestored);

    StateOps both;
    both.failing_write = kVmcsFieldHostRip;
    both.fail_clear = 2;
    const auto failures = RunNativeVmcsStateCheck(both, kSource, kProbe);
    Check(state, "state check preserves both field and recovery failures",
          !failures.Succeeded() && failures.switch_result.failure == Step::WriteProbeField &&
              failures.switch_result.recovery_failure == Step::ClearProbeAfterUse &&
              failures.failure_field == kVmcsFieldHostRip && both.restores == 1);
}

}  // namespace

void RunNativeVmcsStateContract(TestState& state) {
    CheckStateTransfer(state);
    CheckOptionalFields(state);
    CheckPageValidation(state);
    CheckSourceFailures(state);
    CheckTargetFailures(state);
    CheckSelectionFailures(state);
    CheckRecoveryFailures(state);
}

}  // namespace knhv_tests
