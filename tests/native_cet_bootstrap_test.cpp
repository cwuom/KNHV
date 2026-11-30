#include "test_support.h"
#include "knhv_native_cet_bootstrap.h"

#include <array>
#include <cstring>
#include <map>
#include <vector>

namespace knhv_tests {
namespace {
using namespace knhv;
using Phase = NativeCetBootstrapPhase;
constexpr u64 kEntryCet = 1U << 20, kExitCet = 1U << 28;
constexpr u64 kPl0Ssp = 0xFFFF800022220000ULL;
constexpr u64 kActualSsp = 0xFFFF000011110004ULL;

struct Fixture {
    NativeSspBridgeControl control{};
    std::map<u32, u64> fields;
    std::vector<NativeVmcsFieldValue> writes;
    std::map<u32, u32> reads;
    std::vector<Phase> root_phases;
    u64 root_s_cet = 0x38, root_ist = 0xFFFF800033330000ULL;
    u32 identities = 0, fail_identity = 0, capabilities = 0, roots = 0;
    u32 fail_read_field = ~u32{0}, fail_read_occurrence = 0;
    u32 fail_write_field = ~u32{0}, wrong_readback_field = ~u32{0};
    bool identity_ok = true, capabilities_ok = true, root_ok = true;

    Fixture() {
        control.bootstrap_phase = static_cast<u64>(Phase::Uncaptured);
        control.owner = 0x1000; control.frame = 0x4000; control.vmcs01 = 0x2000; control.cpu = 2;
        control.linear_bits = 48;
        fields = {{kVmcsFieldExitReason, 10}, {kVmcsFieldGuestSCet, 0x38},
            {kVmcsFieldGuestSsp, kActualSsp}, {kVmcsFieldGuestInterruptSspTable, 0xFFFF800033330000ULL},
            {kVmcsFieldEntryControls, 0x200}, {kVmcsFieldExitControls, 0x200},
            {kVmcsFieldHostSCet, 0}, {kVmcsFieldHostSsp, 0}, {kVmcsFieldHostInterruptSspTable, 0}};
    }
    bool Identity() { ++identities; return identity_ok && identities != fail_identity; }
    bool ControlsAllowTransition() { ++capabilities; return capabilities_ok; }
    bool RootCetInactive() {
        ++roots;
        const auto phase = static_cast<Phase>(control.bootstrap_phase);
        root_phases.push_back(phase);
        return root_ok && (phase == Phase::Uncaptured ? (root_s_cet & 7U) == 0 :
            phase == Phase::PairedArmed && root_s_cet == 0 && root_ist == 0);
    }
    bool Read(u32 field, u64& value) {
        const auto occurrence = ++reads[field];
        const auto found = fields.find(field);
        if (found == fields.end() || (field == fail_read_field &&
            (fail_read_occurrence == 0 || occurrence == fail_read_occurrence))) return false;
        value = found->second;
        return true;
    }
    bool Write(u32 field, u64 value) {
        writes.push_back({field, value});
        if (field == fail_write_field) return false;
        fields[field] = field == wrong_readback_field ? value ^ 1U : value;
        return true;
    }
    bool Run(u64 count = 1) { return AdvanceNativeCetBootstrap(*this, control, count); }
    bool Is(Phase phase) const { return control.bootstrap_phase == static_cast<u64>(phase); }
    void Paired() {
        control.bootstrap_phase = static_cast<u64>(Phase::PairedArmed);
        control.initial_ssp = kActualSsp; control.initial_s_cet = 0x38;
        control.initial_ist = 0xFFFF800033330000ULL;
        control.arm_exit_count = 1;
        fields[kVmcsFieldEntryControls] |= kEntryCet;
        fields[kVmcsFieldExitControls] |= kExitCet;
        root_s_cet = 0; root_ist = 0;
    }
};

bool SameControl(const NativeSspBridgeControl& a, const NativeSspBridgeControl& b) {
    return std::memcmp(&a, &b, sizeof(a)) == 0;
}

void CheckGuestSsp(TestState& state) {
    for (const u32 bits : {48U, 57U}) {
        for (const u64 value : {0ULL, 4ULL, 0x7FFFFFFCULL, 0xFFFFFFFFFFFFFFFCULL})
            Check(state, "guest SSP accepts zero and four-byte alignment", IsNativeGuestSspValid(value, bits));
        for (const u64 value : {1ULL, 2ULL, 3ULL, 5ULL, 0xFFFFFFFFFFFFFFFEULL})
            Check(state, "guest SSP rejects either low reserved bit", !IsNativeGuestSspValid(value, bits));
    }
    for (const u64 value : {0x0000800000000004ULL, 0xFFFF000000000004ULL})
        Check(state, "guest SSP CPU48 accepts SDM noncanonical low-N sign forms", IsNativeGuestSspValid(value, 48));
    for (const u64 value : {0x0100000000000004ULL, 0xFE00000000000004ULL})
        Check(state, "guest SSP CPU57 does not require bit56 sign extension", IsNativeGuestSspValid(value, 57));
    for (const u64 value : {0x0001000000000004ULL, 0xFFFE000000000004ULL})
        Check(state, "guest SSP CPU48 rejects mixed upper bits", !IsNativeGuestSspValid(value, 48));
    for (const u64 value : {0x0200000000000004ULL, 0xFC00000000000004ULL})
        Check(state, "guest SSP CPU57 rejects mixed upper bits", !IsNativeGuestSspValid(value, 57));
    for (const u32 bits : {0U, 47U, 49U, 56U, 58U, 64U, ~u32{0}})
        Check(state, "guest SSP rejects unknown address widths before shifting", !IsNativeGuestSspValid(0, bits));
}

void CheckCaptureAndPairing(TestState& state) {
    Fixture f;
    Check(state, "first normal exit arms paired CET controls", f.Run() && f.Is(Phase::PairedArmed) &&
        f.control.arm_exit_count == 1);
    Check(state, "bootstrap captures actual live SSP without PL0 alias", f.control.initial_ssp == kActualSsp &&
        f.control.initial_ssp != kPl0Ssp && f.control.initial_s_cet == 0x38 &&
        f.control.initial_ist == 0xFFFF800033330000ULL);
    Check(state, "bootstrap writes only entry then exit CET bits preserving other controls", f.writes.size() == 2 &&
        f.writes[0].field == kVmcsFieldEntryControls && f.writes[0].value == 0x100200 &&
        f.writes[1].field == kVmcsFieldExitControls && f.writes[1].value == 0x10000200 &&
        f.fields.at(kVmcsFieldGuestSsp) == kActualSsp && f.fields.at(kVmcsFieldGuestSCet) == 0x38);
    Check(state, "bootstrap reads back each control before publishing PairedArmed", f.reads[kVmcsFieldEntryControls] == 2 &&
        f.reads[kVmcsFieldExitControls] == 2 && f.identities >= 2 && f.capabilities != 0 && f.roots != 0);
    Check(state, "uncaptured root permits inactive configuration and nonzero IST", f.root_s_cet == 0x38 &&
        f.root_ist != 0 && f.root_phases == std::vector<Phase>{Phase::Uncaptured});
    // the fixture supplies the root state produced by a later paired normal VM-exit
    f.root_s_cet = 0; f.root_ist = 0;
    Check(state, "new normal exit proves paired entry and becomes Live", f.Run(2) && f.Is(Phase::Live) &&
        f.control.initial_ssp == kActualSsp && f.control.arm_exit_count == 1 && f.writes.size() == 2);
    Check(state, "paired root callback verifies zero physical SCET and IST", f.root_phases ==
        std::vector<Phase>{Phase::Uncaptured, Phase::PairedArmed});
    for (const auto phase : {Phase::Disabled, Phase::Live}) {
        Fixture done;
        done.control.bootstrap_phase = static_cast<u64>(phase);
        done.identity_ok = false;
        const auto before = done.control;
        Check(state, "disabled or live bootstrap has an idempotent fast return", done.Run(0) &&
            done.identities == 0 && done.reads.empty() && done.writes.empty() && SameControl(before, done.control));
    }
    Fixture wide;
    wide.control.linear_bits = 57;
    wide.fields[kVmcsFieldGuestSsp] = 0x0100000000000004ULL;
    Check(state, "CPU57 captured guest SSP uses guest validity instead of host canonicality", wide.Run() &&
        wide.control.initial_ssp == 0x0100000000000004ULL);
    Fixture zero;
    zero.fields[kVmcsFieldGuestSsp] = 0;
    zero.fields[kVmcsFieldGuestSCet] = 0;
    zero.fields[kVmcsFieldGuestInterruptSspTable] = 0;
    Check(state, "zero latent SSP remains a real captured value", zero.Run() && zero.Is(Phase::PairedArmed) &&
        zero.control.initial_ssp == 0);
}

void CheckOwnedFailures(TestState& state) {
    for (u32 fault = 0; fault < 18; ++fault) {
        Fixture f;
        switch (fault) {
        case 0: f.fields[kVmcsFieldExitReason] = 0x80000021; break;
        case 1: f.fields[kVmcsFieldExitReason] = 0x80000022; break;
        case 2: f.fields[kVmcsFieldExitReason] = 0x80000029; break;
        case 3: f.fields[kVmcsFieldGuestSCet] |= 1; break;
        case 4: f.fields[kVmcsFieldGuestSCet] |= 2; break;
        case 5: f.fields[kVmcsFieldGuestSCet] |= 4; break;
        case 6: f.fields[kVmcsFieldGuestSsp] |= 2; break;
        case 7: f.fields[kVmcsFieldGuestSsp] = 0x1000000000004ULL; break;
        case 8: f.fields[kVmcsFieldEntryControls] |= kEntryCet; break;
        case 9: f.fields[kVmcsFieldExitControls] |= kExitCet; break;
        case 10: f.fields[kVmcsFieldHostSCet] = 8; break;
        case 11: f.fields[kVmcsFieldHostSsp] = 4; break;
        case 12: f.fields[kVmcsFieldHostInterruptSspTable] = 0x8000; break;
        case 13: f.capabilities_ok = false; break;
        case 14: f.root_ok = false; break;
        case 15: f.control.linear_bits = 48ULL + (1ULL << 32); break;
        case 16: f.control.bootstrap_phase = 99; break;
        default: f.root_s_cet |= 1; break;
        }
        Check(state, "unsafe first-exit CET state fails without changing VMCS", !f.Run() &&
            f.Is(Phase::Failed) && f.writes.empty());
    }
    Fixture zero_count;
    Check(state, "zero exit count cannot authenticate a normal exit", !zero_count.Run(0) && zero_count.Is(Phase::Failed));
    Fixture foreign;
    foreign.identity_ok = false;
    const auto before = foreign.control;
    Check(state, "foreign identity cannot mutate another bootstrap control", !foreign.Run() &&
        SameControl(before, foreign.control) && foreign.reads.empty() && foreign.writes.empty());
    Fixture terminal;
    terminal.control.bootstrap_phase = static_cast<u64>(Phase::Failed);
    Check(state, "Failed bootstrap cannot restart", !terminal.Run() && terminal.Is(Phase::Failed) && terminal.writes.empty());
    Fixture identity_lost;
    identity_lost.fail_identity = 2;
    Check(state, "identity loss after writes never publishes armed controls", !identity_lost.Run() &&
        identity_lost.Is(Phase::Failed) && identity_lost.control.arm_exit_count == 0);
}

void CheckIoFailures(TestState& state) {
    const u32 fields[] = {kVmcsFieldExitReason, kVmcsFieldGuestSCet, kVmcsFieldGuestSsp,
        kVmcsFieldGuestInterruptSspTable, kVmcsFieldEntryControls, kVmcsFieldExitControls,
        kVmcsFieldHostSCet, kVmcsFieldHostSsp, kVmcsFieldHostInterruptSspTable};
    for (const auto field : fields) {
        Fixture missing;
        missing.fields.erase(field);
        Check(state, "missing first-exit VMCS field prevents arming", !missing.Run() && missing.Is(Phase::Failed));
        Fixture failed;
        failed.fail_read_field = field;
        Check(state, "failed first-exit VMCS read prevents arming", !failed.Run() && failed.Is(Phase::Failed));
    }
    for (const auto field : {kVmcsFieldEntryControls, kVmcsFieldExitControls}) {
        Fixture write;
        write.fail_write_field = field;
        Check(state, "failed CET control write cannot publish PairedArmed", !write.Run() && write.Is(Phase::Failed) &&
            write.control.arm_exit_count == 0);
        Fixture read;
        read.fail_read_field = field; read.fail_read_occurrence = 2;
        Check(state, "failed CET control readback cannot publish PairedArmed", !read.Run() && read.Is(Phase::Failed));
        Fixture wrong;
        wrong.wrong_readback_field = field;
        Check(state, "mismatched CET control readback cannot publish PairedArmed", !wrong.Run() && wrong.Is(Phase::Failed));
    }
}

void CheckPairedFailures(TestState& state) {
    for (const u64 count : {0ULL, 1ULL}) {
        Fixture f; f.Paired();
        Check(state, "same or older exit cannot prove paired hardware entry", !f.Run(count) && f.Is(Phase::Failed) &&
            f.writes.empty());
    }
    for (u32 fault = 0; fault < 13; ++fault) {
        Fixture f; f.Paired();
        switch (fault) {
        case 0: f.fields[kVmcsFieldEntryControls] &= ~kEntryCet; break;
        case 1: f.fields[kVmcsFieldExitControls] &= ~kExitCet; break;
        case 2: f.fields[kVmcsFieldHostSCet] = 1; break;
        case 3: f.fields[kVmcsFieldHostSsp] = 4; break;
        case 4: f.fields[kVmcsFieldHostInterruptSspTable] = 4; break;
        case 5: f.root_ok = false; break;
        case 6: f.capabilities_ok = false; break;
        case 7: f.fields[kVmcsFieldExitReason] = 0x80000021; break;
        case 8: f.fail_identity = 2; break;
        case 9: f.control.arm_exit_count = 0; break;
        case 10: f.control.arm_exit_count = ~u64{0}; break;
        case 11: f.root_s_cet = 0x38; break;
        default: f.root_ist = 0xFFFF800033330000ULL; break;
        }
        Check(state, "unsafe paired exit never publishes Live", !f.Run(2) && f.Is(Phase::Failed) && f.writes.empty());
    }
    for (const auto field : {kVmcsFieldExitReason, kVmcsFieldEntryControls, kVmcsFieldExitControls,
        kVmcsFieldHostSCet, kVmcsFieldHostSsp, kVmcsFieldHostInterruptSspTable}) {
        Fixture f; f.Paired(); f.fail_read_field = field;
        Check(state, "paired exit VMCS read failure never publishes Live", !f.Run(2) && f.Is(Phase::Failed));
    }
}
}  // namespace

void RunNativeCetBootstrapContract(TestState& state) {
    CheckGuestSsp(state);
    CheckCaptureAndPairing(state);
    CheckOwnedFailures(state);
    CheckIoFailures(state);
    CheckPairedFailures(state);
}
}  // namespace knhv_tests
