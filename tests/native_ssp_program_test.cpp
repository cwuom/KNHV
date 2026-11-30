#include "test_support.h"
#include "knhv_native_ssp_program.h"

#include <array>
#include <cstring>
#include <map>
#include <vector>

namespace knhv_tests {
namespace {
using namespace knhv;
using Status = NativeSspProgramStatus;
using Phase = NativeSspBridgePhase;
constexpr u64 kAllFields = 0xFFFFFFF;
constexpr u64 kHostRip = 0xFFFF800099990000ULL;
constexpr std::array<u32, 28> kFields = {kVmcsFieldPinControls, kVmcsFieldPrimaryControls,
    kVmcsFieldEntryControls, kVmcsFieldExitControls, kVmcsFieldGuestCr0, kVmcsFieldGuestCr3,
    kVmcsFieldGuestCr4, kVmcsFieldGuestRip, kVmcsFieldGuestRsp, kVmcsFieldGuestRflags,
    kVmcsFieldGuestDr7, kVmcsFieldGuestDebugctl, kVmcsFieldGuestEfer, kVmcsFieldGuestPat,
    kVmcsFieldGuestSCet, kVmcsFieldGuestSsp, kVmcsFieldGuestInterruptSspTable,
    kVmcsFieldVmentryIntrInfo, kVmcsFieldVmentryExceptionErrorCode, kVmcsFieldVmentryInstructionLength,
    kVmcsFieldGuestInterruptibilityInfo, kVmcsFieldGuestActivityState, kVmcsFieldGuestPendingDebugExceptions,
    kVmcsFieldHostRip, kVmcsFieldHostRsp, kVmcsFieldExceptionBitmap,
    kVmcsFieldPageFaultErrorCodeMask, kVmcsFieldPageFaultErrorCodeMatch};

struct Fixture {
    NativeSspBridgeControl control{};
    std::map<u32, u64> live, original;
    std::vector<NativeVmcsFieldValue> writes, allowed;
    std::array<u64, 16> gprs{};
    u32 identities = 0, reads = 0, write_count = 0, allow_count = 0;
    u32 last_io_identity = 0;
    u32 fail_identity = 0, fail_read = 0, fail_write = 0, fail_allow = 0, wrong_readback = 0;
    u32 cancel_read = 0, cancel_write = 0, cancel_identity = 0, cancel_allow = 0;
    u64 current = 0x2000;
    bool foreign = false, writes_checked_before_mutation = true, preflight_complete = true;

    Fixture() {
        control.owner = 0x1000; control.frame = 0x4000; control.vmcs01 = current; control.cpu = 2;
        control.sequence = 7; control.attempt = 3;
        control.async_state = static_cast<u64>(Phase::Preparing);
        control.guest_rip = 0xFFFF800077770000ULL;
        control.guest_rsp = 0xFFFF800088880000ULL;
        control.commit_rsp = control.guest_rsp; control.exit_rsp = control.guest_rsp;
        control.desired_ssp = 0xFFFF000011110004ULL;
        control.early_flags = 0x1234;
        control.source.identity = {control.owner, current, control.frame, 7, 2, 18, 37};
        control.source.original.rip = 0xFFFF800012340000ULL;
        control.source.original.rsp = 0xFFFF800022220000ULL;
        control.source.original.rflags = 0x10303;
        control.source.retired_rip = 0xFFFF800012340003ULL;
        for (u32 i = 0; i < kFields.size(); ++i) live[kFields[i]] = 0xA000 + i;
        live[kVmcsFieldPinControls] = 0x3E;
        live[kVmcsFieldPrimaryControls] = 0x80400000;
        live[kVmcsFieldEntryControls] = 0x100200;
        live[kVmcsFieldExitControls] = 0x10000200;
        live[kVmcsFieldHostCr0] = 0x80050033;
        live[kVmcsFieldHostCr3] = 0x678000;
        live[kVmcsFieldHostCr4] = 0xB726F8;
        live[kVmcsFieldHostEfer] = 0xD01;
        live[kVmcsFieldHostPat] = 0x0007040600070406ULL;
        original = live;
        for (u32 i = 0; i < gprs.size(); ++i) gprs[i] = 0xB000 + i;
    }
    void Cancel() { control.async_state |= 1ULL << 32; }
    void Cancelling() {
        control.async_state = (control.async_state & 0xFFFFFFFF00000000ULL) | static_cast<u64>(Phase::Cancelling);
    }
    bool Identity() {
        ++identities;
        if (identities == cancel_identity) Cancel();
        return !foreign && identities != fail_identity && current == 0x2000 && control.owner == 0x1000 &&
            control.vmcs01 == current && control.cpu == 2 && control.frame == 0x4000 &&
            control.sequence == 7 && control.attempt == 3;
    }
    bool Read(u32 field, u64& value) {
        last_io_identity = identities;
        ++reads;
        if (reads == cancel_read) Cancel();
        const auto found = live.find(field);
        if (reads == fail_read || found == live.end()) return false;
        value = found->second;
        if (reads == wrong_readback) value ^= 1;
        return true;
    }
    bool Write(u32 field, u64 value) {
        last_io_identity = identities;
        ++write_count;
        writes.push_back({field, value});
        if (control.Phase() == Phase::Preparing) {
            preflight_complete = preflight_complete && allow_count == 28;
            for (u32 i = 0; i < kFields.size(); ++i)
                if (kFields[i] == field) writes_checked_before_mutation = writes_checked_before_mutation &&
                    (control.modified & (1ULL << i)) != 0;
        }
        live[field] = value;
        if (write_count == cancel_write) Cancel();
        return write_count != fail_write;
    }
    bool Allows(u32 field, u64 value) {
        ++allow_count; allowed.push_back({field, value});
        if (allow_count == cancel_allow) Cancel();
        return allow_count != fail_allow;
    }
    Status Prepare(u64 rip = kHostRip) { return PrepareNativeSspProgram(*this, control, rip); }
    bool Restore() { return RestoreNativeSspProgram(*this, control); }
    void RestoreFixture(u32 modified = 28) {
        Cancelling(); Cancel(); control.field_count = 28; control.captured = kAllFields;
        control.modified = (1ULL << modified) - 1; control.verified = control.modified;
        for (u32 i = 0; i < kFields.size(); ++i) {
            control.original[i] = {kFields[i], original.at(kFields[i])};
            if (i < modified) live[kFields[i]] ^= 0xFF;
        }
    }
    void ResetFaults() {
        fail_identity = fail_read = fail_write = fail_allow = wrong_readback = 0;
        cancel_read = cancel_write = cancel_identity = cancel_allow = 0;
        identities = reads = write_count = allow_count = 0;
        writes.clear(); allowed.clear();
    }
};

bool SameSource(const NativeDeferredUnloadInput& a, const NativeDeferredUnloadInput& b) {
    return std::memcmp(&a, &b, sizeof(a)) == 0;
}
void CheckReadyAndRestore(TestState& state) {
    Fixture f;
    const auto source = f.control.source;
    const auto gprs = f.gprs;
    Check(state, "bridge program captures verifies and becomes Ready", f.Prepare() == Status::Ready &&
        f.control.status == 1 && f.control.field_count == 28 && f.control.captured == kAllFields &&
        f.control.modified == kAllFields && f.control.verified == kAllFields && f.control.restored == 0 &&
        f.control.Phase() == Phase::Preparing);
    const u64 targets[] = {0x1E, 0x80000000, 0x100200, 0x200, 0x80050033, 0x678000,
        0x3726F8, 0xFFFF800077770000ULL, 0xFFFF800088880000ULL, 2, 0x400, 0,
        0xD01, 0x0007040600070406ULL, 0, 0xFFFF000011110004ULL, 0, 0, 0, 0, 8, 0, 0,
        kHostRip, 0xFFFF800088880000ULL, 0xFFFFFFFF, 0, 0};
    bool targets_match = f.writes.size() == 28 && f.allowed.size() == 28;
    bool originals_match = true;
    for (u32 i = 0; i < kFields.size(); ++i) {
        if (f.writes.size() == 28) targets_match = targets_match && f.writes[i].field == kFields[i] &&
            f.writes[i].value == targets[i] && f.allowed[i].field == kFields[i] && f.allowed[i].value == targets[i];
        originals_match = originals_match && f.control.original[i].field == kFields[i] &&
            f.control.original[i].value == f.original.at(kFields[i]);
    }
    Check(state, "bridge targets follow the fixed 28-field ABI and exact values", targets_match);
    Check(state, "bridge snapshot preserves all original fields before modification", originals_match);
    Check(state, "bridge preflights every target and marks writes before hardware attempt", f.preflight_complete &&
        f.writes_checked_before_mutation);
    f.Cancelling(); f.Cancel();
    Check(state, "sticky cancellation still restores every original VMCS field", f.Restore() && f.live == f.original &&
        f.control.restored == kAllFields && f.control.Cancel() == 1 && f.control.Phase() == Phase::Cancelling);
    Check(state, "program and restore preserve source entry flags and GPR data", SameSource(source, f.control.source) &&
        f.control.early_flags == 0x1234 && f.gprs == gprs);
    Fixture minimal;
    minimal.live[kVmcsFieldPinControls] = 0x28;
    Check(state, "bridge accepts pin controls without legacy ignored bits", minimal.Prepare() == Status::Ready &&
        minimal.live[kVmcsFieldPinControls] == 8);
    Fixture wide;
    wide.control.linear_bits = 57;
    wide.control.guest_rip = 0xFF00000012340000ULL;
    wide.control.guest_rsp = wide.control.commit_rsp = wide.control.exit_rsp = 0xFF00000022220000ULL;
    wide.control.desired_ssp = 0x0100000000000004ULL;
    Check(state, "bridge uses CPU57 canonical pointers and guest SSP-specific validation", wide.Prepare(0xFF00000033330000ULL) == Status::Ready);
}

void CheckInputAndMetadata(TestState& state) {
    for (u32 fault = 0; fault < 16; ++fault) {
        Fixture f;
        u64 host = kHostRip;
        switch (fault) {
        case 0: f.live[kVmcsFieldPinControls] |= 0x40; break;
        case 1: f.live[kVmcsFieldPinControls] |= 1; break;
        case 2: f.live[kVmcsFieldPinControls] &= ~0x20ULL; break;
        case 3: f.control.guest_rip = 0x800000000000ULL; break;
        case 4: host = 0x800000000000ULL; break;
        case 5: f.control.guest_rsp = f.control.commit_rsp = f.control.exit_rsp = 0x800000000000ULL; break;
        case 6: f.control.guest_rsp += 8; break;
        case 7: f.control.commit_rsp += 16; break;
        case 8: f.control.exit_rsp += 16; break;
        case 9: f.control.desired_ssp |= 2; break;
        case 10: f.control.linear_bits = 49; break;
        case 11: f.control.async_state = static_cast<u64>(Phase::Arming); break;
        case 12: f.control.field_count = 1; break;
        case 13: f.control.captured = 1; break;
        case 14: f.control.verified = 1; break;
        default: f.control.modified = 1; break;
        }
        Check(state, "unsafe bridge input never programs VMCS or publishes Ready", f.Prepare(host) == Status::Failed &&
            f.control.status == 0 && f.writes.empty());
    }
    Fixture foreign;
    foreign.foreign = true;
    const auto before = foreign.control;
    Check(state, "foreign program owner leaves the packet unchanged", foreign.Prepare() == Status::Failed &&
        std::memcmp(&before, &foreign.control, sizeof(before)) == 0 && foreign.reads == 0 && foreign.writes.empty());
    for (u32 fault = 0; fault < 9; ++fault) {
        Fixture f; f.RestoreFixture();
        switch (fault) {
        case 0: f.control.field_count = 27; break;
        case 1: f.control.field_count = 0; break;
        case 2: f.control.captured |= 1ULL << 28; break;
        case 3: f.control.modified |= 1ULL << 28; break;
        case 4: f.control.captured &= ~1ULL; break;
        case 5: ++f.control.original[27].field; break;
        case 6: f.control.verified |= 1ULL << 28; break;
        case 7: f.control.restored |= 1ULL << 28; break;
        default: f.control.async_state = static_cast<u64>(Phase::Preparing); break;
        }
        Check(state, "restore rejects malformed metadata before any VMCS access", !f.Restore() &&
            f.reads == 0 && f.writes.empty());
    }
    Fixture empty;
    empty.Cancelling(); empty.Cancel();
    Check(state, "uncaptured empty cancellation needs only owner proof", empty.Restore() &&
        empty.identities != 0 && empty.reads == 0 && empty.writes.empty() && empty.control.Cancel() == 1);
}

void CheckFailures(TestState& state) {
    for (u32 read = 1; read <= 61; ++read) {
        Fixture f; f.fail_read = read;
        Check(state, "each failed program read rechecks identity before returning", f.Prepare() == Status::Failed &&
            f.control.status == 0 && f.identities > f.last_io_identity);
    }
    for (u32 write = 1; write <= 28; ++write) {
        Fixture f; f.fail_write = write;
        Check(state, "failed write retains a restorable modification receipt", f.Prepare() == Status::Failed &&
            f.control.status == 0 && f.control.modified == ((1ULL << write) - 1) && f.identities > f.last_io_identity);
        f.Cancelling(); f.Cancel(); f.ResetFaults();
        Check(state, "uncertain hardware write can restore its original snapshot", f.Restore() && f.live == f.original);
    }
    for (u32 field = 1; field <= 28; ++field) {
        Fixture denied; denied.fail_allow = field;
        Check(state, "any rejected target prevents every VMCS write", denied.Prepare() == Status::Failed &&
            denied.writes.empty() && denied.control.status == 0);
        Fixture wrong; wrong.wrong_readback = 33 + field;
        Check(state, "every mismatched program readback rechecks identity", wrong.Prepare() == Status::Failed &&
            wrong.control.status == 0 && wrong.identities > wrong.last_io_identity);
        Fixture write; write.RestoreFixture(); write.fail_write = field;
        Check(state, "every failed restoration write rechecks identity", !write.Restore() && write.identities > write.last_io_identity);
        Fixture read; read.RestoreFixture(); read.fail_read = field;
        Check(state, "every failed restoration read rechecks identity", !read.Restore() && read.identities > read.last_io_identity);
        Fixture mismatch; mismatch.RestoreFixture(); mismatch.wrong_readback = field;
        Check(state, "every mismatched restoration readback rechecks identity", !mismatch.Restore() &&
            mismatch.identities > mismatch.last_io_identity);
    }
    Fixture reference;
    reference.Prepare();
    for (u32 call = 1; call <= reference.identities; ++call) {
        Fixture f; f.fail_identity = call;
        Check(state, "identity loss at any program boundary prevents Ready", f.Prepare() == Status::Failed && f.control.status == 0);
    }
    Fixture restoring;
    restoring.RestoreFixture(); restoring.Restore();
    for (u32 call = 1; call <= restoring.identities; ++call) {
        Fixture f; f.RestoreFixture(); f.fail_identity = call;
        Check(state, "identity loss at any restore boundary prevents success", !f.Restore());
    }
}

void CheckCancellation(TestState& state) {
    for (u32 index = 1; index <= 28; ++index) {
        Fixture capture; capture.cancel_read = index;
        Check(state, "NMI during each capture defers with the captured prefix", capture.Prepare() == Status::Deferred &&
            capture.control.status == 0 && capture.control.captured == ((1ULL << index) - 1) &&
            capture.control.modified == 0 && capture.writes.empty());
        capture.Cancelling(); capture.ResetFaults();
        Check(state, "partial capture can be verified without writing uncaptured fields", capture.Restore() &&
            capture.control.restored == capture.control.captured && capture.writes.empty());
        Fixture write; write.cancel_write = index;
        Check(state, "NMI after each attempted write preserves exact restore coverage", write.Prepare() == Status::Deferred &&
            write.control.modified == ((1ULL << index) - 1) && write.control.captured == kAllFields && write.control.status == 0);
        write.Cancelling(); write.ResetFaults();
        Check(state, "partial program cancellation restores all original values", write.Restore() && write.live == write.original);
        Fixture readback; readback.cancel_read = 33 + index;
        Check(state, "NMI during each readback preserves verified progress", readback.Prepare() == Status::Deferred &&
            readback.control.verified == ((1ULL << index) - 1) && readback.control.status == 0);
    }
    for (u32 read = 29; read <= 33; ++read) {
        Fixture f; f.cancel_read = read;
        Check(state, "NMI during host-state reads defers before writes", f.Prepare() == Status::Deferred &&
            f.control.captured == kAllFields && f.writes.empty());
    }
    for (u32 point = 1; point <= 28; ++point) {
        Fixture preflight; preflight.cancel_allow = point;
        Check(state, "NMI during target preflight never starts programming", preflight.Prepare() == Status::Deferred && preflight.writes.empty());
        Fixture restore; restore.RestoreFixture(); restore.control.async_state &= 0xFFFFFFFFULL;
        restore.cancel_write = point; restore.cancel_read = point;
        Check(state, "new NMI during restoration remains sticky without interrupting restore", restore.Restore() &&
            restore.control.Cancel() == 1 && restore.control.restored == kAllFields && restore.live == restore.original);
    }
    Fixture pending;
    pending.Cancel();
    Check(state, "already cancelled program performs no VMCS access", pending.Prepare() == Status::Deferred &&
        pending.reads == 0 && pending.writes.empty());
}
}  // namespace

void RunNativeSspProgramContract(TestState& state) {
    CheckReadyAndRestore(state);
    CheckInputAndMetadata(state);
    CheckFailures(state);
    CheckCancellation(state);
}
}  // namespace knhv_tests
