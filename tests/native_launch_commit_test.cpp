#include "test_support.h"
#include "knhv_native_launch_commit.h"

namespace knhv_tests {
namespace {
using namespace knhv;
constexpr u64 kFrame = 0xFFFF800000010000ULL;
NativeLaunchBinding Binding() {
    return {0xFFFF800000100000ULL, 0x2000, 0xFFFF800000200000ULL, 7, 1, 1, 4, 9};
}
NativeLaunchFrameSource Frame() {
    return {kFrame, 0xFFFF800000300000ULL, 0xFFFF800000300020ULL,
        0xFFFF800000300022ULL, 2, 4, 3, 48};
}
NativeLaunchExitSource Exit() {
    return {Binding().root_frame, Frame().cpuid, kFrame, kFrame + 0x80, 6, 3,
        10, 2, kNativeLaunchCpuidLeaf, 0};
}
NativeLaunchRecord Bound(TestState& state) {
    NativeLaunchRecord record;
    Check(state, "a native ready owner binds its own new startup epoch",
        BeginNativeLaunch(record, Binding(), true));
    record.stack = {7, kFrame - 0x4000, kFrame + 0x1000, kNativeLaunchStackBudget};
    return record;
}
NativeLaunchRecord Armed(TestState& state) {
    auto record = Bound(state);
    Check(state, "the actual IPI frame arms only inside its checked stack bounds",
        ArmNativeLaunch(record, Binding(), Frame()));
    return record;
}
NativeLaunchRecord Ready(TestState& state) {
    auto record = Armed(state);
    Check(state, "the exact real CPUID exit is observed after the arm baseline",
        ObserveNativeLaunchExit(record, Binding(), Exit()) == NativeLaunchObservation::Observed);
    Check(state, "normal retirement seals the precise resume continuation",
        SealNativeLaunchResume(record, Binding(), 6, Frame().continuation, true));
    return record;
}
void CheckStacks(TestState& state) {
    const NativeLaunchStackGuard guard{7, kFrame, kFrame + 0x4000, 0x2000};
    Check(state, "an aligned entry with sufficient bounds is accepted",
        IsNativeLaunchStackEntry(guard, 7, kFrame + 0x2008));
    Check(state, "the exact lower and upper stack limits are inclusive",
        IsNativeLaunchStackEntry({7, kFrame + 8, kFrame + 0x2010, 0x2000}, 7, kFrame + 0x2008));
    for (const u64 epoch : {0ULL, 6ULL, 8ULL})
        Check(state, "zero or stale stack epoch is rejected",
            !IsNativeLaunchStackEntry(guard, epoch, kFrame + 0x2008));
    for (const u64 rsp : {kFrame + 0x2000, kFrame + 0x1FF8, kFrame + 0x4008, ~u64{0}})
        Check(state, "alignment underbudget and upper limit violations reject before frame writes",
            !IsNativeLaunchStackEntry(guard, 7, rsp));
    Check(state, "a budget below the actual fixed ASM depth is rejected",
        !IsNativeLaunchStackEntry({7, 0, ~u64{0}, 0x3AF}, 7, 0x1008));
    Check(state, "stack budget subtraction cannot wrap",
        !IsNativeLaunchStackEntry({7, 0, ~u64{0}, 0x2000}, 7, 0x1008));
    Check(state, "caller return slot addition cannot wrap",
        !IsNativeLaunchStackEntry({7, 0, ~u64{0}, 0x3B0}, 7, ~u64{0} - 7));
}
void CheckReturnAndJoin(TestState& state) {
    auto record = Ready(state);
    Check(state, "resume readiness is not proof that the guest has returned",
        !CompleteJoinedNativeLaunch(record, Binding(), true));
    Check(state, "a real IPI return and live CET bootstrap authorize guest return",
        IsNativeLaunchGuestReturnReady(record, Binding(), true, true));
    for (u32 fault = 0; fault < 3; ++fault) {
        auto rejected = record;
        Check(state, "missing return active stage or CET receipt blocks publication",
            !CompleteNativeLaunchGuestReturn(rejected, Binding(), fault != 0, fault != 1, fault != 2) &&
            rejected.phase == NativeLaunchPhase::ResumeReady);
    }
    Check(state, "a verified actual guest return publishes its one-shot result",
        CompleteNativeLaunchGuestReturn(record, Binding(), true, true, true) &&
        record.phase == NativeLaunchPhase::GuestReturned && record.result == NativeLaunchResult::Guest);
    Check(state, "callback return alone cannot substitute for the broadcast join",
        !CompleteJoinedNativeLaunch(record, Binding(), false) && record.phase == NativeLaunchPhase::GuestReturned);
    Check(state, "the real broadcast join completes the guest result",
        CompleteJoinedNativeLaunch(record, Binding(), true) && record.phase == NativeLaunchPhase::Joined);
    Check(state, "a consumed join cannot be replayed", !CompleteJoinedNativeLaunch(record, Binding(), true));
    auto next = Binding(); next.epoch++; next.attempt++;
    Check(state, "a joined owner may begin only with a later epoch and attempt",
        BeginNativeLaunch(record, next, true) && record.phase == NativeLaunchPhase::Bound);
}
void CheckIdentityAndExit(TestState& state) {
    const auto original = Armed(state);
    for (u32 field = 0; field < 8; ++field) {
        auto binding = Binding();
        if (field == 0) binding.owner++;
        if (field == 1) binding.vmcs += 0x1000;
        if (field == 2) binding.root_frame += 0x100;
        if (field == 3) binding.epoch++;
        if (field == 4) binding.attempt++;
        if (field == 5) binding.cpu++;
        if (field == 6) binding.cpu_count++;
        if (field == 7) binding.work_generation++;
        auto record = original;
        Check(state, "foreign owner CPU work generation VMCS and epoch cannot observe an exit",
            !IsNativeLaunchOwner(record, binding) &&
            ObserveNativeLaunchExit(record, binding, Exit()) != NativeLaunchObservation::Observed &&
            record.phase == NativeLaunchPhase::Armed);
    }
    for (const u32 reason : {0U, 1U, 33U, 34U, 41U, 0x8000000AU}) {
        auto record = original; auto exit = Exit(); exit.reason = reason;
        Check(state, "asynchronous and failed-entry exits do not consume the CPUID receipt",
            ObserveNativeLaunchExit(record, Binding(), exit) == NativeLaunchObservation::Ignored &&
            record.phase == NativeLaunchPhase::Armed);
    }
    for (u32 field = 0; field < 8; ++field) {
        auto record = original; auto exit = Exit();
        if (field == 0) exit.root_frame++;
        if (field == 1) exit.rsp += 8;
        if (field == 2) exit.rbp += 8;
        if (field == 3) exit.exit_count = 4;
        if (field == 4) exit.root_sequence++;
        if (field == 5) exit.instruction_length = 3;
        if (field == 6) exit.leaf++;
        if (field == 7) exit.subleaf++;
        Check(state, "the exact CPUID label with a bad source identity fails closed",
            ObserveNativeLaunchExit(record, Binding(), exit) == NativeLaunchObservation::Rejected &&
            record.phase == NativeLaunchPhase::Failed);
    }
    auto record = original; auto unrelated = Exit(); unrelated.rip++;
    Check(state, "a CPUID inside an interrupted Windows handler is unrelated",
        ObserveNativeLaunchExit(record, Binding(), unrelated) == NativeLaunchObservation::Ignored);
    Check(state, "a later real thunk CPUID can still produce the receipt",
        ObserveNativeLaunchExit(record, Binding(), Exit()) == NativeLaunchObservation::Observed);
    Check(state, "a raw exit is not authorized for guest return before retirement",
        !IsNativeLaunchGuestReturnReady(record, Binding(), true, true));
    Check(state, "retirement must match its captured count and continuation",
        !SealNativeLaunchResume(record, Binding(), 7, Frame().continuation, true) &&
        !SealNativeLaunchResume(record, Binding(), 6, Frame().continuation + 1, true));
    Check(state, "a fatal retirement cannot seal a guest success receipt",
        !SealNativeLaunchResume(record, Binding(), 6, Frame().continuation, false) &&
        record.phase == NativeLaunchPhase::Failed);
}
void CheckCancellation(TestState& state) {
    auto record = Bound(state);
    Check(state, "pre-frame rejection records a returned native call without VMX cleanup proof",
        RejectNativeLaunchFrame(record, Binding()) && record.phase == NativeLaunchPhase::Rejected);
    Check(state, "a rejected inner frame cannot claim native release by itself",
        !CompleteNativeLaunchNativeReturn(record, Binding(), false));
    Check(state, "checked native cleanup produces the distinct failure result",
        CompleteNativeLaunchNativeReturn(record, Binding(), true) && record.result == NativeLaunchResult::NativeFailure);
    Check(state, "native failure joins without becoming a successful guest",
        !CompleteJoinedNativeLaunch(record, Binding(), true) && record.phase == NativeLaunchPhase::Joined);
    auto cancel = Bound(state);
    Check(state, "an operation never broadcast can cancel only after native cleanup",
        !CancelUnbroadcastNativeLaunch(cancel, Binding(), false) &&
        CancelUnbroadcastNativeLaunch(cancel, Binding(), true) && cancel.phase == NativeLaunchPhase::Cancelled);
    auto retried = Bound(state);
    const auto first = Binding();
    Check(state, "a cancelled freeze reopens only under a later epoch while the target is still native ready",
        !RebindUnclaimedNativeLaunch(retried, first, first.epoch, true) &&
        !RebindUnclaimedNativeLaunch(retried, first, first.epoch + 1, false) && retried.binding.epoch == first.epoch);
    auto foreign = first; foreign.attempt++;
    Check(state, "a stale owner cannot reopen the freeze",
        !RebindUnclaimedNativeLaunch(retried, foreign, first.epoch + 1, true) && retried.binding.epoch == first.epoch);
    auto next = first; next.epoch++;
    Check(state, "the reopened freeze keeps its prepared attempt and retires the cancelled epoch",
        RebindUnclaimedNativeLaunch(retried, first, next.epoch, true) && retried.phase == NativeLaunchPhase::Bound &&
        retried.binding.attempt == first.attempt && IsNativeLaunchOwner(retried, next) && !IsNativeLaunchOwner(retried, first));
    for (const auto phase : {NativeLaunchPhase::Armed, NativeLaunchPhase::Rejected, NativeLaunchPhase::ResumeReady,
            NativeLaunchPhase::NativeReturned, NativeLaunchPhase::Failed}) {
        auto entered = Bound(state);
        entered.phase = phase;
        Check(state, "an attempt whose frame was invoked can never be reopened",
            !RebindUnclaimedNativeLaunch(entered, first, next.epoch, true) && entered.binding.epoch == first.epoch);
    }
    auto late = Armed(state);
    FailNativeLaunch(late, Binding());
    Check(state, "late failure cannot fabricate native return or join",
        late.phase == NativeLaunchPhase::Failed &&
        !CompleteNativeLaunchNativeReturn(late, Binding(), true) &&
        !CompleteJoinedNativeLaunch(late, Binding(), true));
}
void CheckRecoveredReturn(TestState& state) {
    auto recovery = Armed(state);
    recovery.phase = NativeLaunchPhase::Recovering;
    Check(state, "recovery cannot use the ordinary early VMfail return receipt",
        !CompleteNativeLaunchNativeReturn(recovery, Binding(), true));
    Check(state, "recovery requires the actual returned native release proof",
        !CompleteRecoveredNativeLaunchReturn(recovery, Binding(), false) &&
        recovery.phase == NativeLaunchPhase::Recovering);
    auto foreign = Binding(); ++foreign.attempt;
    Check(state, "a different recovery attempt cannot publish native return",
        !CompleteRecoveredNativeLaunchReturn(recovery, foreign, true));
    for (const auto phase : {NativeLaunchPhase::Bound, NativeLaunchPhase::Armed,
            NativeLaunchPhase::Failed, NativeLaunchPhase::ResumeReady, NativeLaunchPhase::GuestReturned}) {
        auto wrong = recovery; wrong.phase = phase;
        Check(state, "a recovered token cannot relabel another startup phase",
            !CompleteRecoveredNativeLaunchReturn(wrong, Binding(), true) && wrong.phase == phase);
    }
    Check(state, "a verified real recovery return produces a distinct native failure",
        CompleteRecoveredNativeLaunchReturn(recovery, Binding(), true) &&
        recovery.phase == NativeLaunchPhase::NativeReturned && recovery.result == NativeLaunchResult::NativeFailure);
    Check(state, "the recovery return is consumed once",
        !CompleteRecoveredNativeLaunchReturn(recovery, Binding(), true));
    Check(state, "a recovered failure still requires the actual broadcast join",
        !CompleteJoinedNativeLaunch(recovery, Binding(), false) && recovery.phase == NativeLaunchPhase::NativeReturned);
    Check(state, "joined recovery cannot become a successful Windows guest",
        !CompleteJoinedNativeLaunch(recovery, Binding(), true) && recovery.phase == NativeLaunchPhase::Joined);
}
void CheckEligibility(TestState& state) {
    const NativeLaunchCpuEligibility target{true, true, false, false, true, true, true};
    const NativeLaunchCpuEligibility native{false, false, true, false, false, true, true};
    const NativeLaunchCpuEligibility guest{false, false, false, true, true, true, true};
    for (const auto& valid : {target, native, guest}) {
        Check(state, "prepared target and confirmed native or guest peers are eligible", IsNativeLaunchCpuEligible(valid));
        auto busy = valid; busy.reusable = false;
        Check(state, "pending nested or NMI state denies every CPU class", !IsNativeLaunchCpuEligible(busy));
        auto fault = valid; fault.diagnostics_clean = false;
        Check(state, "a committed fatal or VMX failure denies every CPU class", !IsNativeLaunchCpuEligible(fault));
    }
    for (u32 field = 0; field < 4; ++field) {
        auto invalid = target;
        if (field == 0) invalid.prepared = false;
        if (field == 1) invalid.vmcs_active = false;
        if (field == 2) invalid.native_released = true;
        if (field == 3) invalid.guest_active = true;
        Check(state, "the target requires the exclusive prepared native owner", !IsNativeLaunchCpuEligible(invalid));
    }
    auto conflicting = native; conflicting.vmcs_active = true;
    Check(state, "native release cannot coexist with an active VMCS", !IsNativeLaunchCpuEligible(conflicting));
    auto preparing_peer = target; preparing_peer.target = false;
    Check(state, "another prepared or starting CPU cannot enter the broadcast", !IsNativeLaunchCpuEligible(preparing_peer));
}
void CheckBoundaries(TestState& state) {
    for (u32 field = 0; field < 10; ++field) {
        auto binding = Binding();
        if (field == 0) binding.owner = 0;
        if (field == 1) binding.vmcs++;
        if (field == 2) binding.vmcs = 1ULL << 52;
        if (field == 3) binding.root_frame = 0;
        if (field == 4) binding.root_frame++;
        if (field == 5) binding.epoch = 0;
        if (field == 6) binding.attempt = 0;
        if (field == 7) binding.cpu = binding.cpu_count;
        if (field == 8) binding.cpu_count = 65;
        if (field == 9) binding.work_generation = 0;
        NativeLaunchRecord record;
        Check(state, "invalid binding fields leave an idle record unclaimed",
            !BeginNativeLaunch(record, binding, true) && record.phase == NativeLaunchPhase::Idle);
    }
    auto sequence_zero = Bound(state); auto source = Frame(); source.root_sequence = 0;
    auto exit = Exit(); exit.root_sequence = 0;
    Check(state, "a valid Root01 sequence of zero remains supported",
        ArmNativeLaunch(sequence_zero, Binding(), source) &&
        ObserveNativeLaunchExit(sequence_zero, Binding(), exit) == NativeLaunchObservation::Observed);
    auto exhausted = Bound(state); source = Frame(); source.baseline_exits = 0x7FFFFFFFULL;
    Check(state, "the signed exit counter must have room for a positive receipt",
        !ArmNativeLaunch(exhausted, Binding(), source));
    for (const bool epoch_new : {false, true}) {
        auto record = Bound(state);
        Check(state, "native cleanup and join complete a failed attempt",
            CompleteNativeLaunchNativeReturn(record, Binding(), true) &&
            !CompleteJoinedNativeLaunch(record, Binding(), true) && record.phase == NativeLaunchPhase::Joined);
        auto next = Binding();
        if (epoch_new) next.epoch++; else next.attempt++;
        Check(state, "a new epoch cannot replay an old attempt or vice versa", !BeginNativeLaunch(record, next, true));
        next.epoch = Binding().epoch + 1; next.attempt = Binding().attempt + 1;
        Check(state, "native failure can retry with both fresh identities", BeginNativeLaunch(record, next, true));
    }
    auto ready = Ready(state); auto nmi = Exit(); nmi.reason = 0;
    Check(state, "NMI and repeated CPUID after resume readiness do not consume it again",
        ObserveNativeLaunchExit(ready, Binding(), nmi) == NativeLaunchObservation::Ignored &&
        ObserveNativeLaunchExit(ready, Binding(), Exit()) == NativeLaunchObservation::Ignored &&
        ready.phase == NativeLaunchPhase::ResumeReady);
}
}  // namespace

void RunNativeLaunchCommitContract(TestState& state) {
    CheckStacks(state);
    CheckReturnAndJoin(state);
    CheckIdentityAndExit(state);
    CheckCancellation(state);
    CheckRecoveredReturn(state);
    CheckEligibility(state);
    CheckBoundaries(state);
}
}  // namespace knhv_tests
