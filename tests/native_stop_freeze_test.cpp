#include "test_support.h"
#include "knhv_native_stop_freeze.h"

#include <array>
#include <atomic>
#include <chrono>
#include <thread>
#include <vector>

namespace knhv_tests {
namespace {
using namespace knhv;
using Slot = NativeStopFreezeSlot;
using Phase = NativeStopFreezePhase;
constexpr auto kSlots = static_cast<size_t>(Slot::Count);

struct Freeze {
    std::array<std::atomic<u64>, kSlots> slots{};
    std::array<std::atomic<bool>, 64> eligible{};
    std::array<std::atomic<bool>, 64> native_peer{}, launched{}, guest_active{};
    std::array<std::atomic<u32>, 64> checks{};
    std::atomic<bool> expired{false}, hold_return{false}, may_return{false};
    std::atomic<bool> stop_entered{false}, held_inside{false}, native{true};
    std::atomic<u32> calls{0}, called_cpu{~u32{0}};
    std::atomic<u32> broadcasts{0};
    u32 change_before_broadcast = ~u32{0};
    Freeze() {
        for (auto& value : eligible) value.store(true);
        for (auto& value : launched) value.store(true);
        for (auto& value : guest_active) value.store(true);
    }
};

struct Ops {
    Freeze& freeze;
    u32 current;
    bool identity = true;
    u64 Read(Slot slot) const { return freeze.slots[static_cast<size_t>(slot)].load(); }
    void Write(Slot slot, u64 value) { freeze.slots[static_cast<size_t>(slot)].store(value); }
    u64 CompareExchange(Slot slot, u64 desired, u64 expected) {
        freeze.slots[static_cast<size_t>(slot)].compare_exchange_strong(expected, desired);
        return expected;
    }
    u64 Or(Slot slot, u64 value) { return freeze.slots[static_cast<size_t>(slot)].fetch_or(value); }
    bool Identity(u32 cpu) const { return identity && cpu == current && cpu < 64; }
    bool Eligible(u32 cpu) {
        ++freeze.checks[cpu];
        return IsNativeStopFreezeCpuEligible(freeze.eligible[cpu].load(), freeze.native_peer[cpu].load(),
            freeze.launched[cpu].load(), freeze.guest_active[cpu].load());
    }
    bool Expired() const { return freeze.expired.load(); }
    void Pause() const { std::this_thread::yield(); }
    void Broadcast(u64 epoch);
    bool Stop(u32 cpu) {
        ++freeze.calls;
        freeze.called_cpu.store(cpu);
        u64 epoch = 0;
        freeze.held_inside.store(ReadNativeStopFreezeEpoch(*this, cpu, true, epoch) &&
            epoch == Read(Slot::Epoch));
        freeze.stop_entered.store(true);
        while (freeze.hold_return.load() && !freeze.may_return.load()) Pause();
        return freeze.native.load();
    }
};

u64 Value(Phase phase) { return static_cast<u64>(phase); }
NativeStopFreezePlan Plan(u32 count = 4, u32 target = 2, u64 epoch = 1) {
    return {epoch, count, target, NativeStopFreezeMask(count)};
}

template <typename Predicate>
bool Wait(Predicate predicate) {
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(3);
    while (!predicate()) {
        if (std::chrono::steady_clock::now() >= deadline) return false;
        std::this_thread::yield();
    }
    return true;
}

std::vector<std::thread> Start(Freeze& freeze, const NativeStopFreezePlan& plan) {
    std::vector<std::thread> threads;
    for (u32 cpu = 0; cpu < plan.cpu_count; ++cpu) {
        threads.emplace_back([&freeze, plan, cpu] {
            Ops ops{freeze, cpu};
            RunNativeStopFreezeParticipant(ops, plan.epoch, cpu);
        });
    }
    return threads;
}

void Join(std::vector<std::thread>& threads) { for (auto& thread : threads) thread.join(); }

void Ops::Broadcast(u64 epoch) {
    ++freeze.broadcasts;
    if (freeze.change_before_broadcast < 64) freeze.eligible[freeze.change_before_broadcast].store(false);
    auto plan = ReadNativeStopFreezePlan(*this);
    plan.epoch = epoch;
    auto threads = Start(freeze, plan);
    Join(threads);
}

void CheckSuccessfulFreeze(TestState& state, u32 count, u32 target, bool native) {
    Freeze freeze;
    freeze.native.store(native);
    for (u32 cpu = 0; cpu < count; ++cpu) {
        if (cpu == target || (cpu & 1U) != 0) continue;
        freeze.native_peer[cpu].store(true);
        freeze.launched[cpu].store(false);
        freeze.guest_active[cpu].store(false);
    }
    Ops ops{freeze, target};
    const auto plan = Plan(count, target);
    const bool began = BeginNativeStopFreeze(ops, plan);
    Check(state, "a valid fixed-target freeze begins", began);
    if (!began) return;
    u64 epoch = 0x1234;
    Check(state, "gathering cannot lend a live freeze epoch",
        !ReadNativeStopFreezeEpoch(ops, target, true, epoch) && epoch == 0x1234);
    auto threads = Start(freeze, plan);
    Join(threads);
    Check(state, "only the fixed coordinator calls stop once after all arrivals",
        freeze.calls.load() == 1 && freeze.called_cpu.load() == target &&
        ops.Read(Slot::Arrived) == plan.expected && ops.Read(Slot::Eligible) == plan.expected);
    Check(state, "every participant including already native peers rechecks release eligibility",
        [&] { for (u32 cpu = 0; cpu < count; ++cpu) if (freeze.checks[cpu].load() != 1) return false; return true; }());
    Check(state, "the actual stop callback observes its live claimed epoch", freeze.held_inside.load());
    Check(state, "callback return alone leaves the freeze unjoined",
        ops.Read(Slot::Phase) == Value(Phase::Returned) && !CompleteJoinedNativeStopFreeze(ops, false));
    Check(state, "a completed IPI join reports only a confirmed native stop",
        CompleteJoinedNativeStopFreeze(ops, true) == native && ops.Read(Slot::Phase) == Value(Phase::Joined));
    Check(state, "returned and joined epochs cannot authorize another preflight",
        !ReadNativeStopFreezeEpoch(ops, target, true, epoch));
}

void CheckHeldCallback(TestState& state) {
    Freeze freeze;
    freeze.hold_return.store(true);
    const auto plan = Plan();
    Ops ops{freeze, plan.target};
    const bool began = BeginNativeStopFreeze(ops, plan);
    Check(state, "held-callback freeze begins", began);
    if (!began) return;
    auto threads = Start(freeze, plan);
    const bool entered = Wait([&] { return freeze.stop_entered.load(); });
    Check(state, "the coordinator enters the actual stop callback", entered);
    freeze.expired.store(true);
    for (u32 iteration = 0; iteration < 1000; ++iteration) std::this_thread::yield();
    u64 epoch = 0;
    Check(state, "a claimed deadline never releases peers before the callback returns",
        entered && ops.Read(Slot::Phase) == Value(Phase::Claimed) &&
        ops.Read(Slot::Departed) == 0 && !CompleteJoinedNativeStopFreeze(ops, true));
    Check(state, "only the coordinator at IPI level can borrow the held epoch",
        ReadNativeStopFreezeEpoch(ops, plan.target, true, epoch) && epoch == plan.epoch &&
        !ReadNativeStopFreezeEpoch(ops, plan.target, false, epoch) &&
        !ReadNativeStopFreezeEpoch(ops, 0, true, epoch));
    freeze.may_return.store(true);
    Join(threads);
    Check(state, "all callbacks drain after the true return and can then join",
        ops.Read(Slot::CallbackReturned) == 1 && ops.Read(Slot::Departed) == plan.expected &&
        CompleteJoinedNativeStopFreeze(ops, true));
}

void CheckCancellation(TestState& state, bool timeout, bool duplicate, bool invalid_cpu) {
    Freeze freeze;
    const auto plan = Plan(2, 1);
    Ops ops{freeze, 0};
    const bool began = BeginNativeStopFreeze(ops, plan);
    Check(state, "cancellable freeze begins", began);
    if (!began) return;
    if (timeout) freeze.expired.store(true);
    if (!timeout && !duplicate && !invalid_cpu) freeze.eligible[0].store(false);
    std::thread first([&] { RunNativeStopFreezeParticipant(ops, plan.epoch, 0); });
    if (duplicate || invalid_cpu) {
        const bool arrived = Wait([&] { return (ops.Read(Slot::Arrived) & 1) != 0; });
        Check(state, "the original participant publishes arrival before a competing callback", arrived);
        Ops second{freeze, invalid_cpu ? 64U : 0U};
        RunNativeStopFreezeParticipant(second, plan.epoch, invalid_cpu ? 64U : 0U);
    }
    first.join();
    Ops coordinator{freeze, 1};
    RunNativeStopFreezeParticipant(coordinator, plan.epoch, 1);
    Check(state, "preclaim deadline ineligible duplicate or invalid CPU cancels without stop",
        ops.Read(Slot::Phase) == Value(Phase::Cancelled) && freeze.calls.load() == 0);
    Check(state, "cancelled callbacks require the real join and never report native success",
        !CompleteJoinedNativeStopFreeze(ops, false) && !CompleteJoinedNativeStopFreeze(ops, true) &&
        ops.Read(Slot::Phase) == Value(Phase::Joined));
}

void CheckInvalidPlans(TestState& state) {
    for (const auto& plan : {Plan(0, 0), Plan(65, 0), Plan(2, 2), Plan(2, 1, 0),
        NativeStopFreezePlan{1, 2, 1, 1}}) {
        Freeze freeze;
        Ops ops{freeze, 0};
        Check(state, "invalid count target epoch or mask cannot publish a freeze",
            !BeginNativeStopFreeze(ops, plan) && ops.Read(Slot::Phase) == Value(Phase::Idle));
    }
    Freeze freeze;
    Ops ops{freeze, 0};
    Check(state, "the 64-CPU mask has no undefined shift", NativeStopFreezeMask(64) == ~u64{0});
    const bool began = BeginNativeStopFreeze(ops, Plan(1, 0));
    Check(state, "a new session rejects concurrent initialization", began && !BeginNativeStopFreeze(ops, Plan(1, 0, 2)));
    if (!began) return;
    RunNativeStopFreezeParticipant(ops, 1, 0);
    Check(state, "the drained first session completes", CompleteJoinedNativeStopFreeze(ops, true));
    Check(state, "a strictly newer epoch can begin after join", BeginNativeStopFreeze(ops, Plan(1, 0, 2)));
    RunNativeStopFreezeParticipant(ops, 1, 0);
    Check(state, "a stale callback cannot cancel or enter the new epoch",
        ops.Read(Slot::Phase) == Value(Phase::Gathering) && freeze.calls.load() == 1);
    RunNativeStopFreezeParticipant(ops, 2, 0);
    Check(state, "the new epoch owns exactly one new stop", CompleteJoinedNativeStopFreeze(ops, true) && freeze.calls.load() == 2);
    Check(state, "an old epoch cannot be reused", !BeginNativeStopFreeze(ops, Plan(1, 0, 2)));
    Check(state, "the last representable epoch remains usable", BeginNativeStopFreeze(ops, Plan(1, 0, ~u64{0})));
    RunNativeStopFreezeParticipant(ops, ~u64{0}, 0);
    Check(state, "the final epoch drains normally", CompleteJoinedNativeStopFreeze(ops, true));
    Check(state, "an exhausted epoch never wraps to zero or one",
        !BeginNativeStopFreeze(ops, Plan(1, 0, 0)) && !BeginNativeStopFreeze(ops, Plan(1, 0, 1)));
}

void CheckEligibility(TestState& state) {
    for (u32 flags = 0; flags < 16; ++flags) {
        const bool nested = (flags & 1U) != 0, native = (flags & 2U) != 0;
        const bool launched = (flags & 4U) != 0, active = (flags & 8U) != 0;
        const bool expected = flags == 3 || flags == 7 || flags == 11 || flags == 13 || flags == 15;
        Check(state, "only released nested owners with native receipts or active launched continuations can freeze",
            IsNativeStopFreezeCpuEligible(nested, native, launched, active) == expected);
    }
}

void CheckConcurrentBegin(TestState& state) {
    Freeze freeze;
    std::atomic<bool> start{false};
    std::atomic<u32> winners{0};
    std::vector<std::thread> threads;
    for (u32 contender = 0; contender < 8; ++contender) {
        threads.emplace_back([&, contender] {
            Ops ops{freeze, 0};
            while (!start.load()) std::this_thread::yield();
            if (BeginNativeStopFreeze(ops, Plan(1, 0, contender + 1))) ++winners;
        });
    }
    start.store(true);
    Join(threads);
    Ops ops{freeze, 0};
    const auto plan = ReadNativeStopFreezePlan(ops);
    Check(state, "concurrent setup admits exactly one immutable epoch", winners.load() == 1 && IsNativeStopFreezePlanValid(plan));
    RunNativeStopFreezeParticipant(ops, plan.epoch, 0);
    Check(state, "the single winning setup has one complete callback", CompleteJoinedNativeStopFreeze(ops, true) && freeze.calls.load() == 1);
}

void CheckPreIpiEligibility(TestState& state) {
    const auto plan = Plan();
    for (const std::string_view rejected : {"Parked", "Starting", "VmxOn", "TearingDown",
        "Stopped without native receipt", "Failed without native receipt"}) {
        for (u32 cpu = 0; cpu < plan.cpu_count; ++cpu) {
            Freeze freeze;
            freeze.launched[cpu].store(false);
            freeze.guest_active[cpu].store(false);
            Ops ops{freeze, plan.target};
            const bool result = RunEligibleNativeStopFreeze(ops, plan);
            Check(state, "known nonresponsive owners reject before invoking the IPI API",
                !result && freeze.broadcasts.load() == 0 && freeze.calls.load() == 0 &&
                ops.Read(Slot::Phase) == Value(Phase::Idle), rejected);
        }
    }
    for (const std::string_view released : {"Stopped with native receipt", "Failed with native receipt"}) {
        Freeze freeze;
        for (u32 cpu = 0; cpu < plan.cpu_count; ++cpu) {
            if (cpu == plan.target) continue;
            freeze.native_peer[cpu].store(true);
            freeze.launched[cpu].store(false);
            freeze.guest_active[cpu].store(false);
        }
        Ops ops{freeze, plan.target};
        Check(state, "confirmed native participants may join the live target freeze",
            RunEligibleNativeStopFreeze(ops, plan) && freeze.broadcasts.load() == 1 &&
            freeze.calls.load() == 1 && ops.Read(Slot::Phase) == Value(Phase::Joined), released);
        Check(state, "pre-IPI inspection preserves each callback eligibility recheck",
            [&] { for (u32 cpu = 0; cpu < plan.cpu_count; ++cpu) if (freeze.checks[cpu].load() != 2) return false; return true; }());
    }
    Freeze changed;
    changed.change_before_broadcast = 0;
    Ops ops{changed, plan.target};
    Check(state, "eligibility changing after inspection still cancels inside the callback",
        !RunEligibleNativeStopFreeze(ops, plan) && changed.broadcasts.load() == 1 && changed.calls.load() == 0 &&
        ops.Read(Slot::Phase) == Value(Phase::Joined));
}
}  // namespace

void RunNativeStopFreezeContract(TestState& state) {
    CheckInvalidPlans(state);
    CheckEligibility(state);
    CheckConcurrentBegin(state);
    CheckSuccessfulFreeze(state, 1, 0, true);
    CheckSuccessfulFreeze(state, 4, 2, true);
    CheckSuccessfulFreeze(state, 64, 63, true);
    CheckSuccessfulFreeze(state, 4, 1, false);
    CheckHeldCallback(state);
    CheckCancellation(state, true, false, false);
    CheckCancellation(state, false, false, false);
    CheckCancellation(state, false, true, false);
    CheckCancellation(state, false, false, true);
    CheckPreIpiEligibility(state);
}

}  // namespace knhv_tests
