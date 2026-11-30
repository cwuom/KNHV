#include "test_support.h"
#include "knhv_native_cpu_freeze.h"
#include "knhv_native_stop_freeze.h"

#include <array>
#include <atomic>
#include <chrono>
#include <cstddef>
#include <thread>
#include <type_traits>
#include <vector>

namespace knhv_tests {
namespace {
using namespace knhv;
using Slot = NativeCpuFreezeSlot;
using Phase = NativeCpuFreezePhase;
constexpr auto kSlots = static_cast<size_t>(Slot::Count);
static_assert(!std::is_same_v<NativeCpuFreezePhase, NativeStopFreezePhase>);
static_assert(!std::is_same_v<NativeCpuFreezeSlot, NativeStopFreezeSlot>);
static_assert(!std::is_same_v<NativeCpuFreezePlan, NativeStopFreezePlan>);
static_assert(sizeof(NativeCpuFreezePlan) == sizeof(NativeStopFreezePlan));
static_assert(alignof(NativeCpuFreezePlan) == alignof(NativeStopFreezePlan));
static_assert(offsetof(NativeCpuFreezePlan, epoch) == offsetof(NativeStopFreezePlan, epoch));
static_assert(offsetof(NativeCpuFreezePlan, cpu_count) == offsetof(NativeStopFreezePlan, cpu_count));
static_assert(offsetof(NativeCpuFreezePlan, target) == offsetof(NativeStopFreezePlan, target));
static_assert(offsetof(NativeCpuFreezePlan, expected) == offsetof(NativeStopFreezePlan, expected));
static_assert(static_cast<u32>(Slot::OperationSucceeded) == static_cast<u32>(NativeStopFreezeSlot::NativeReleased));
static_assert(static_cast<u32>(Slot::Count) == static_cast<u32>(NativeStopFreezeSlot::Count));

u64 Value(Phase phase) { return static_cast<u64>(phase); }
NativeCpuFreezePlan Plan(u32 count = 4, u32 target = 2, u64 epoch = 1) {
    return {epoch, count, target, NativeCpuFreezeMask(count)};
}

struct Freeze {
    std::array<std::atomic<u64>, kSlots> slots{};
    std::array<std::atomic<bool>, 64> eligible{};
    std::array<std::atomic<u32>, 64> checks{};
    std::atomic<bool> expired{false}, result{true};
    std::atomic<bool> hold_operation{false}, release_operation{false}, entered{false}, held_epoch{false};
    std::atomic<bool> hold_broadcast{false}, release_broadcast{false}, callbacks_joined{false}, broadcast_returned{false};
    std::atomic<u32> calls{0}, broadcasts{0}, operation_cpu{~u32{0}};
    std::atomic<u64> effect{0};
    u32 change_before_broadcast = ~u32{0};
    Freeze() { for (auto& value : eligible) value.store(true); }
};

struct Ops {
    Freeze& state;
    u32 current;
    u64 Read(Slot slot) const { return state.slots[static_cast<size_t>(slot)].load(); }
    void Write(Slot slot, u64 value) { state.slots[static_cast<size_t>(slot)].store(value); }
    u64 CompareExchange(Slot slot, u64 desired, u64 expected) {
        state.slots[static_cast<size_t>(slot)].compare_exchange_strong(expected, desired);
        return expected;
    }
    u64 Or(Slot slot, u64 value) { return state.slots[static_cast<size_t>(slot)].fetch_or(value); }
    bool Identity(u32 cpu) const { return cpu == current && cpu < 64; }
    bool Eligible(u32 cpu) { ++state.checks[cpu]; return state.eligible[cpu].load(); }
    bool Expired() const { return state.expired.load(); }
    void Pause() const { std::this_thread::yield(); }
    void Broadcast(u64 epoch);
    bool Operation(u32 cpu) {
        ++state.calls; state.operation_cpu.store(cpu);
        u64 epoch = 0;
        state.held_epoch.store(ReadNativeCpuFreezeEpoch(*this, cpu, true, epoch) && epoch == Read(Slot::Epoch));
        state.entered.store(true);
        while (state.hold_operation.load() && !state.release_operation.load()) Pause();
        state.effect.fetch_add(0x100U + cpu);
        return state.result.load();
    }
};

template <typename Predicate>
bool Wait(Predicate predicate) {
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(3);
    while (!predicate()) {
        if (std::chrono::steady_clock::now() >= deadline) return false;
        std::this_thread::yield();
    }
    return true;
}
void Ops::Broadcast(u64 epoch) {
    ++state.broadcasts;
    if (state.change_before_broadcast < 64) state.eligible[state.change_before_broadcast].store(false);
    const auto plan = ReadNativeCpuFreezePlan(*this);
    std::vector<std::thread> workers;
    for (u32 cpu = 0; cpu < plan.cpu_count; ++cpu) {
        workers.emplace_back([&, cpu] { Ops peer{state, cpu}; RunNativeCpuFreezeParticipant(peer, epoch, cpu); });
    }
    for (auto& worker : workers) worker.join();
    state.callbacks_joined.store(true);
    while (state.hold_broadcast.load() && !state.release_broadcast.load()) Pause();
    state.broadcast_returned.store(true);
}

void CheckOrdinalContract(TestState& test) {
    const NativeStopFreezePhase stop_phases[] = {NativeStopFreezePhase::Idle, NativeStopFreezePhase::Preparing,
        NativeStopFreezePhase::Gathering, NativeStopFreezePhase::Claimed, NativeStopFreezePhase::Returned,
        NativeStopFreezePhase::Cancelled, NativeStopFreezePhase::Joined};
    const NativeStopFreezeSlot stop_slots[] = {NativeStopFreezeSlot::Phase, NativeStopFreezeSlot::Epoch,
        NativeStopFreezeSlot::CpuCount, NativeStopFreezeSlot::Target, NativeStopFreezeSlot::Expected,
        NativeStopFreezeSlot::Arrived, NativeStopFreezeSlot::Eligible, NativeStopFreezeSlot::Departed,
        NativeStopFreezeSlot::CallbackReturned, NativeStopFreezeSlot::NativeReleased, NativeStopFreezeSlot::Count};
    for (u32 index = 0; index < 7; ++index)
        Check(test, "stop phase ordinals remain ABI stable", static_cast<u64>(stop_phases[index]) == index);
    for (u32 index = 0; index < 11; ++index)
        Check(test, "stop slot ordinals remain ABI stable", static_cast<u32>(stop_slots[index]) == index);
}

void CheckOperationResults(TestState& test, u32 count, u32 target) {
    Freeze state;
    Ops ops{state, target};
    u64 expected_effect = 0;
    for (u64 epoch = 1; epoch <= 4; ++epoch) {
        const bool result = (epoch & 1U) != 0;
        state.result.store(result);
        const bool actual = RunEligibleNativeCpuFreeze(ops, Plan(count, target, epoch));
        expected_effect += 0x100U + target;
        Check(test, "a generic operation runs once on its fixed coordinator regardless of boolean result",
            state.calls.load() == epoch && state.operation_cpu.load() == target && state.effect.load() == expected_effect);
        Check(test, "false operation returns release callbacks and report failure after a real join",
            actual == result && state.broadcasts.load() == epoch && state.callbacks_joined.load() &&
            state.broadcast_returned.load() && ops.Read(Slot::Phase) == Value(Phase::Joined) &&
            ops.Read(Slot::Departed) == NativeCpuFreezeMask(count) && ops.Read(Slot::CallbackReturned) == 1 &&
            ops.Read(Slot::OperationSucceeded) == (result ? 1U : 0U));
        Check(test, "operation observes its live epoch and each callback rechecks all prechecked eligibility",
            state.held_epoch.load() && [&] { for (u32 cpu = 0; cpu < count; ++cpu)
                if (state.checks[cpu].load() != epoch * 2) return false; return true; }());
        u64 borrowed = 0x1234;
        Check(test, "joined operations cannot lend a held epoch",
            !ReadNativeCpuFreezeEpoch(ops, target, true, borrowed) && borrowed == 0x1234);
    }
}

void CheckReturnAndJoin(TestState& test) {
    Freeze state;
    state.hold_operation.store(true); state.hold_broadcast.store(true);
    Ops ops{state, 2};
    const auto plan = Plan();
    const bool began = BeginNativeCpuFreeze(ops, plan);
    Check(test, "the held generic operation begins", began);
    if (!began) return;
    std::thread caller([&] { ops.Broadcast(plan.epoch); });
    const bool entered = Wait([&] { return state.entered.load(); });
    state.expired.store(true);
    for (u32 iteration = 0; iteration < 1000; ++iteration) std::this_thread::yield();
    u64 epoch = 0;
    Check(test, "claim ownership prevents deadline release until Operation actually returns",
        entered && ops.Read(Slot::Phase) == Value(Phase::Claimed) && ops.Read(Slot::Departed) == 0 && state.effect.load() == 0);
    Check(test, "held epochs require matching target CPU and IPI context",
        ReadNativeCpuFreezeEpoch(ops, 2, true, epoch) && epoch == plan.epoch &&
        !ReadNativeCpuFreezeEpoch(ops, 1, true, epoch) && !ReadNativeCpuFreezeEpoch(ops, 2, false, epoch));
    Ops foreign{state, 0};
    Check(test, "matching a target argument cannot replace the callback current-CPU identity",
        !ReadNativeCpuFreezeEpoch(foreign, 2, true, epoch));
    state.release_operation.store(true);
    const bool drained = Wait([&] { return state.callbacks_joined.load(); });
    Check(test, "actual callback return precedes broadcast return and join publication",
        drained && ops.Read(Slot::Phase) == Value(Phase::Returned) && ops.Read(Slot::CallbackReturned) == 1 &&
        ops.Read(Slot::Departed) == plan.expected && !state.broadcast_returned.load() &&
        !CompleteJoinedNativeCpuFreeze(ops, false));
    state.release_broadcast.store(true);
    caller.join();
    Check(test, "the completed broadcast may certify join and report the operation result",
        state.broadcast_returned.load() && CompleteJoinedNativeCpuFreeze(ops, true));
}

void CheckTopLevelJoinAndIsolation(TestState& test) {
    Freeze first;
    first.hold_broadcast.store(true);
    Ops ops{first, 2};
    std::atomic<bool> done{false}, result{false};
    std::thread caller([&] { result.store(RunEligibleNativeCpuFreeze(ops, Plan())); done.store(true); });
    const bool drained = Wait([&] { return first.callbacks_joined.load(); });
    Check(test, "RunEligible keeps Returned after all callbacks drain while Broadcast has not returned",
        drained && !done.load() && !first.broadcast_returned.load() &&
        ops.Read(Slot::Phase) == Value(Phase::Returned));
    Freeze second;
    Ops independent{second, 0};
    u64 epoch = 0;
    Check(test, "an independent barrier instance does not inherit another operation's epoch",
        !ReadNativeCpuFreezeEpoch(independent, 0, true, epoch) && independent.Read(Slot::Epoch) == 0);
    Check(test, "independent instances can complete their own same-numbered epochs",
        RunEligibleNativeCpuFreeze(independent, Plan(1,0,1)) && second.calls.load() == 1 &&
        ops.Read(Slot::Phase) == Value(Phase::Returned) && !done.load());
    first.release_broadcast.store(true);
    caller.join();
    Check(test, "only the actual Broadcast return lets RunEligible publish Joined",
        first.broadcast_returned.load() && done.load() && result.load() &&
        ops.Read(Slot::Phase) == Value(Phase::Joined));
}

void CheckPrecheckAndCancellation(TestState& test) {
    for (u32 cpu = 0; cpu < 4; ++cpu) {
        Freeze state; state.eligible[cpu].store(false); Ops ops{state, 2};
        Check(test, "generic pre-barrier eligibility prevents invocation before any owner publication",
            !RunEligibleNativeCpuFreeze(ops, Plan()) && state.broadcasts.load() == 0 && state.calls.load() == 0 &&
            ops.Read(Slot::Phase) == Value(Phase::Idle));
    }
    for (const bool deadline : {false, true}) {
        Freeze state; Ops ops{state, 2};
        state.change_before_broadcast = deadline ? ~u32{0} : 1U;
        state.expired.store(deadline);
        Check(test, "changed eligibility or a preclaim deadline cancels with a drained broadcast and no operation",
            !RunEligibleNativeCpuFreeze(ops, Plan()) && state.broadcasts.load() == 1 && state.calls.load() == 0 &&
            state.callbacks_joined.load() && ops.Read(Slot::Phase) == Value(Phase::Joined));
    }
    for (const u32 extra_cpu : {0U, 64U}) {
        Freeze state; Ops ops{state, 2}; const auto plan = Plan();
        const bool began = BeginNativeCpuFreeze(ops, plan);
        Check(test, "duplicate or foreign-CPU scenario begins", began);
        if (!began) continue;
        std::thread first([&] { Ops peer{state, 0}; RunNativeCpuFreezeParticipant(peer, plan.epoch, 0); });
        const bool arrived = Wait([&] { return (ops.Read(Slot::Arrived) & 1U) != 0; });
        Ops duplicate{state, extra_cpu};
        RunNativeCpuFreezeParticipant(duplicate, plan.epoch, extra_cpu);
        first.join();
        for (u32 cpu = 1; cpu < plan.cpu_count; ++cpu) { Ops peer{state, cpu}; RunNativeCpuFreezeParticipant(peer, plan.epoch, cpu); }
        Check(test, "duplicate and out-of-range callbacks cannot claim or execute the operation",
            arrived && state.calls.load() == 0 && ops.Read(Slot::Phase) == Value(Phase::Cancelled) &&
            !CompleteJoinedNativeCpuFreeze(ops, true) && ops.Read(Slot::Phase) == Value(Phase::Joined));
    }
}

void CheckEpochsAndPlans(TestState& test) {
    for (const auto& plan : {Plan(0,0), Plan(65,0), Plan(2,2), Plan(2,0,0), NativeCpuFreezePlan{1,2,0,1}}) {
        Freeze state; Ops ops{state, 0};
        Check(test, "malformed generic plans never run a broadcast",
            !RunEligibleNativeCpuFreeze(ops, plan) && state.broadcasts.load() == 0 && ops.Read(Slot::Phase) == Value(Phase::Idle));
    }
    Freeze state; Ops ops{state, 0};
    Check(test, "generic CPU64 mask is exact and bounded", NativeCpuFreezeMask(64) == ~u64{0} && NativeCpuFreezeMask(65) == 0);
    const bool began = BeginNativeCpuFreeze(ops, Plan(1,0,2));
    Check(test, "a live epoch rejects concurrent initialization", began && !BeginNativeCpuFreeze(ops, Plan(1,0,3)));
    if (!began) return;
    RunNativeCpuFreezeParticipant(ops, 1, 0);
    Check(test, "a stale callback cannot claim or cancel a current epoch", state.calls.load() == 0 && ops.Read(Slot::Phase) == Value(Phase::Gathering));
    RunNativeCpuFreezeParticipant(ops, 2, 0);
    Check(test, "a matching epoch returns and drains normally", CompleteJoinedNativeCpuFreeze(ops, true));
    Check(test, "completed epochs cannot be reused", !BeginNativeCpuFreeze(ops, Plan(1,0,2)));
    Check(test, "the final epoch remains usable", RunEligibleNativeCpuFreeze(ops, Plan(1,0,~u64{0})));
    Check(test, "epoch exhaustion cannot wrap to zero or one", !BeginNativeCpuFreeze(ops, Plan(1,0,0)) && !BeginNativeCpuFreeze(ops, Plan(1,0,1)));
}
}  // namespace

void RunNativeCpuFreezeContract(TestState& test) {
    CheckOrdinalContract(test);
    CheckOperationResults(test, 1, 0);
    CheckOperationResults(test, 4, 2);
    CheckOperationResults(test, 64, 63);
    CheckReturnAndJoin(test);
    CheckTopLevelJoinAndIsolation(test);
    CheckPrecheckAndCancellation(test);
    CheckEpochsAndPlans(test);
}
}  // namespace knhv_tests
