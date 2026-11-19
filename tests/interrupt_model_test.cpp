#include "test_support.h"

#include "knhv_interrupt.h"
#include "knhv_time.h"

#include <cstring>

namespace knhv_tests {
namespace {

knhv::InterruptState MakeState() {
    knhv::InterruptState state = {};
    state.size = sizeof(state);
    state.version = knhv::kInterruptContractVersion;
    state.generation = 9;
    state.next_sequence = 1;
    return state;
}

knhv::InterruptEvent MakeEvent(knhv::InterruptKind kind, std::uint32_t vector,
                               std::uint64_t sequence) {
    knhv::InterruptEvent event = {};
    event.size = sizeof(event);
    event.version = knhv::kInterruptContractVersion;
    event.kind = static_cast<std::uint32_t>(kind);
    event.vector = vector;
    event.generation = 9;
    event.sequence = sequence;
    return event;
}

knhv::PostedInterruptDescriptor MakePosted() {
    knhv::PostedInterruptDescriptor descriptor = {};
    descriptor.size = sizeof(descriptor);
    descriptor.version = knhv::kInterruptContractVersion;
    descriptor.notification_vector = 0xF0;
    descriptor.generation = 9;
    return descriptor;
}

void CheckEventQueue(TestState& state) {
    knhv::InterruptState interrupt_state = MakeState();
    Check(state, "interrupt state starts with a bounded empty queue",
          knhv::IsInterruptStateValid(&interrupt_state));
    const knhv::InterruptEvent external =
        MakeEvent(knhv::InterruptKind::External, 0x40, 1);
    const knhv::InterruptEvent nmi =
        MakeEvent(knhv::InterruptKind::Nmi, 2, 2);
    const knhv::InterruptEvent exception =
        MakeEvent(knhv::InterruptKind::HardwareException, 14, 3);
    Check(state, "interrupt queue accepts generation-matched events",
          knhv::EnqueueInterrupt(&interrupt_state, &external) ==
              knhv::InterruptStatus::Ready &&
              knhv::EnqueueInterrupt(&interrupt_state, &nmi) ==
              knhv::InterruptStatus::Ready &&
              knhv::EnqueueInterrupt(&interrupt_state, &exception) ==
              knhv::InterruptStatus::Ready);
    knhv::InterruptDecision decision = {};
    Check(state, "NMI has priority over an external interrupt",
          knhv::SelectInterrupt(&interrupt_state, 9, &decision) ==
              knhv::InterruptStatus::Ready &&
              decision.kind == static_cast<std::uint32_t>(
                                    knhv::InterruptKind::Nmi) &&
              decision.vector == 2);
    Check(state, "injection commit removes exactly the selected event",
          knhv::CommitInterruptInjection(&interrupt_state, &decision) &&
              interrupt_state.pending_count == 2);
    Check(state, "hardware exceptions remain eligible while NMI is blocked",
          knhv::SelectInterrupt(&interrupt_state, 9, &decision) ==
              knhv::InterruptStatus::Ready &&
              decision.kind == static_cast<std::uint32_t>(
                                    knhv::InterruptKind::HardwareException));
    Check(state, "a stale queue generation is rejected",
          knhv::SelectInterrupt(&interrupt_state, 8, &decision) ==
              knhv::InterruptStatus::GenerationMismatch &&
              decision.action == static_cast<std::uint32_t>(
                                      knhv::InterruptAction::Quarantine));
    const knhv::InterruptEvent stale =
        MakeEvent(knhv::InterruptKind::External, 0x41, 4);
    knhv::InterruptEvent stale_copy = stale;
    stale_copy.generation = 8;
    Check(state, "enqueue rejects a stale event generation",
          knhv::EnqueueInterrupt(&interrupt_state, &stale_copy) ==
              knhv::InterruptStatus::GenerationMismatch);
}

void CheckBlockingAndBounds(TestState& state) {
    knhv::InterruptState interrupt_state = MakeState();
    interrupt_state.interruptibility = knhv::kInterruptBlockBySti;
    const knhv::InterruptEvent external =
        MakeEvent(knhv::InterruptKind::External, 0x40, 1);
    Check(state, "STI blocking defers external interrupt injection",
          knhv::EnqueueInterrupt(&interrupt_state, &external) ==
              knhv::InterruptStatus::Ready);
    knhv::InterruptDecision decision = {};
    Check(state, "blocked external interrupt requests an interrupt window",
          knhv::SelectInterrupt(&interrupt_state, 9, &decision) ==
              knhv::InterruptStatus::Blocked &&
              decision.action == static_cast<std::uint32_t>(
                                      knhv::InterruptAction::WaitWindow));
    interrupt_state.interruptibility = 0;
    interrupt_state.virtual_apic_tpr = 0xF0;
    Check(state, "virtual APIC TPR can defer a low-priority vector",
          knhv::SelectInterrupt(&interrupt_state, 9, &decision) ==
              knhv::InterruptStatus::Blocked);
    interrupt_state.virtual_apic_tpr = 0;
    Check(state, "clearing TPR makes the pending vector injectable",
          knhv::SelectInterrupt(&interrupt_state, 9, &decision) ==
              knhv::InterruptStatus::Ready);
    knhv::InterruptState full = MakeState();
    for (std::uint64_t sequence = 1;
         sequence <= knhv::kInterruptQueueDepth; ++sequence) {
        const knhv::InterruptEvent event =
            MakeEvent(knhv::InterruptKind::External, 0x40,
                      sequence);
        Check(state, "interrupt queue accepts a bounded entry",
              knhv::EnqueueInterrupt(&full, &event) ==
                  knhv::InterruptStatus::Ready);
    }
    const knhv::InterruptEvent overflow =
        MakeEvent(knhv::InterruptKind::External, 0x41, 100);
    Check(state, "interrupt queue rejects an overflow entry",
          knhv::EnqueueInterrupt(&full, &overflow) ==
              knhv::InterruptStatus::QueueFull);
    knhv::InterruptEvent invalid =
        MakeEvent(knhv::InterruptKind::External, 3, 1);
    Check(state, "interrupt events reject invalid vector classes",
          !knhv::IsInterruptEventValid(&invalid));
    invalid = MakeEvent(knhv::InterruptKind::HardwareException, 13, 1);
    invalid.error_code = 1;
    Check(state, "interrupt events require an explicit error-code flag",
          !knhv::IsInterruptEventValid(&invalid));
}

void CheckStaleInterruptDecision(TestState& state) {
    auto interrupts = MakeState();
    const auto external = MakeEvent(knhv::InterruptKind::External, 0x40, 1);
    knhv::InterruptDecision decision = {};
    const bool selected = knhv::EnqueueInterrupt(&interrupts, &external) ==
                              knhv::InterruptStatus::Ready &&
                          knhv::SelectInterrupt(&interrupts, 9, &decision) ==
                              knhv::InterruptStatus::Ready;
    interrupts.interruptibility = knhv::kInterruptBlockBySti;
    const bool deferred = !knhv::CommitInterruptInjection(&interrupts, &decision) &&
                          interrupts.pending_count == 1;
    Check(state, "an interrupt blocked after selection stays pending",
          selected && deferred);

    interrupts.interruptibility = 0;
    if (interrupts.pending_count != 0) {
        knhv::CommitInterruptInjection(&interrupts, &decision);
    }
    const auto before = interrupts;
    Check(state, "a consumed interrupt sequence cannot reenter the same generation",
          knhv::EnqueueInterrupt(&interrupts, &external) == knhv::InterruptStatus::Conflict &&
              !knhv::CommitInterruptInjection(&interrupts, &decision) &&
              std::memcmp(&interrupts, &before, sizeof(before)) == 0);
    const auto fresh = MakeEvent(knhv::InterruptKind::External, 0x40, 2);
    Check(state, "a new interrupt uses the next unused sequence",
          knhv::EnqueueInterrupt(&interrupts, &fresh) == knhv::InterruptStatus::Ready &&
              interrupts.next_sequence == 3);
}

void CheckNmiInjectionWindow(TestState& state) {
    using knhv::InterruptStatus;
    const auto nmi = MakeEvent(knhv::InterruptKind::Nmi, 2U, 1U);
    constexpr knhv::u32 blocking[] = {
        knhv::kInterruptBlockBySti, knhv::kInterruptBlockByMovSs, knhv::kInterruptBlockNmi,
    };
    for (const auto mask : blocking) {
        auto interrupts = MakeState();
        interrupts.virtual_apic_tpr = 0xFFU;
        knhv::InterruptDecision selected{};
        Check(state, "an unblocked NMI is eligible at the maximum TPR",
              knhv::EnqueueInterrupt(&interrupts, &nmi) == InterruptStatus::Ready &&
                  knhv::SelectInterrupt(&interrupts, 9U, &selected) == InterruptStatus::Ready);

        interrupts.interruptibility = mask;
        knhv::InterruptDecision waiting{};
        Check(state, "NMI injection waits while its entry window is closed",
              knhv::SelectInterrupt(&interrupts, 9U, &waiting) == InterruptStatus::Blocked &&
                  waiting.action == static_cast<knhv::u32>(knhv::InterruptAction::WaitWindow));

        auto late = interrupts;
        Check(state, "an NMI blocked after selection cannot be consumed by commit",
              !knhv::CommitInterruptInjection(&late, &selected) &&
                  std::memcmp(&late, &interrupts, sizeof(late)) == 0);

        interrupts.interruptibility = 0;
        Check(state, "reopening the window lets the pending NMI commit exactly once",
              knhv::SelectInterrupt(&interrupts, 9U, &selected) == InterruptStatus::Ready &&
                  knhv::CommitInterruptInjection(&interrupts, &selected) &&
                  interrupts.pending_count == 0U &&
                  interrupts.interruptibility == knhv::kInterruptBlockNmi &&
                  !knhv::CommitInterruptInjection(&interrupts, &selected));
    }
}

void CheckDeadlineQueueHandoff(TestState& state) {
    using knhv::InterruptStatus;
    using knhv::NestedTimeResultCode;
    auto interrupts = MakeState();
    knhv::NestedTimeState time = {};
    knhv::InitializeNestedTimeState(9, &time);
    Check(state, "arming a deadline retains the accepted sample as the monotonic floor",
          knhv::ArmNestedTimeDeadline(&time, 9, 100, 200) == NestedTimeResultCode::Success &&
              time.last_virtual_tsc == 100 &&
              knhv::ArmNestedTimeDeadline(&time, 9, 99, 201) == NestedTimeResultCode::NonMonotonic &&
              time.deadline_virtual_tsc == 200);
    Check(state, "a future deadline leaves the software queue intact",
          knhv::QueueExpiredNestedTimeDeadline(&time, &interrupts, 9, 199, 0x60, 23) ==
              InterruptStatus::NoPending &&
              interrupts.pending_count == 0 && time.deadline_virtual_tsc == 200);
    const auto untouched = time;
    Check(state, "timer handoff rejects a different generation or invalid vector",
          knhv::QueueExpiredNestedTimeDeadline(&time, &interrupts, 8, 200, 0x60, 23) ==
              InterruptStatus::GenerationMismatch &&
              knhv::QueueExpiredNestedTimeDeadline(&time, &interrupts, 9, 200, 0, 23) ==
              InterruptStatus::Invalid &&
              interrupts.pending_count == 0 &&
              std::memcmp(&time, &untouched, sizeof(time)) == 0);
    interrupts.interruptibility = knhv::kInterruptBlockBySti;
    Check(state, "an elapsed deadline moves into the queue exactly once",
          knhv::QueueExpiredNestedTimeDeadline(&time, &interrupts, 9, 200, 0x60, 23) ==
              InterruptStatus::Ready &&
              time.deadline_virtual_tsc == 0 && time.last_virtual_tsc == 200 &&
              knhv::QueueExpiredNestedTimeDeadline(&time, &interrupts, 9, 201, 0x60, 23) ==
              InterruptStatus::NoPending && interrupts.pending_count == 1 &&
              interrupts.pending[0].kind == static_cast<knhv::u32>(knhv::InterruptKind::Virtual) &&
              interrupts.pending[0].source_id == 23);
    knhv::InterruptDecision decision = {};
    const bool waits = knhv::SelectInterrupt(&interrupts, 9, &decision) == InterruptStatus::Blocked;
    interrupts.interruptibility = 0;
    Check(state, "a timer event survives until its interrupt window opens",
          waits && knhv::SelectInterrupt(&interrupts, 9, &decision) == InterruptStatus::Ready &&
              decision.vector == 0x60 && knhv::CommitInterruptInjection(&interrupts, &decision) &&
              knhv::SelectInterrupt(&interrupts, 9, &decision) == InterruptStatus::NoPending);
}

void CheckDeadlineQueueRetry(TestState& state) {
    using knhv::InterruptStatus;
    knhv::NestedTimeState time = {};
    knhv::InitializeNestedTimeState(9, &time);
    knhv::ArmNestedTimeDeadline(&time, 9, 100, 200);
    const auto armed = time;
    auto interrupts = MakeState();
    for (knhv::u32 sequence = 1; sequence <= knhv::kInterruptQueueDepth; ++sequence) {
        const auto event = MakeEvent(knhv::InterruptKind::External, 0x40, sequence);
        knhv::EnqueueInterrupt(&interrupts, &event);
    }
    const auto full = interrupts;
    Check(state, "a full queue preserves the elapsed deadline for retry",
          knhv::QueueExpiredNestedTimeDeadline(&time, &interrupts, 9, 200, 0x60, 23) ==
              InterruptStatus::QueueFull &&
              std::memcmp(&time, &armed, sizeof(time)) == 0 &&
              std::memcmp(&interrupts, &full, sizeof(full)) == 0);
    knhv::InterruptDecision decision = {};
    Check(state, "capacity restored after draining lets the same deadline queue",
          knhv::SelectInterrupt(&interrupts, 9, &decision) == InterruptStatus::Ready &&
              knhv::CommitInterruptInjection(&interrupts, &decision) &&
              knhv::QueueExpiredNestedTimeDeadline(&time, &interrupts, 9, 200, 0x60, 23) ==
              InterruptStatus::Ready &&
              interrupts.pending_count == knhv::kInterruptQueueDepth && time.flags == 0);

    auto exhausted = MakeState();
    exhausted.next_sequence = ~0ULL;
    time = armed;
    Check(state, "sequence exhaustion preserves the elapsed deadline and empty queue",
          knhv::QueueExpiredNestedTimeDeadline(&time, &exhausted, 9, 200, 0x60, 23) ==
              InterruptStatus::Conflict &&
              std::memcmp(&time, &armed, sizeof(time)) == 0 && exhausted.pending_count == 0);
}

void CheckDeadlineSampleGeneration(TestState& state) {
    using knhv::InterruptStatus;
    using knhv::NestedTimeResultCode;
    auto interrupts = MakeState();
    knhv::NestedTimeState time{};
    knhv::InitializeNestedTimeState(interrupts.generation, &time);
    knhv::TscTransform transform{};
    transform.size = sizeof(transform);
    transform.version = knhv::kTimeContractVersion;
    transform.scale_q32_32 = knhv::kTimeScaleOneQ32_32;
    transform.generation = time.generation;
    knhv::NestedTimeSample stale{};
    const auto sampled = knhv::ReadNestedTimeSample(&time, &transform, &transform, 1000U, &stale);
    Check(state, "nested time captures the generation and ticks together",
          sampled == NestedTimeResultCode::Success && stale.generation == 9U &&
              stale.virtual_tsc == 1000U && knhv::AdvanceNestedTimeGeneration(&time, 9U));

    interrupts.generation = time.generation;
    const auto armed = knhv::ArmNestedTimeDeadline(&time, time.generation, 100U, 200U);
    const auto before = time;
    const auto empty = interrupts;
    Check(state, "a previous time sample cannot consume a deadline in the new generation",
          armed == NestedTimeResultCode::Success &&
              knhv::QueueNestedTimeDeadlineFromSample(&time, &interrupts, stale, 0x60, 23) ==
                  InterruptStatus::GenerationMismatch &&
              std::memcmp(&time, &before, sizeof(time)) == 0 &&
              std::memcmp(&interrupts, &empty, sizeof(interrupts)) == 0);

    knhv::NestedTimeSample current = stale;
    Check(state, "a failed time read invalidates the previous sample",
          knhv::ReadNestedTimeSample(&time, &transform, &transform, 150U, &current) ==
              NestedTimeResultCode::Invalid && current.generation == 0U &&
              knhv::QueueNestedTimeDeadlineFromSample(&time, &interrupts, current, 0x60, 23) ==
                  InterruptStatus::Invalid && interrupts.pending_count == 0U);
    transform.generation = time.generation;
    Check(state, "a current sample below the deadline keeps the timer armed",
          knhv::ReadNestedTimeSample(&time, &transform, &transform, 150U, &current) ==
              NestedTimeResultCode::Success && current.generation == 10U &&
              knhv::QueueNestedTimeDeadlineFromSample(&time, &interrupts, current, 0x60, 23) ==
                  InterruptStatus::NoPending && time.deadline_virtual_tsc == 200U);
    Check(state, "a current expired sample queues the deadline exactly once",
          knhv::ReadNestedTimeSample(&time, &transform, &transform, 200U, &current) ==
              NestedTimeResultCode::DeadlineExpired && current.virtual_tsc == 200U &&
              knhv::QueueNestedTimeDeadlineFromSample(&time, &interrupts, current, 0x60, 23) ==
                  InterruptStatus::Ready &&
              knhv::QueueNestedTimeDeadlineFromSample(&time, &interrupts, current, 0x60, 23) ==
                  InterruptStatus::NoPending && interrupts.pending_count == 1U &&
              interrupts.pending[0].generation == current.generation);
}

void CheckPostedInterrupts(TestState& state) {
    knhv::InterruptState interrupt_state = MakeState();
    knhv::PostedInterruptDescriptor descriptor = MakePosted();
    Check(state, "posted-interrupt descriptor validates its notification vector",
          knhv::IsPostedInterruptValid(&descriptor));
    Check(state, "posted interrupt sets and coalesces a PIR bit",
          knhv::PostInterrupt(&descriptor, 0x45, 9) &&
              knhv::PostInterrupt(&descriptor, 0x45, 9) &&
              knhv::PostInterrupt(&descriptor, 0xE0, 9));
    Check(state, "posted interrupt drains into virtual device events",
          knhv::DrainPostedInterrupt(&descriptor, &interrupt_state, 9, 77) ==
              knhv::InterruptStatus::Ready &&
              interrupt_state.pending_count == 2 && descriptor.pir[1] == 0 &&
              descriptor.pir[7] == 0);
    knhv::InterruptDecision decision = {};
    Check(state, "posted event carries device provenance",
          knhv::SelectInterrupt(&interrupt_state, 9, &decision) ==
              knhv::InterruptStatus::Ready &&
              (decision.flags & knhv::kInterruptEventFromDevice) != 0 &&
              (decision.flags & knhv::kInterruptEventPosted) != 0);
    Check(state, "empty posted bitmap reports no pending work",
          knhv::DrainPostedInterrupt(&descriptor, &interrupt_state, 9, 77) ==
              knhv::InterruptStatus::NoPending);
    Check(state, "posted interrupt rejects a stale generation",
          !knhv::PostInterrupt(&descriptor, 0x50, 8));
    descriptor.suppress_notification = 2;
    Check(state, "posted descriptor rejects unknown suppression values",
          !knhv::IsPostedInterruptValid(&descriptor));
}

void CheckPostedInterruptBatchFailures(TestState& state) {
    knhv::InterruptState full = MakeState();
    for (std::uint64_t sequence = 1;
         sequence < knhv::kInterruptQueueDepth; ++sequence) {
        const knhv::InterruptEvent event =
            MakeEvent(knhv::InterruptKind::External, 0x40,
                      sequence);
        knhv::EnqueueInterrupt(&full, &event);
    }
    knhv::PostedInterruptDescriptor descriptor = MakePosted();
    knhv::PostInterrupt(&descriptor, 0x45, 9);
    knhv::PostInterrupt(&descriptor, 0x46, 9);
    const std::uint32_t before = descriptor.pir[2];
    Check(state, "posted interrupt batch rejects queue overflow atomically",
          knhv::DrainPostedInterrupt(&descriptor, &full, 9, 77) ==
              knhv::InterruptStatus::QueueFull &&
              full.pending_count == knhv::kInterruptQueueDepth - 1 &&
              descriptor.pir[2] == before);

    knhv::InterruptState state_with_room = MakeState();
    descriptor = MakePosted();
    descriptor.pir[0] = 1U;
    Check(state, "posted interrupt batch rejects invalid vectors atomically",
          knhv::DrainPostedInterrupt(&descriptor, &state_with_room, 9, 77) ==
              knhv::InterruptStatus::Invalid &&
              state_with_room.pending_count == 0 && descriptor.pir[0] == 1U);

    descriptor = MakePosted();
    knhv::PostInterrupt(&descriptor, 0x50, 9);
    state_with_room.next_sequence = ~0ULL;
    Check(state, "posted interrupt batch rejects sequence exhaustion",
          knhv::DrainPostedInterrupt(&descriptor, &state_with_room, 9, 77) ==
              knhv::InterruptStatus::Conflict &&
              state_with_room.pending_count == 0 && descriptor.pir[2] != 0);

    knhv::InterruptState malformed = MakeState();
    malformed.pending_count = 1;
    malformed.pending[0] = MakeEvent(knhv::InterruptKind::External, 0x40, 1);
    malformed.next_sequence = 1;
    Check(state, "interrupt state rejects a sequence beyond its cursor",
          !knhv::IsInterruptStateValid(&malformed));
}

}  // namespace

void RunInterruptModelContract(TestState& state) {
    CheckEventQueue(state);
    CheckBlockingAndBounds(state);
    CheckStaleInterruptDecision(state);
    CheckNmiInjectionWindow(state);
    CheckDeadlineQueueHandoff(state);
    CheckDeadlineQueueRetry(state);
    CheckDeadlineSampleGeneration(state);
    CheckPostedInterrupts(state);
    CheckPostedInterruptBatchFailures(state);
}

}  // namespace knhv_tests
