#include "test_support.h"
#include "knhv_native_nmi_delivery.h"
#include "knhv_native_nmi_window.h"
#include <array>
#include <map>
#include <vector>

namespace knhv_tests {
namespace {
using namespace knhv;
struct Fixture {
    alignas(4096) std::array<u8, kNativeHostIdtBytes> idt{};
    NativeNmiDelivery& state;
    NativeNmiBinding binding{};
    std::map<u32, u64> fields;
    std::vector<u32> writes;
    u64 pending = 1;
    u32 claims = 0, identities = 0, reads = 0;
    u32 fail_read = ~u32{0}, fail_write = ~u32{0}, fail_identity = 0;
    bool late = false;

    Fixture() : state(*new (idt.data() + kNativeNmiDeliveryOffset) NativeNmiDelivery{}) {
        binding = {0x8000, reinterpret_cast<u64>(idt.data()), 0x2000, 0x4000, 3, 0};
        state.signature = kNativeNmiDeliverySignature;
        state.size = sizeof(state);
        state.version = 1;
        state.owner = binding.owner;
        state.idt_base = binding.idt_base;
        state.vmcs01 = binding.vmcs01;
        state.frame = binding.frame;
        state.cpu = binding.cpu;
        fields = {{kVmcsFieldPinControls, 0x16}, {kVmcsFieldVmentryIntrInfo, 0},
            {kVmcsFieldPrimaryControls, 0x14000000},
            {kVmcsFieldGuestInterruptibilityInfo, 0}, {kVmcsFieldGuestActivityState, 0},
            {kVmcsFieldVmExitIntrInfo, 0}, {kVmcsFieldVmExitIdtVectoringInfo, 0},
            {kVmcsFieldGuestPendingDebugExceptions, 0}};
        SealNativeNmiWindowCapabilities(state, binding, (0x3EULL << 32) | 0x16U, 0xFFFFFFFF00000000ULL);
    }
    bool Identity() { return ++identities != fail_identity; }
    u64 Pending() const { return pending; }
    u64 Claim() { ++claims; const u64 value = pending; pending = 0; return value; }
    bool Read(u32 field, u64& value) {
        ++reads;
        const auto found = fields.find(field);
        if (field == fail_read || found == fields.end()) return false;
        value = found->second;
        return true;
    }
    bool Write(u32 field, u64 value) {
        writes.push_back(field);
        if (field == fail_write) return false;
        fields[field] = value;
        if (late) pending = 1;
        return true;
    }
    NativeNmiDeliveryResult Prepare() { return PrepareNativeNmiDelivery(*this, state, binding); }
    NativeNmiDeliveryResult Window() {
        fields[kVmcsFieldPinControls] = 0x3E;
        if (!SealNativeNmiWindowCapabilities(state, binding, (0x3EULL << 32) | 0x16U, 0xFFFFFFFF00000000ULL))
            return NativeNmiDeliveryResult::Failed;
        return PrepareNativeNmiWindow(*this, state, binding);
    }
    NativeNmiDeliveryResult Observe(u32 reason = 10) {
        fields[kVmcsFieldVmentryIntrInfo] &= ~(1ULL << 31);
        return ObserveNativeNmiDelivery(*this, state, binding, reason);
    }
    bool Release() const { return CanReleaseNativeNmiDelivery(state, binding); }
};

void CheckEntry(TestState& test) {
    Fixture f;
    Check(test, "NMI delivery claims an event and publishes valid after establishing physical blocking",
        f.Prepare() == NativeNmiDeliveryResult::Armed && f.pending == 0 && f.claims == 1 &&
        f.state.event_id == 1 && f.state.armed_attempt == 1 && !f.Release() &&
        f.fields[kVmcsFieldVmentryIntrInfo] == 0x80000202 && f.fields[kVmcsFieldGuestInterruptibilityInfo] == 8 &&
        f.writes.size() == 2 && f.writes.back() == kVmcsFieldVmentryIntrInfo);
    Check(test, "an armed event cannot be claimed or published twice before an exit",
        f.Prepare() == NativeNmiDeliveryResult::Incomplete && f.claims == 1 && f.state.attempts == 1);
    for (const u32 blocked : {1U, 2U, 8U}) {
        Fixture waiting;
        waiting.fields[kVmcsFieldGuestInterruptibilityInfo] = blocked;
        Check(test, "STI MOVSS and NMI blocking retain the pending event without changing the entry slot",
            waiting.Prepare() == NativeNmiDeliveryResult::Waiting && waiting.pending == 1 &&
            waiting.claims == 0 && waiting.writes.empty());
    }
    Fixture occupied;
    occupied.fields[kVmcsFieldVmentryIntrInfo] = 0x80000B0D;
    Check(test, "NMI delivery preserves a previously injected exception", occupied.Prepare() == NativeNmiDeliveryResult::Waiting &&
        occupied.claims == 0 && occupied.fields[kVmcsFieldVmentryIntrInfo] == 0x80000B0D);
    for (const u32 activity : {0U, 1U, 2U, 3U}) {
        Fixture f2;
        f2.fields[kVmcsFieldGuestActivityState] = activity;
        Check(test, "NMI injection may wake HLT and shutdown but retains wait-for-SIPI",
            f2.Prepare() == (activity == 3 ? NativeNmiDeliveryResult::Waiting : NativeNmiDeliveryResult::Armed));
    }
    Fixture virtual_nmi;
    virtual_nmi.fields[kVmcsFieldPinControls] |= (1U << 3) | (1U << 5);
    virtual_nmi.fields[kVmcsFieldVmentryIntrInfo] = 0x7FFFFFFF;
    Check(test, "virtual NMI injection leaves blocking for hardware and ignores stale invalid entry payload",
        virtual_nmi.Prepare() == NativeNmiDeliveryResult::Armed &&
        virtual_nmi.fields[kVmcsFieldGuestInterruptibilityInfo] == 0 && virtual_nmi.writes.size() == 1);
    Fixture idle;
    idle.pending = 0;
    Check(test, "ordinary entry without pending NMI performs no VMCS access",
        idle.Prepare() == NativeNmiDeliveryResult::Idle && idle.reads == 0 && idle.writes.empty());
}

void CheckExit(TestState& test) {
    Fixture f;
    f.late = true;
    const bool armed = f.Prepare() == NativeNmiDeliveryResult::Armed;
    Check(test, "normal exit confirms only inflight and preserves a newly arrived pending NMI",
        armed && f.Observe() == NativeNmiDeliveryResult::Delivered && f.pending == 1 &&
        f.state.phase == NativeNmiDeliveryPhase::Idle && f.state.armed_attempt == 0 && f.Release());
    for (const u32 reason : {0x80000021U, 0x80000022U, 0x80000029U}) {
        Fixture failed;
        const bool ready = failed.Prepare() == NativeNmiDeliveryResult::Armed;
        failed.reads = 0;
        Check(test, "bit31 does not acknowledge an injected NMI or read undefined event metadata",
            ready && failed.Observe(reason) == NativeNmiDeliveryResult::Incomplete &&
            failed.state.phase == NativeNmiDeliveryPhase::Armed && failed.reads == 0 && !failed.Release());
    }
    for (const u32 reason : {2U, 0U}) {
        Fixture terminal;
        const bool ready = terminal.Prepare() == NativeNmiDeliveryResult::Armed;
        terminal.fields[kVmcsFieldVmExitIntrInfo] = 0x80000B08;
        Check(test, "triple fault and direct double fault cannot falsely acknowledge NMI delivery",
            ready && terminal.Observe(reason) == NativeNmiDeliveryResult::Failed && !terminal.Release());
    }
    Fixture retry;
    retry.fields[kVmcsFieldPinControls] |= (1U << 3) | (1U << 5);
    const bool first = retry.Prepare() == NativeNmiDeliveryResult::Armed;
    retry.fields[kVmcsFieldVmExitIdtVectoringInfo] = 0x80000202;
    retry.fields[kVmcsFieldGuestInterruptibilityInfo] = 8;
    const bool incomplete = retry.Observe() == NativeNmiDeliveryResult::Retry;
    Check(test, "unfinished NMI delivery retries the same event without claiming another pending NMI",
        first && incomplete && retry.Prepare() == NativeNmiDeliveryResult::Armed && retry.claims == 1 &&
        retry.state.event_id == 1 && retry.state.attempts == 2 && retry.fields[kVmcsFieldGuestInterruptibilityInfo] == 0);
}

void CheckDebugPriority(TestState& test) {
    for (const u32 activity : {0U, 1U}) {
        for (const u64 debug : {1ULL << 12, 1ULL << 14}) {
            Fixture f;
            f.fields[kVmcsFieldGuestActivityState] = activity;
            f.fields[kVmcsFieldGuestPendingDebugExceptions] = debug;
            Check(test, "NMI waits for pending breakpoint or single-step delivery without claiming the event",
                f.Prepare() == NativeNmiDeliveryResult::Waiting && f.pending == 1 && f.claims == 0 && f.writes.empty());
        }
    }
    Fixture inactive_breakpoints;
    inactive_breakpoints.fields[kVmcsFieldGuestPendingDebugExceptions] = 0xF;
    Check(test, "disabled breakpoint status alone cannot indefinitely delay NMI injection",
        inactive_breakpoints.Prepare() == NativeNmiDeliveryResult::Armed);
    for (const u64 debug : {1ULL << 12, 1ULL << 14}) {
        Fixture shutdown;
        shutdown.fields[kVmcsFieldGuestActivityState] = 2;
        shutdown.fields[kVmcsFieldGuestPendingDebugExceptions] = debug;
        Check(test, "discarded debug state in shutdown cannot prevent an NMI wakeup",
            shutdown.Prepare() == NativeNmiDeliveryResult::Armed);
    }
}

void CheckFailure(TestState& test) {
    Fixture dirty;
    dirty.state.armed_attempt = 1;
    Check(test, "dirty idle state cannot overwrite an unacknowledged attempt with a new claim",
        dirty.Prepare() == NativeNmiDeliveryResult::Failed && dirty.claims == 0 &&
        dirty.pending == 1 && dirty.state.armed_attempt == 1 && !dirty.Release());
    Fixture wide;
    const bool owned = wide.Prepare() == NativeNmiDeliveryResult::Armed;
    wide.fields[kVmcsFieldVmExitIdtVectoringInfo] = 1ULL << 32;
    Check(test, "malformed wide exit metadata cannot acknowledge an owned NMI",
        owned && wide.Observe() == NativeNmiDeliveryResult::Failed && wide.state.armed_attempt != 0 && !wide.Release());
    for (u32 which = 0; which < 5; ++which) {
        Fixture f;
        if (which == 0) f.fail_read = kVmcsFieldGuestInterruptibilityInfo;
        if (which == 1) f.fail_write = kVmcsFieldGuestInterruptibilityInfo;
        if (which == 2) f.fail_write = kVmcsFieldVmentryIntrInfo;
        if (which == 3) f.fail_identity = 2;
        if (which == 4) f.state.attempts = ~u64{0};
        Check(test, "failed NMI preparation retains ownership and prevents release",
            f.Prepare() == NativeNmiDeliveryResult::Failed && !f.Release() &&
            (f.pending == 1 || f.state.armed_attempt != 0));
    }
    Fixture init;
    init.state = NativeNmiDelivery{};
    Check(test, "delivery state initializes only on the actual private IDT allocation",
        InitializeNativeNmiDelivery(init.state, init.binding) && init.Release());
    init.pending = 1;
    const bool armed = init.Prepare() == NativeNmiDeliveryResult::Armed;
    Check(test, "delivery initialization cannot erase an armed event",
        armed && !InitializeNativeNmiDelivery(init.state, init.binding) && !init.Release());
}

void CheckWindow(TestState& test) {
    constexpr u32 window = 1U << 22;
    for (u32 scenario = 0; scenario < 7; ++scenario) {
        Fixture f;
        if (scenario < 3) f.fields[kVmcsFieldGuestInterruptibilityInfo] = 1ULL << (scenario == 2 ? 3 : scenario);
        if (scenario == 3) f.fields[kVmcsFieldVmentryIntrInfo] = 0x80000B0D;
        if (scenario == 4) f.fields[kVmcsFieldGuestPendingDebugExceptions] = 1U << 14;
        if (scenario == 5) f.fields[kVmcsFieldGuestPendingDebugExceptions] = 1U << 12;
        if (scenario == 6) f.fields[kVmcsFieldGuestActivityState] = 3;
        const auto entry = f.fields[kVmcsFieldVmentryIntrInfo];
        Check(test, "blocked root NMI arms a window without claiming or replacing an existing event",
            f.Window() == NativeNmiDeliveryResult::Waiting && f.pending == 1 && f.claims == 0 &&
            f.fields[kVmcsFieldPrimaryControls] == (0x14000000U | window) &&
            f.fields[kVmcsFieldVmentryIntrInfo] == entry);
        Check(test, "an armed NMI window never waits behind STI blocking that hardware may not honor",
            f.fields[kVmcsFieldGuestInterruptibilityInfo] == (scenario < 2 ? 2U : scenario == 2 ? 8U : 0U) &&
            f.state.window_armed == 1 && !f.Release());
        const auto writes = f.writes.size();
        Check(test, "a moved interrupt shadow keeps the window armed without another VMCS write",
            f.Window() == NativeNmiDeliveryResult::Waiting && f.writes.size() == writes && f.pending == 1 &&
            f.fields[kVmcsFieldPrimaryControls] == (0x14000000U | window));
    }
    Fixture injected;
    injected.fields[kVmcsFieldGuestInterruptibilityInfo] = 1;
    injected.fields[kVmcsFieldVmentryIntrInfo] = 0x80000B0D;
    Check(test, "an event already queued for entry keeps its STI shadow because injection clears it",
        injected.Window() == NativeNmiDeliveryResult::Waiting && injected.pending == 1 &&
        injected.fields[kVmcsFieldGuestInterruptibilityInfo] == 1 && injected.fields[kVmcsFieldVmentryIntrInfo] == 0x80000B0D &&
        injected.fields[kVmcsFieldPrimaryControls] == (0x14000000U | window));
    Fixture combined;
    combined.fields[kVmcsFieldGuestInterruptibilityInfo] = 9;
    Check(test, "moving the STI shadow preserves virtual NMI blocking",
        combined.Window() == NativeNmiDeliveryResult::Waiting && combined.fields[kVmcsFieldGuestInterruptibilityInfo] == 0xA);
    Fixture unmoved;
    unmoved.fields[kVmcsFieldGuestInterruptibilityInfo] = 1;
    unmoved.fail_write = kVmcsFieldGuestInterruptibilityInfo;
    Check(test, "an unproven interrupt shadow cannot arm a window that might never close",
        unmoved.Window() == NativeNmiDeliveryResult::Failed && unmoved.pending == 1 && unmoved.claims == 0 &&
        unmoved.state.window_armed == 0 && unmoved.fields[kVmcsFieldPrimaryControls] == 0x14000000U && !unmoved.Release());
    for (const bool pending : {false, true}) {
        Fixture f;
        f.pending = pending ? 1 : 0;
        f.fields[kVmcsFieldPrimaryControls] |= window;
        f.state.window_armed = 1;
        Check(test, "ready and empty root NMI paths clear a stale window while preserving other controls",
            f.Window() == (pending ? NativeNmiDeliveryResult::Armed : NativeNmiDeliveryResult::Idle) &&
            f.fields[kVmcsFieldPrimaryControls] == 0x14000000U && f.pending == 0 &&
            (pending ? f.state.armed_attempt != 0 : f.Release()));
    }
    for (u32 failure = 0; failure < 3; ++failure) {
        Fixture f;
        f.fields[kVmcsFieldGuestInterruptibilityInfo] = 8;
        if (failure == 0) f.fail_read = kVmcsFieldPrimaryControls;
        if (failure == 1) f.fail_write = kVmcsFieldPrimaryControls;
        if (failure == 2) f.fail_identity = 4;
        Check(test, "window control failure retains pending ownership and prevents release",
            f.Window() == NativeNmiDeliveryResult::Failed && f.pending == 1 && !f.Release());
    }
    Fixture idle;
    idle.pending = 0;
    Check(test, "empty root NMI and window journals keep the zero-VMCS ordinary entry path",
        idle.Window() == NativeNmiDeliveryResult::Idle && idle.reads == 0 && idle.writes.empty());
    Fixture failed_clear;
    failed_clear.pending = 0;
    failed_clear.state.window_armed = 1;
    failed_clear.fields[kVmcsFieldPrimaryControls] |= window;
    failed_clear.fail_write = kVmcsFieldPrimaryControls;
    Check(test, "partial window clear retains its journal even without pending or inflight NMI",
        !failed_clear.Release() && failed_clear.Window() == NativeNmiDeliveryResult::Failed &&
        failed_clear.state.window_armed == 1 && !failed_clear.Release());
    Fixture clear_identity;
    clear_identity.pending = 0;
    clear_identity.state.window_armed = 1;
    clear_identity.fields[kVmcsFieldPrimaryControls] |= window;
    clear_identity.fail_identity = 3;
    Check(test, "successful window clear with failed final identity cannot release its journal",
        clear_identity.Window() == NativeNmiDeliveryResult::Failed && clear_identity.state.window_armed == 1 &&
        clear_identity.fields[kVmcsFieldPrimaryControls] == 0x14000000 && !clear_identity.Release());
    Fixture claimed_clear;
    claimed_clear.state.window_armed = 1;
    claimed_clear.fields[kVmcsFieldPrimaryControls] |= window;
    claimed_clear.fail_write = kVmcsFieldPrimaryControls;
    Check(test, "window clear failure after claiming an NMI retains the armed injection and journal",
        claimed_clear.Window() == NativeNmiDeliveryResult::Failed && claimed_clear.pending == 0 &&
        claimed_clear.state.armed_attempt != 0 && claimed_clear.state.window_armed == 1 && !claimed_clear.Release());
}
}  // namespace

void RunNativeNmiDeliveryContract(TestState& test) {
    CheckEntry(test);
    CheckExit(test);
    CheckDebugPriority(test);
    CheckFailure(test);
    CheckWindow(test);
}
}  // namespace knhv_tests
