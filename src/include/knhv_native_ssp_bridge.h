#pragma once

#include <cstddef>
#include "knhv_native_nmi_guard.h"
#include "knhv_native_teardown.h"

namespace knhv {

constexpr u64 kNativeSspBridgeSignature = 0x4B4E535342524731ULL;
constexpr u32 kNativeSspBridgeOffset = kNativeNmiGuardOffset + sizeof(NativeNmiGuard);
constexpr u32 kNativeSspBridgeBytes = 0x600;
constexpr u32 kNativeSspBridgeFieldCapacity = 32;

enum class NativeSspBridgePhase : u32 {
    Idle, Preparing, Arming, EarlyFailed, Cancelling, ExitObserved, BlockedConfirmed, Restored, Failed
};
enum class NativeCetBootstrapPhase : u64 { Disabled, Uncaptured, PairedArmed, Live, Failed };

struct NativeSspBridgeControl {
    static void* operator new(std::size_t, void* storage) noexcept { return storage; }
    static void operator delete(void*, void*) noexcept {}

    u64 signature = 0;
    u32 size = 0, version = 0;
    u64 owner = 0, idt = 0, frame = 0, vmcs01 = 0;
    volatile u64 async_state = 0;
    u32 cpu = ~u32{0}, status = 0;
    u64 sequence = 0, attempt = 0, commit_rsp = 0, exit_rsp = 0;
    u64 desired_ssp = 0, guest_rip = 0, guest_rsp = 0, early_flags = 0;
    u64 captured = 0, modified = 0, restored = 0, verified = 0;
    u64 observed_reason = 0, observed_rip = 0, observed_rsp = 0, observed_ssp = 0, observed_blocking = 0;
    u64 bootstrap_phase = 0, initial_ssp = 0, initial_s_cet = 0, initial_ist = 0;
    u64 linear_bits = 48, arm_exit_count = 0, current_state_ptr = 0;
    NativeDeferredUnloadInput source{};
    u32 field_count = 0, reserved = 0;
    u64 last_clear_flags_ptr = 0;
    NativeVmcsFieldValue original[kNativeSspBridgeFieldCapacity]{};
    u8 padding[0x260]{};

    NativeSspBridgePhase Phase() const { return static_cast<NativeSspBridgePhase>(static_cast<u32>(async_state)); }
    u32 Cancel() const { return static_cast<u32>(async_state >> 32); }
};

static_assert(kNativeSspBridgeOffset == 0x1380);
static_assert(sizeof(NativeDeferredUnloadInput) == 0x90);
static_assert(sizeof(NativeVmcsFieldValue) == 0x10);
static_assert(offsetof(NativeSspBridgeControl, owner) == 0x10);
static_assert(offsetof(NativeSspBridgeControl, idt) == 0x18);
static_assert(offsetof(NativeSspBridgeControl, frame) == 0x20);
static_assert(offsetof(NativeSspBridgeControl, vmcs01) == 0x28);
static_assert(offsetof(NativeSspBridgeControl, async_state) == 0x30);
static_assert(offsetof(NativeSspBridgeControl, cpu) == 0x38);
static_assert(offsetof(NativeSspBridgeControl, sequence) == 0x40);
static_assert(offsetof(NativeSspBridgeControl, attempt) == 0x48);
static_assert(offsetof(NativeSspBridgeControl, commit_rsp) == 0x50);
static_assert(offsetof(NativeSspBridgeControl, exit_rsp) == 0x58);
static_assert(offsetof(NativeSspBridgeControl, desired_ssp) == 0x60);
static_assert(offsetof(NativeSspBridgeControl, guest_rip) == 0x68);
static_assert(offsetof(NativeSspBridgeControl, guest_rsp) == 0x70);
static_assert(offsetof(NativeSspBridgeControl, early_flags) == 0x78);
static_assert(offsetof(NativeSspBridgeControl, current_state_ptr) == 0xF8);
static_assert(offsetof(NativeSspBridgeControl, source) == 0x100);
static_assert(offsetof(NativeSspBridgeControl, last_clear_flags_ptr) == 0x198);
static_assert(offsetof(NativeSspBridgeControl, original) == 0x1A0);
static_assert(sizeof(NativeSspBridgeControl) == kNativeSspBridgeBytes);
static_assert(kNativeSspBridgeOffset + sizeof(NativeSspBridgeControl) <= kNativeHostIdtBytes);

}  // namespace knhv
