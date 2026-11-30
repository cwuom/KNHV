#pragma once

#include "knhv_native_nmi_injection.h"

namespace knhv {
constexpr u64 kNativeNmiGuardSignature = 0x4B4E48564E475231ULL;
constexpr u32 kNativeNmiGuardOffset = kNativeNmiInjectionOffset + sizeof(NativeNmiInjection);
constexpr u64 kNativeNmiGuardFieldMask = (1ULL << 14) - 1;
enum class NativeNmiGuardPhase : u32 { Idle, Preparing, Armed, Confirmed, Restoring, Committing, Returned, Failed };
enum class NativeNmiGuardEvent : u32 { Nmi = 1, RootGp = 2 };

struct NativeNmiGuardBinding {
    u64 owner = 0, idt = 0, frame = 0, vmcs01 = 0;
    u32 cpu = ~u32{0};
};
struct NativeNmiGuardPrefix {
    u32 pin = 0, primary = 0, exceptions = 0, pf_mask = 0, pf_match = 0, blocking = 0;
    u32 entry_info = 0, entry_error = 0, entry_length = 0, activity = 0;
    u64 rflags = 0, dr7 = 0, debugctl = 0, pending_debug = 0;
};
struct NativeNmiGuardReceipt {
    u32 raw_reason = 0, exit_count = 0;
    u64 rip = 0, rsp = 0, rflags = 0;
    u32 blocking = 0, primary = 0, pin = 0, flags = 0;
    u64 dr7 = 0, debugctl = 0, pending_debug = 0, reserved = 0;
};
struct NativeNmiGuard {
    static void* operator new(std::size_t, void* storage) noexcept { return storage; }
    static void operator delete(void*, void*) noexcept {}
    u64 signature = 0;
    u32 size = 0, version = 0;
    u64 owner = 0, idt = 0, frame = 0, vmcs01 = 0;
    volatile u64 async_state = 0;
    u32 cpu = ~u32{0};
    u32 status = 0;
    u64 capability_generation = 0, sequence = 0, attempt = 0, sealed_gs = 0;
    u64 started = 0, verified = 0, restore_started = 0, restore_verified = 0;
    NativeNmiGuardPrefix original{};
    u64 origin_rip = 0, origin_rsp = 0, origin_cr3 = 0, origin_rcx = 0, origin_rdx = 0;
    NativeNmiGuardReceipt receipt{};
    NativeNmiGuardPhase Phase() const { return static_cast<NativeNmiGuardPhase>(static_cast<u32>(async_state)); }
    u32 Cancel() const { return static_cast<u32>(async_state >> 32); }
};
static_assert(kNativeNmiGuardOffset == 0x1240);
static_assert(sizeof(NativeNmiGuardPrefix) == 0x48);
static_assert(sizeof(NativeNmiGuardReceipt) == 0x50);
static_assert(sizeof(NativeNmiGuard) == 0x140);
static_assert(kNativeNmiGuardOffset + sizeof(NativeNmiGuard) <= kNativeHostIdtBytes);
static_assert(offsetof(NativeNmiGuard, owner) == 0x10);
static_assert(offsetof(NativeNmiGuard, idt) == 0x18);
static_assert(offsetof(NativeNmiGuard, frame) == 0x20);
static_assert(offsetof(NativeNmiGuard, vmcs01) == 0x28);
static_assert(alignof(NativeNmiGuard) >= alignof(u64));
static_assert(offsetof(NativeNmiGuard, async_state) == 0x30);
static_assert(offsetof(NativeNmiGuard, async_state) % alignof(u64) == 0);
static_assert(offsetof(NativeNmiGuard, cpu) == 0x38);
static_assert(offsetof(NativeNmiGuard, status) == 0x3C);
static_assert(offsetof(NativeNmiGuard, capability_generation) == 0x40);
static_assert(offsetof(NativeNmiGuard, sequence) == 0x48);
static_assert(offsetof(NativeNmiGuard, attempt) == 0x50);
static_assert(offsetof(NativeNmiGuard, sealed_gs) == 0x58);
static_assert(offsetof(NativeNmiGuard, started) == 0x60);
static_assert(offsetof(NativeNmiGuard, verified) == 0x68);
static_assert(offsetof(NativeNmiGuard, restore_started) == 0x70);
static_assert(offsetof(NativeNmiGuard, restore_verified) == 0x78);
static_assert(offsetof(NativeNmiGuard, original) == 0x80);
static_assert(offsetof(NativeNmiGuard, origin_rip) == 0xC8);
static_assert(offsetof(NativeNmiGuard, origin_rsp) == 0xD0);
static_assert(offsetof(NativeNmiGuard, origin_cr3) == 0xD8);
static_assert(offsetof(NativeNmiGuard, origin_rcx) == 0xE0);
static_assert(offsetof(NativeNmiGuard, origin_rdx) == 0xE8);
static_assert(offsetof(NativeNmiGuard, receipt) == 0xF0);

inline bool IsVirginNativeNmiGuard(const NativeNmiGuard& state) {
    const NativeNmiGuard empty{};
    const auto* actual = reinterpret_cast<const volatile u8*>(&state);
    const auto* expected = reinterpret_cast<const u8*>(&empty);
    for (std::size_t index = 0; index < sizeof(state); ++index)
        if (actual[index] != expected[index]) return false;
    return true;
}
inline bool IsNativeNmiGuardAddress(const NativeNmiGuard& state, const NativeNmiGuardBinding& id) {
    return id.owner != 0 && (id.owner & 7U) == 0 && id.idt != 0 && (id.idt & 7U) == 0 &&
        id.idt <= ~u64{0} - kNativeHostIdtBytes && reinterpret_cast<u64>(&state) == id.idt + kNativeNmiGuardOffset &&
        id.frame != 0 && (id.frame & 63U) == 0 && IsNativeVmcsFrame(id.vmcs01) && id.cpu < kVmxCapabilityMaxProcessors;
}
inline bool InitializeNativeNmiGuard(NativeNmiGuard& state, const NativeNmiGuardBinding& id) {
    if (!IsVirginNativeNmiGuard(state) || !IsNativeNmiGuardAddress(state, id)) return false;
    state.size = sizeof(state); state.version = 1;
    state.owner = id.owner; state.idt = id.idt; state.frame = id.frame; state.vmcs01 = id.vmcs01; state.cpu = id.cpu;
    state.signature = kNativeNmiGuardSignature;
    return true;
}
inline bool IsNativeNmiGuardOwner(const NativeNmiGuard& state, const NativeNmiGuardBinding& id) {
    return IsNativeNmiGuardAddress(state, id) && state.signature == kNativeNmiGuardSignature &&
        state.size == sizeof(state) && state.version == 1 && state.owner == id.owner && state.idt == id.idt &&
        state.frame == id.frame && state.vmcs01 == id.vmcs01 && state.cpu == id.cpu;
}
inline bool IsNativeNmiGuardIdle(const NativeNmiGuard& state, const NativeNmiGuardBinding& id) {
    if (!IsNativeNmiGuardOwner(state, id) || state.async_state != 0 || state.status != 0)
        return false;
    const auto* bytes = reinterpret_cast<const volatile u8*>(&state);
    for (std::size_t offset = 0x40; offset < sizeof(state); ++offset) {
        if (offset >= 0x50 && offset < 0x58) continue;
        if (bytes[offset] != 0) return false;
    }
    return true;
}
inline bool CanReleaseNativeNmiGuard(const NativeNmiGuard& state, const NativeNmiGuardBinding& id) {
    return IsVirginNativeNmiGuard(state) || IsNativeNmiGuardIdle(state, id);
}
}  // namespace knhv
