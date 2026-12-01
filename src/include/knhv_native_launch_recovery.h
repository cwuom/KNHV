#pragma once

#include <cstddef>
#include "knhv_native_first_exit.h"
#include "knhv_native_launch_recovery_program.h"

namespace knhv {
constexpr u32 kNativeLaunchRecoveryOffset = 0x1B00;
constexpr u32 kNativeLaunchRecoveryBytes = 0x280;
constexpr u64 kNativeLaunchRecoverySignature = 0x4B4E48564C524331ULL;
constexpr u64 kNativeLaunchRecoveredToken = 0xBAD0000000000003ULL;
constexpr u64 kNativeLaunchRecoveryCancel = 1ULL << 32;
constexpr u64 kNativeLaunchRecoveryProgram = 1, kNativeLaunchRecoveryCommit = 2;
constexpr u64 kNativeLaunchRecoveryEntry = 4, kNativeLaunchRecoveryNormal = 8;
constexpr u64 kNativeLaunchRecoveryClear01 = 0x10, kNativeLaunchRecoveryClearSelf = 0x20;
constexpr u64 kNativeLaunchRecoveryOff = 0x40, kNativeLaunchRecoveryNative = 0x80;
constexpr u64 kNativeLaunchRecoveryCr3 = 0x100;
constexpr u64 kNativeLaunchRecoveryComplete = 0x1FF;
enum class NativeLaunchRecoveryPhase : u32 {
    Idle, Preparing, Prepared, Armed, Committed, Handling, Loading, Ready,
    Entering, Exited, Clearing, Off, Tail, Consumed, Failed
};
struct NativeLaunchRecoveryControl {
    static void* operator new(std::size_t, void* storage) noexcept { return storage; }
    static void operator delete(void*, void*) noexcept {}
    u64 signature = 0;
    u32 size = 0, version = 0;
    u64 owner = 0, idtr = 0, first_frame = 0, vmcs01 = 0, recovery_vmcs = 0, cpu = 0;
    u64 epoch = 0, attempt = 0, sequence = 0;
    volatile u64 state = 0;
    u64 guest_rip = 0, guest_rsp = 0, exit_rip = 0, exit_rsp = 0;
    u64 image = 0, first_control = 0, capture = 0, native = 0, program = 0, instruction_rip = 0;
    u64 reserved_b0 = 0, early_flags = 0, raw_reason = 0, qualification = 0;
    u64 guest_ssp = 0, normal_receipt = 0, clear01_flags = 0, clear_recovery_flags = 0;
    u64 off_flags = 0, operations_valid = 0, root_cr3 = 0, root_cr4 = 0, stack_low = 0;
    u64 original_cr0 = 0, original_cr4 = 0, source_cr3 = 0, features = 0, reserved_138 = 0;
    u64 return_token = 0, reserved_148 = 0, state_ptr = 0, vmcs_state_ptr = 0;
    u64 native_receipt = 0, failure = 0, root_nmi = 0, native_bytes = 0, ssp_valid = 0;
    u64 reserved_188 = 0, exit_stack_low = 0, cet_vmcs = 0, reserved[28]{};
};
static_assert(sizeof(NativeLaunchRecoveryControl) == kNativeLaunchRecoveryBytes);
static_assert(kNativeFirstExitOffset + sizeof(NativeFirstExitControl) == kNativeLaunchRecoveryOffset);
static_assert(kNativeLaunchRecoveryOffset + sizeof(NativeLaunchRecoveryControl) <= kNativeHostIdtBytes);
static_assert(offsetof(NativeLaunchRecoveryControl, owner) == 0x10);
static_assert(offsetof(NativeLaunchRecoveryControl, state) == 0x58);
static_assert(offsetof(NativeLaunchRecoveryControl, native) == 0x98);
static_assert(offsetof(NativeLaunchRecoveryControl, operations_valid) == 0xF8);
static_assert(offsetof(NativeLaunchRecoveryControl, root_cr3) == 0x100);
static_assert(offsetof(NativeLaunchRecoveryControl, return_token) == 0x140);
static_assert(offsetof(NativeLaunchRecoveryControl, native_receipt) == 0x160);
static_assert(offsetof(NativeLaunchRecoveryControl, cet_vmcs) == 0x198);
static_assert(offsetof(NativeLaunchRecoveryControl, reserved) == 0x1A0);

struct NativeLaunchRecoveryNative {
    u64 cr0 = 0, cr3 = 0, cr4 = 0, efer = 0, pat = 0, fs = 0, gs = 0, kgs = 0;
    u64 dr7 = 0, debugctl = 0, sysenter_cs = 0, sysenter_esp = 0, sysenter_eip = 0;
    u8 gdtr[16]{}, idtr[16]{};
    u64 selectors = 0, features = 0, s_cet = 0, ist = 0, u_cet = 0;
    u64 pl0 = 0, pl1 = 0, pl2 = 0, pl3 = 0;
    u64 near_rsp = 0, far_rsp = 0, far_return = 0, flags = 0, post_rsp = 0, cs = 0, ss = 0;
    u64 rbp = 0, rbx = 0, rsi = 0, rdi = 0, r12 = 0, r13 = 0, r14 = 0, r15 = 0;
    u64 image = 0, xstate_mode = 0, xsaves = 0, user_mask = 0, supervisor_mask = 0;
    u64 token = 0, tr_selector = 0, iret[5]{}, live_cr0 = 0, live_cr4 = 0;
    u64 entry_controls = 0, exit_controls = 0, reserved_1c8 = 0;
    u64 pt_control = 0, xfd = 0, xfd_error = 0, tr_base = 0, tr_limit = 0, tr_ar = 0;
};
static_assert(sizeof(NativeLaunchRecoveryNative) == 0x200);
static_assert(offsetof(NativeLaunchRecoveryNative, gdtr) == 0x68);
static_assert(offsetof(NativeLaunchRecoveryNative, idtr) == 0x78);
static_assert(offsetof(NativeLaunchRecoveryNative, selectors) == 0x88);
static_assert(offsetof(NativeLaunchRecoveryNative, near_rsp) == 0xD0);
static_assert(offsetof(NativeLaunchRecoveryNative, rbp) == 0x108);
static_assert(offsetof(NativeLaunchRecoveryNative, image) == 0x148);
static_assert(offsetof(NativeLaunchRecoveryNative, token) == 0x170);
static_assert(offsetof(NativeLaunchRecoveryNative, iret) == 0x180);
static_assert(offsetof(NativeLaunchRecoveryNative, entry_controls) == 0x1B8);
static_assert(offsetof(NativeLaunchRecoveryNative, tr_ar) == 0x1F8);

struct alignas(64) NativeLaunchRecoveryBacking {
    NativeLaunchRecoveryProgram program{};
    NativeLaunchRecoveryNative native{};
    NativeLaunchBinding binding{};
    u8 source[0x3B0]{};
    alignas(64) u8 guest_stack[0x1000]{};
    alignas(64) u8 exit_stack[0x4000]{};
    u64 prepared_clear_flags = 0, prepared_restore_flags = 0, source_epoch = 0;
    bool prepared = false, active = false, safe_to_release = false;
};
inline bool IsNativeLaunchRecoveryExitFieldEqual(u32 field, u64 expected, u64 actual) {
    // normal exits define only these parts of unusable segments and invalid event metadata
    if (field == kVmcsFieldVmExitIntrInfo)
        return expected == 0 && (actual & 0xFFFFFFFF80000000ULL) == 0;
    if (field >= kVmcsFieldGuestEsLimit && field <= kVmcsFieldGuestTrLimit && (field & 1U) == 0) {
        const u32 segment = (field - kVmcsFieldGuestEsLimit) / 2;
        if (segment != 1 && segment != 7) return expected == 0 && actual <= 0xFFFFFFFFULL;
    }
    if (field >= kVmcsFieldGuestEsArBytes && field <= kVmcsFieldGuestTrArBytes && (field & 1U) == 0) {
        const u32 segment = (field - kVmcsFieldGuestEsArBytes) / 2;
        if (segment != 1 && segment != 7) {
            const u64 mask = ~0xF0FFULL | (segment == 2 ? 0x60ULL : 0ULL);
            return expected == 0x10000 && (actual & mask) == expected;
        }
    }
    if (field >= kVmcsFieldGuestEsBase && field <= kVmcsFieldGuestTrBase && (field & 1U) == 0) {
        const u32 segment = (field - kVmcsFieldGuestEsBase) / 2;
        if (segment == 0 || segment == 2 || segment == 3) return expected == 0 && (actual >> 32) == 0;
        if (segment == 6) return expected == 0 && native_launch_recovery_program_detail::Canonical(actual);
    }
    return actual == expected;
}
} // namespace knhv
