#pragma once

#include "knhv_native_ssp_bridge.h"

namespace knhv {
inline bool IsNativeGuestSspValid(u64 value, u32 cpu_bits) {
    if ((cpu_bits != 48 && cpu_bits != 57) || (value & 3U) != 0) return false;
    const u64 upper = value >> cpu_bits;
    return upper == 0 || upper == (~u64{0} >> cpu_bits);
}

template <class Ops>
bool AdvanceNativeCetBootstrap(Ops& ops, NativeSspBridgeControl& control, u64 exit_count) {
    using Phase = NativeCetBootstrapPhase;
    const auto phase = static_cast<Phase>(control.bootstrap_phase);
    if (phase == Phase::Disabled || phase == Phase::Live) return true;
    if (!ops.Identity()) return false;
    const auto fail = [&]() {
        control.bootstrap_phase = static_cast<u64>(Phase::Failed);
        return false;
    };
    if (phase != Phase::Uncaptured && phase != Phase::PairedArmed) return fail();
    constexpr u64 entry_cet = 1U << 20, exit_cet = 1U << 28;
    u64 reason = 0, entry = 0, exit = 0, host_cet = 0, host_ssp = 0, host_ist = 0;
    if (exit_count == 0 || !ops.Read(kVmcsFieldExitReason, reason) || reason > 0xFFFFFFFFULL ||
        (reason & (1U << 31)) != 0 || !ops.ControlsAllowTransition() || !ops.RootCetInactive() ||
        !ops.Read(kVmcsFieldEntryControls, entry) || entry > 0xFFFFFFFFULL ||
        !ops.Read(kVmcsFieldExitControls, exit) || exit > 0xFFFFFFFFULL ||
        !ops.Read(kVmcsFieldHostSCet, host_cet) || host_cet != 0 ||
        !ops.Read(kVmcsFieldHostSsp, host_ssp) || host_ssp != 0 ||
        !ops.Read(kVmcsFieldHostInterruptSspTable, host_ist) || host_ist != 0) return fail();
    if (phase == Phase::PairedArmed) {
        if (control.arm_exit_count == 0 || exit_count <= control.arm_exit_count ||
            (entry & entry_cet) == 0 || (exit & exit_cet) == 0 || !ops.Identity()) return fail();
        control.bootstrap_phase = static_cast<u64>(Phase::Live);
        return true;
    }
    u64 guest_cet = 0, guest_ssp = 0, guest_ist = 0;
    if ((entry & entry_cet) != 0 || (exit & exit_cet) != 0 ||
        (control.linear_bits != 48 && control.linear_bits != 57) ||
        !ops.Read(kVmcsFieldGuestSCet, guest_cet) || (guest_cet & 7U) != 0 ||
        !ops.Read(kVmcsFieldGuestSsp, guest_ssp) ||
        !IsNativeGuestSspValid(guest_ssp, static_cast<u32>(control.linear_bits)) ||
        !ops.Read(kVmcsFieldGuestInterruptSspTable, guest_ist)) return fail();
    control.initial_ssp = guest_ssp;
    control.initial_s_cet = guest_cet;
    control.initial_ist = guest_ist;
    const auto write_verified = [&](u32 field, u64 value) {
        u64 actual = 0;
        return ops.Write(field, value) && ops.Read(field, actual) && actual == value;
    };
    if (!write_verified(kVmcsFieldEntryControls, entry | entry_cet) ||
        !write_verified(kVmcsFieldExitControls, exit | exit_cet) || !ops.Identity()) return fail();
    control.arm_exit_count = exit_count;
    control.bootstrap_phase = static_cast<u64>(Phase::PairedArmed);
    return true;
}
}  // namespace knhv
