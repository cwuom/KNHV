#pragma once

#include "knhv_abi.h"

namespace knhv {

constexpr u64 kInactiveCetEnforcementMask = 7;
struct InactiveSupervisorCetState {
    u64 control = 0, pl0_ssp = 0, pl1_ssp = 0, pl2_ssp = 0, interrupt_ssp_table = 0;
};

namespace cet_supervisor_detail {
inline bool Canonical(u64 value, u8 bits) {
    const u64 upper = ~((1ULL << bits) - 1ULL);
    return (value & (1ULL << (bits - 1))) != 0 ? (value & upper) == upper : (value & upper) == 0;
}
}  // namespace cet_supervisor_detail

inline bool IsInactiveSupervisorCetStateSafe(const InactiveSupervisorCetState& state,
                                            u8 vmcs_bits, u8 cpu_bits, bool cet_s_preserved) {
    if ((vmcs_bits != 48 && vmcs_bits != 57) || (cpu_bits != 48 && cpu_bits != 57)) return false;
    using cet_supervisor_detail::Canonical;
    constexpr u64 reserved = 0xFULL << 6, bitmap_alignment = 3ULL << 12;
    constexpr u64 suppress = 1ULL << 10, tracker = 1ULL << 11;
    if ((state.control & (kInactiveCetEnforcementMask | reserved | bitmap_alignment)) != 0 ||
        !Canonical(state.control, vmcs_bits) ||
        ((state.control & suppress) != 0 && (state.control & tracker) != 0)) return false;
    // retain the existing PL0 bootstrap gate until it is separated from live SSP
    if (!Canonical(state.pl0_ssp, vmcs_bits) || (state.pl0_ssp & 3U) != 0 ||
        !Canonical(state.interrupt_ssp_table, vmcs_bits)) return false;
    // PL MSRs use CPU canonicality even when root uses four-level paging
    if (!Canonical(state.pl1_ssp, cpu_bits) || !Canonical(state.pl2_ssp, cpu_bits) ||
        ((state.pl1_ssp | state.pl2_ssp) & 3U) != 0) return false;
    return (state.pl1_ssp | state.pl2_ssp) == 0 || cet_s_preserved;
}

}  // namespace knhv
