#include "test_support.h"
#include "knhv_cet_supervisor_state.h"

namespace knhv_tests {
void RunNativeCetSupervisorStateContract(TestState& state) {
    using namespace knhv;
    InactiveSupervisorCetState current{};
    Check(state, "inactive zero CET state keeps the existing contract without private component12",
        IsInactiveSupervisorCetStateSafe(current, 48, 48, false));
    current = {0x38, 0xFFFF800001000004ULL, 0xFFFF800002000004ULL,
        0xFFFF800003000000ULL, 0xFFFF800004000000ULL};
    Check(state, "private CET_S permits distinct nonzero canonical PL MSRs including bit2",
        IsInactiveSupervisorCetStateSafe(current, 48, 48, true));
    Check(state, "nonzero PL1 and PL2 require private component12 preservation",
        !IsInactiveSupervisorCetStateSafe(current, 48, 48, false));
    for (const u64 value : {0ULL, 4ULL, 0xFFFF800000000004ULL}) {
        auto sample = current;
        sample.pl1_ssp = value; sample.pl2_ssp = value;
        Check(state, "PL1 and PL2 low-bit2 values remain valid MSR contents",
            IsInactiveSupervisorCetStateSafe(sample, 48, 48, true));
    }
    for (const u64 value : {1ULL, 2ULL, 3ULL, 0x1000000000000ULL}) {
        for (const bool second : {false, true}) {
            auto sample = current;
            if (second) sample.pl2_ssp = value;
            else sample.pl1_ssp = value;
            Check(state, "invalid PL1 or PL2 alignment and CPU canonicality are rejected",
                !IsInactiveSupervisorCetStateSafe(sample, 48, 48, true));
        }
    }
    for (const u64 value : {0x1000000000004ULL, 0xFF00000000000004ULL}) {
        auto sample = current;
        sample.pl1_ssp = value; sample.pl2_ssp = value;
        Check(state, "PL MSR canonicality uses CPU maximum width independently of four-level root paging",
            IsInactiveSupervisorCetStateSafe(sample, 48, 57, true) &&
                !IsInactiveSupervisorCetStateSafe(sample, 48, 48, true));
    }
    for (const u64 value : {1ULL << 57, 1ULL << 56}) {
        auto sample = current; sample.pl1_ssp = value;
        Check(state, "CPU57 still rejects values outside its own canonical form",
            !IsInactiveSupervisorCetStateSafe(sample, 48, 57, true));
    }
    for (const u64 enabled : {1ULL, 2ULL, 4ULL}) {
        auto sample = current; sample.control |= enabled;
        Check(state, "component12 preservation does not admit active supervisor enforcement",
            !IsInactiveSupervisorCetStateSafe(sample, 48, 48, true));
    }
    for (const u64 invalid : {1ULL << 6, 1ULL << 9, 1ULL << 12, 1ULL << 13,
                              (1ULL << 10) | (1ULL << 11), 1ULL << 48}) {
        auto sample = current; sample.control = invalid;
        Check(state, "existing inactive SCET reserved bitmap and tracker checks remain enforced",
            !IsInactiveSupervisorCetStateSafe(sample, 48, 48, true));
    }
    current = {};
    current.pl0_ssp = 0x1000000000004ULL;
    Check(state, "the existing PL0 bootstrap gate is retained independently of new PL1 PL2 MSR support",
        !IsInactiveSupervisorCetStateSafe(current, 48, 57, true));
    current = {}; current.interrupt_ssp_table = 1ULL << 48;
    Check(state, "the existing VMCS interrupt-table canonicality check is unchanged",
        !IsInactiveSupervisorCetStateSafe(current, 48, 57, true));
    current = {};
    Check(state, "invalid canonical width contracts cannot admit supervisor state",
        !IsInactiveSupervisorCetStateSafe(current, 47, 48, true) &&
            !IsInactiveSupervisorCetStateSafe(current, 48, 58, true));
}
}  // namespace knhv_tests
