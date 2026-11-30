#include "test_support.h"
#include "knhv_native_msr_fault.h"

#include <map>

namespace knhv_tests {
namespace {

using namespace knhv;

NativeMsrFaultInput Input() {
    NativeMsrFaultInput input{};
    input.rflags = 0xBD7;
    input.blocking = 0xA;
    input.cr0 = 1;
    input.snapshot_known = true;
    return input;
}

struct Ops {
    std::map<u32, u64> fields{{kVmcsFieldGuestRip, 0x1000}, {kVmcsFieldGuestRsp, 0x7000}};
    u32 currents = 0, writes = 0, reads = 0, fail_current = 0, fail_write = 0, fail_read = 0;
    bool wrong_final = false, mismatch = false, published = false;
    u64 flags = 0;

    bool ReadCurrent(u64& frame) {
        ++currents;
        frame = wrong_final && currents == 2 ? 0x2000 : 0x1000;
        return currents != fail_current;
    }
    bool WriteField(u32 field, u64 value) {
        if (++writes == fail_write) return false;
        fields[field] = value;
        return true;
    }
    bool ReadField(u32 field, u64& value) {
        if (++reads == fail_read) return false;
        value = fields[field] ^ (mismatch ? 1U : 0U);
        return true;
    }
    bool CommitContext(const NativeMsrFaultPlan& plan) {
        published = currents == 2 && writes == 5 && reads == 5;
        flags = plan.rflags;
        return published;
    }
};

void CheckPlans(TestState& state) {
    NativeMsrFaultPlan plan{};
    auto input = Input();
    Check(state, "native readonly MSR faults set RF and preserve arithmetic flags without retiring the instruction",
        BuildNativeMsrFault(input, plan) && plan.valid && plan.rflags == (input.rflags | (1U << 16)) &&
        plan.entry_info == 0x80000B0D && plan.pending_debug == 0x4000);
    bool debug = true;
    for (const u64 blocked : {0ULL, 1ULL, 2ULL, 8ULL}) {
        for (const bool btf : {false, true}) {
            input.blocking = blocked;
            input.debugctl = btf ? 2 : 0;
            debug &= BuildNativeMsrFault(input, plan) && plan.pending_debug ==
                (((blocked & 3) != 0 && !btf) ? 0x4000ULL : 0ULL);
        }
    }
    Check(state, "native MSR fault debug state satisfies blocked TF entry checks before injection discards pending traps", debug);
    input = Input();
    input.cr0 = 0;
    Check(state, "native real mode MSR faults do not invent an error code frame",
        BuildNativeMsrFault(input, plan) && plan.entry_info == 0x8000030D);
    bool conflicts = true;
    for (u32 boundary = 0; boundary < 4; ++boundary) {
        input = Input();
        if (boundary == 0) input.snapshot_known = false;
        if (boundary == 1) input.entry_info = 1U << 31;
        if (boundary == 2) input.exit_info = 1U << 31;
        if (boundary == 3) input.vectoring_info = 1U << 31;
        conflicts &= !BuildNativeMsrFault(input, plan) && !plan.valid;
    }
    Check(state, "native MSR fault injection never overwrites an unknown or active event transaction", conflicts);
}

void CheckCommit(TestState& state) {
    NativeMsrFaultPlan plan{};
    const bool prepared = BuildNativeMsrFault(Input(), plan);
    Ops ops;
    Check(state, "native MSR fault commits and verifies the complete GP event before publishing fault flags",
        prepared && CommitNativeMsrFault(ops, 0x1000, plan) && ops.published &&
        ops.fields[kVmcsFieldGuestRip] == 0x1000 && ops.fields[kVmcsFieldGuestRsp] == 0x7000 &&
        ops.fields[kVmcsFieldVmentryIntrInfo] == 0x80000B0D && ops.flags == plan.rflags);
    bool isolated = true;
    for (u32 boundary = 0; boundary < 14; ++boundary) {
        Ops failed;
        if (boundary < 2) failed.fail_current = boundary + 1;
        if (boundary >= 2 && boundary < 7) failed.fail_write = boundary - 1;
        if (boundary >= 7 && boundary < 12) failed.fail_read = boundary - 6;
        if (boundary == 12) failed.mismatch = true;
        if (boundary == 13) failed.wrong_final = true;
        isolated &= !CommitNativeMsrFault(failed, 0x1000, plan) && !failed.published;
    }
    Check(state, "native partial GP writes readback or lost final ownership cannot publish a resumable context", isolated);
}

}  // namespace

void RunNativeMsrFaultContract(TestState& state) {
    CheckPlans(state);
    CheckCommit(state);
}

}  // namespace knhv_tests
