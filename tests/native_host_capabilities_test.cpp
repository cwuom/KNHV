#include "test_support.h"
#include "knhv_native_host12.h"

#include <array>
#include <map>
#include <vector>

namespace knhv_tests {
namespace {

using namespace knhv;

struct CapabilityFixture {
    std::map<u32, std::array<u32, 4>> leaves;
    std::map<u32, u64> msrs;
    std::vector<u32> msr_reads;
    std::array<u32, 4> xstate1{};
    NativeHost12Snapshot snapshot{};

    CapabilityFixture() {
        leaves[0] = {0xD, 0, 0, 0};
        leaves[1] = {0, 0, 0, 0};
        leaves[7] = {0, 0, 1U << 7, 1U << 20};
        leaves[0xA] = {5 | (4U << 8), 0, 1U << 6, 3};
        leaves[0x80000000] = {0x80000008, 0, 0, 0};
        leaves[0x80000001] = {0, 0, 0, (1U << 29) | (1U << 20) | (1U << 11)};
        leaves[0x80000008] = {48 | (57U << 8), 0, 0, 0};
    }

    static void Cpuid(void* context, u32 leaf, u32 subleaf, u32 (&output)[4]) {
        const auto& fixture = *static_cast<CapabilityFixture*>(context);
        if (leaf == 0xD && subleaf == 1) {
            for (u32 index = 0; index < 4; ++index) output[index] = fixture.xstate1[index];
            return;
        }
        const auto found = fixture.leaves.find(leaf);
        for (u32 index = 0; index < 4; ++index) output[index] =
            found != fixture.leaves.end() && subleaf == 0 ? found->second[index] : 0;
    }

    static bool Msr(void* context, u32 msr, u64& value) {
        auto& fixture = *static_cast<CapabilityFixture*>(context);
        fixture.msr_reads.push_back(msr);
        const auto found = fixture.msrs.find(msr);
        if (found == fixture.msrs.end()) return false;
        value = found->second;
        return true;
    }

    bool Capture() { return CollectNativeHost12Capabilities({this, Cpuid, Msr}, 19, 3, snapshot); }
};

void CheckAddresses(TestState& state) {
    CapabilityFixture bld;
    bld.leaves[7][2] |= 1U << 24;
    Check(state, "HOST capability snapshots freeze bus lock support from this LP structured ECX",
        bld.Capture() && bld.snapshot.capabilities.bus_lock_detect);
    bld.leaves[7][2] &= ~(1U << 24);
    bld.leaves[7][3] |= 1U << 24;
    Check(state, "HOST capability recapture clears BLD when only AMX TILE is present",
        bld.Capture() && !bld.snapshot.capabilities.bus_lock_detect);
    bld.leaves[0][0] = 6;
    bld.leaves[7][2] |= 1U << 24;
    Check(state, "HOST capability snapshots ignore unenumerated leaf7 BLD data",
        bld.Capture() && !bld.snapshot.capabilities.bus_lock_detect);
    CapabilityFixture xss;
    xss.leaves[1][2] |= 1U << 26;
    xss.xstate1 = {8, 0, 0x900, 1};
    Check(state, "native per-CPU capabilities distinguish architectural XSAVES and the complete XSS bit range",
        xss.Capture() && xss.snapshot.xss_available && xss.snapshot.xss_arch_mask == 0x100000900ULL);
    CapabilityFixture vmx;
    vmx.leaves[1][2] |= 1U << 5;
    vmx.msrs[0x485] = 1U << 5;
    Check(state, "native capabilities cache VMX_MISC for architectural exit writeback",
        vmx.Capture() && vmx.snapshot.vmx_misc_known && vmx.snapshot.vmx_misc == (1U << 5) &&
        vmx.msr_reads == std::vector<u32>{0x485});
    CapabilityFixture unknown_misc;
    unknown_misc.leaves[1][2] |= 1U << 5;
    Check(state, "native unknown VMX_MISC remains explicit without disabling unrelated HOST validation",
        unknown_misc.Capture() && unknown_misc.snapshot.ready && !unknown_misc.snapshot.vmx_misc_known &&
        unknown_misc.msr_reads == std::vector<u32>{0x485});
    CapabilityFixture fixture;
    Check(state, "native host capabilities seal CPU maximum widths and separate CET feature bits",
          fixture.Capture() && fixture.snapshot.ready && fixture.snapshot.generation == 19 &&
              fixture.snapshot.logical_index == 3 && fixture.snapshot.capabilities.physical_bits == 48 &&
              fixture.snapshot.capabilities.linear_bits == 57 && fixture.snapshot.capabilities.efer_allowed == 0xD01 &&
              fixture.snapshot.capabilities.cet_ss && fixture.snapshot.capabilities.cet_ibt && fixture.msr_reads.empty());
    CapabilityFixture tme;
    tme.leaves[7][2] |= 1U << 13;
    tme.msrs[0x982] = 1ULL | (7ULL << 32) | (3ULL << 36);
    Check(state, "native host MAXPHYADDR uses configured TDX reservation rather than all TME key bits",
          tme.Capture() && tme.snapshot.raw_physical_bits == 48 && tme.snapshot.capabilities.physical_bits == 45 &&
              tme.snapshot.tme_activate == tme.msrs[0x982] && tme.msr_reads == std::vector<u32>{0x982});
    tme.msrs[0x982] = 2ULL | (3ULL << 36);
    Check(state, "native host address width distinguishes TME enable from configured lock state",
          tme.Capture() && tme.snapshot.capabilities.physical_bits == 48);
    CapabilityFixture unknown;
    unknown.leaves[7][2] |= 1U << 13;
    Check(state, "native host unknown TME configuration does not publish a guessed address width",
          !unknown.Capture() && !unknown.snapshot.ready);
    CapabilityFixture invalid;
    invalid.leaves[0x80000008][0] = 31 | (48U << 8);
    Check(state, "native host capability capture rejects malformed physical width",
          !invalid.Capture() && !invalid.snapshot.ready);
    invalid.leaves[0x80000008][0] = 48 | (64U << 8);
    Check(state, "native host capability capture rejects an unsupported CPU canonical width",
          !invalid.Capture() && !invalid.snapshot.ready);
    CapabilityFixture no_nx;
    no_nx.leaves[0x80000001][3] &= ~(1U << 20);
    Check(state, "native host EFER mask excludes NXE when the CPU does not enumerate NX",
          no_nx.Capture() && no_nx.snapshot.capabilities.efer_allowed == 0x501);
}

void CheckPerf(TestState& state) {
    CapabilityFixture metrics;
    metrics.leaves[1][2] |= 1U << 15;
    metrics.msrs[0x345] = 1ULL << 15;
    const u64 expected = 0xFULL | (7ULL << 32) | (1ULL << 38) | (1ULL << 48);
    Check(state, "native host PERF mask includes sparse fixed counters and separately enumerated metrics",
          metrics.Capture() && metrics.snapshot.capabilities.perf_known &&
              metrics.snapshot.capabilities.perf_allowed == expected && metrics.msr_reads == std::vector<u32>{0x345});
    CapabilityFixture unknown;
    unknown.leaves[1][2] |= 1U << 15;
    Check(state, "unknown optional PERF capabilities leave baseline host traits available",
          unknown.Capture() && unknown.snapshot.ready && !unknown.snapshot.capabilities.perf_known);
    CapabilityFixture bounds;
    bounds.leaves[0xA][0] = 5 | (32U << 8);
    bounds.leaves[0xA][2] = 1U << 15;
    Check(state, "native host PERF masks handle full-width and sparse high counter boundaries without invalid shifts",
          bounds.Capture() && bounds.snapshot.capabilities.perf_known &&
              bounds.snapshot.capabilities.perf_allowed == (0xFFFFFFFFULL | (7ULL << 32) | (1ULL << 47)));
    bounds.leaves[0xA][2] = 1U << 31;
    Check(state, "native host sparse PERF enumeration cannot turn reserved high control bits into counters",
          bounds.Capture() && !bounds.snapshot.capabilities.perf_known);
    bounds.leaves[0xA][2] = 0;
    bounds.leaves[0xA][3] = 17;
    Check(state, "native host fixed counter counts cannot bypass the separate metrics enumeration",
          bounds.Capture() && !bounds.snapshot.capabilities.perf_known);
    bounds.leaves[0xA][3] = 3;
    bounds.leaves[0xA][0] = 5 | (33U << 8);
    Check(state, "native host unsupported PMU enumeration remains unknown instead of being silently truncated",
          bounds.Capture() && !bounds.snapshot.capabilities.perf_known);
    bounds.leaves[0xA][0] = 6 | (4U << 8);
    Check(state, "native host future PMU versions require a reviewed register mask",
          bounds.Capture() && !bounds.snapshot.capabilities.perf_known);
    CapabilityFixture absent;
    absent.leaves[0xA] = {};
    Check(state, "native host absence of architectural PMU produces a known empty control mask",
          absent.Capture() && absent.snapshot.capabilities.perf_known && absent.snapshot.capabilities.perf_allowed == 0);
    CapabilityFixture legacy;
    legacy.leaves[0xA] = {1 | (2U << 8), 0, 0, 0};
    Check(state, "native host PMUv1 keeps its general counters without inventing fixed counters",
          legacy.Capture() && legacy.snapshot.capabilities.perf_known && legacy.snapshot.capabilities.perf_allowed == 3);
    legacy.leaves[0xA][3] = 3;
    Check(state, "native host undefined PMUv1 fixed-counter enumeration remains unknown",
          legacy.Capture() && !legacy.snapshot.capabilities.perf_known);
}

}  // namespace

void RunNativeHostCapabilitiesContract(TestState& state) {
    bool aux = true;
    for (u32 features = 0; features < 4; ++features) {
        CapabilityFixture f;
        if ((features & 1U) != 0) f.leaves[0x80000001][3] |= 1U << 27;
        if ((features & 2U) != 0) f.leaves[7][2] |= 1U << 22;
        aux &= f.Capture() && f.snapshot.tsc_aux_available == (features != 0);
    }
    Check(state, "TSC_AUX capability follows RDTSCP or enumerated RDPID on this CPU", aux);
    CheckAddresses(state);
    CheckPerf(state);
}

}  // namespace knhv_tests
