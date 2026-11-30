#include "test_support.h"
#include "knhv_native_host12.h"

#include <map>

namespace knhv_tests {
namespace {

using namespace knhv;
constexpr u64 kPat = 0x0007040600070406ULL;
constexpr u64 kKernel = 0xFFFF800000001000ULL;

struct HostFixture {
    std::map<u32, u64> fields;
    std::map<u32, u32> reads;
    VmxCapabilitySample cpu{};
    NativeHost12Capabilities capabilities{48, 48, 0xD01, 0x70000000FULL, true, true, true};
    NativeHost12Result result{};
    NativeVmcs02Input input{};
    u64 source_efer = 0xD01;

    HostFixture() {
        cpu.cr0_fixed0 = 0x80000021;
        cpu.cr0_fixed1 = 0xFFFFFFFF;
        cpu.cr4_fixed0 = 0x2000;
        cpu.cr4_fixed1 = 0x0FFFFFFF;
        fields = {{kVmcsFieldExitControls, (1ULL << 9) | (1ULL << 19) | (1ULL << 21) | (1ULL << 28)},
            {kVmcsFieldHostCr0, 0x80010033}, {kVmcsFieldHostCr3, 0x1000}, {kVmcsFieldHostCr4, 0x2060},
            {kVmcsFieldHostCsSelector, 0x10}, {kVmcsFieldHostTrSelector, 0x40},
            {kVmcsFieldHostEsSelector, 0}, {kVmcsFieldHostSsSelector, 0}, {kVmcsFieldHostDsSelector, 0},
            {kVmcsFieldHostFsSelector, 0}, {kVmcsFieldHostGsSelector, 0},
            {kVmcsFieldHostFsBase, kKernel}, {kVmcsFieldHostGsBase, kKernel + 0x1000},
            {kVmcsFieldHostTrBase, kKernel + 0x2000}, {kVmcsFieldHostGdtrBase, kKernel + 0x3000},
            {kVmcsFieldHostIdtrBase, kKernel + 0x4000}, {kVmcsFieldHostRsp, kKernel + 0x5000},
            {kVmcsFieldHostRip, kKernel + 0x6000}, {kVmcsFieldHostSysenterCs, 0xABCD0010},
            {kVmcsFieldHostSysenterEsp, kKernel + 0x7000}, {kVmcsFieldHostSysenterEip, kKernel + 0x8000},
            {kVmcsFieldHostPat, kPat}, {kVmcsFieldHostEfer, 0xD01}, {kVmcsFieldHostPerfGlobalCtrl, 0},
            {kVmcsFieldHostSCet, 0x1008}, {kVmcsFieldHostSsp, kKernel + 4},
            {kVmcsFieldHostInterruptSspTable, kKernel + 3}};
        input = {&cpu, this, Read, 0, 48};
    }

    static bool Read(void* context, u32 field, u64& value) {
        auto& fixture = *static_cast<HostFixture*>(context);
        ++fixture.reads[field];
        const auto found = fixture.fields.find(field);
        if (found == fixture.fields.end()) return false;
        value = found->second;
        return true;
    }

    NativeHost12Status Validate() {
        return ValidateNativeHost12(input, capabilities, source_efer, result);
    }
    u64 Value(u32 field) const { u64 value = ~u64{0}; result.state.Get(field, value); return value; }
};

void CheckCore(TestState& state) {
    HostFixture fixture;
    Check(state, "native HOST12 accepts and preserves a complete 64-bit host image",
          fixture.Validate() == NativeHost12Status::Valid && fixture.Value(kVmcsFieldHostSysenterCs) == 0xABCD0010 &&
              fixture.Value(kVmcsFieldHostSsp) == kKernel + 4 && fixture.Value(kVmcsFieldHostInterruptSspTable) == kKernel + 3);
    bool low_bits = true;
    for (const u64 cr3 : {0ULL, 0xFFFULL, 0x1001ULL, 0x1018ULL}) {
        HostFixture value;
        value.fields[kVmcsFieldHostCr3] = cr3;
        low_bits &= value.Validate() == NativeHost12Status::Valid && value.Value(kVmcsFieldHostCr3) == cr3;
    }
    Check(state, "native HOST12 accepts ignored CR3 low bits and the zero page-table base", low_bits);
    HostFixture pcid;
    pcid.fields[kVmcsFieldHostCr4] |= 1ULL << 17;
    pcid.fields[kVmcsFieldHostCr3] |= 0xFFF;
    Check(state, "native HOST12 does not apply MOV-CR4 transition restrictions to host PCID loading",
          pcid.Validate() == NativeHost12Status::Valid);
    bool cache_bits = true;
    for (const u64 bits : {0ULL, 1ULL << 29, 1ULL << 30, 3ULL << 29}) {
        HostFixture value;
        value.fields[kVmcsFieldHostCr0] |= bits;
        value.cpu.cr0_fixed1 &= ~(3ULL << 29);
        value.cpu.cr0_fixed0 |= 3ULL << 29;
        cache_bits &= value.Validate() == NativeHost12Status::Valid && value.Value(kVmcsFieldHostCr0) == (0x80010033 | bits);
    }
    Check(state, "native HOST12 excludes CD and NW from both fixed-mask checks and preserves the raw values", cache_bits);
    HostFixture stack;
    stack.fields[kVmcsFieldHostRsp] = 0x0100000000000000ULL;
    Check(state, "native HOST12 does not invent an architectural canonical check for host RSP",
          stack.Validate() == NativeHost12Status::Valid);
    HostFixture wide;
    wide.capabilities.linear_bits = 57;
    wide.fields[kVmcsFieldHostRip] = 1ULL << 48;
    Check(state, "native HOST12 canonical checks use CPU width independently of host LA57",
          wide.Validate() == NativeHost12Status::Valid && (wide.Value(kVmcsFieldHostCr4) & (1ULL << 12)) == 0);
}

void CheckRejectedState(TestState& state) {
    bool rejected = true;
    constexpr u32 selectors[] = {kVmcsFieldHostEsSelector, kVmcsFieldHostCsSelector, kVmcsFieldHostSsSelector,
        kVmcsFieldHostDsSelector, kVmcsFieldHostFsSelector, kVmcsFieldHostGsSelector, kVmcsFieldHostTrSelector};
    for (const auto field : selectors) {
        HostFixture value;
        value.fields[field] |= 4;
        rejected &= value.Validate() == NativeHost12Status::InvalidHost && value.result.failure_field == field &&
            value.result.state.count == 0;
    }
    Check(state, "native HOST12 rejects TI or RPL in every host selector without publishing partial state", rejected);
    bool null_selector = true;
    for (const auto field : {kVmcsFieldHostCsSelector, kVmcsFieldHostTrSelector}) {
        HostFixture value;
        value.fields[field] = 0;
        null_selector &= value.Validate() == NativeHost12Status::InvalidHost;
    }
    Check(state, "native HOST12 requires nonzero CS and TR but permits null data selectors", null_selector);
    bool bad_addresses = true;
    for (const auto field : {kVmcsFieldHostRip, kVmcsFieldHostFsBase, kVmcsFieldHostGsBase, kVmcsFieldHostTrBase,
                            kVmcsFieldHostGdtrBase, kVmcsFieldHostIdtrBase, kVmcsFieldHostSysenterEsp,
                            kVmcsFieldHostSysenterEip}) {
        HostFixture value;
        value.fields[field] = 1ULL << 48;
        bad_addresses &= value.Validate() == NativeHost12Status::InvalidHost && value.result.failure_field == field;
    }
    Check(state, "native HOST12 checks every architecturally required canonical system address", bad_addresses);
    HostFixture cr3;
    cr3.fields[kVmcsFieldHostCr3] |= 1ULL << 63;
    Check(state, "native HOST12 rejects MOV-CR3 no-flush hints and bits above effective MAXPHYADDR",
          cr3.Validate() == NativeHost12Status::InvalidHost && cr3.result.failure_field == kVmcsFieldHostCr3);
    HostFixture mode;
    mode.fields[kVmcsFieldExitControls] &= ~(1ULL << 9);
    Check(state, "native HOST12 rejects a 32-bit host exit from an IA-32e L1",
          mode.Validate() == NativeHost12Status::InvalidHost && mode.result.failure_field == kVmcsFieldExitControls);
    HostFixture legacy_source;
    legacy_source.source_efer = 0;
    Check(state, "native HOST12 rejects a 64-bit host exit from a non-IA-32e L1",
          legacy_source.Validate() == NativeHost12Status::InvalidHost &&
              legacy_source.result.failure_field == kVmcsFieldExitControls);
    legacy_source.fields[kVmcsFieldExitControls] &= ~(1ULL << 9);
    Check(state, "native HOST12 reports an unimplemented legacy host profile separately from invalid host state",
          legacy_source.Validate() == NativeHost12Status::Unsupported && legacy_source.result.state.count == 0);
    HostFixture physical;
    physical.capabilities.physical_bits = 36;
    physical.fields[kVmcsFieldHostCr3] = (1ULL << 35) | 0xFFF;
    const bool below = physical.Validate() == NativeHost12Status::Valid;
    physical.fields[kVmcsFieldHostCr3] |= 1ULL << 36;
    Check(state, "native HOST12 uses the exact effective physical address boundary",
          below && physical.Validate() == NativeHost12Status::InvalidHost &&
              physical.result.failure_field == kVmcsFieldHostCr3);
    HostFixture pae;
    pae.fields[kVmcsFieldHostCr4] &= ~(1ULL << 5);
    Check(state, "native HOST12 requires host PAE for a 64-bit exit",
          pae.Validate() == NativeHost12Status::InvalidHost && pae.result.failure_field == kVmcsFieldHostCr4);
    HostFixture missing;
    missing.fields.erase(kVmcsFieldHostGsBase);
    Check(state, "missing frozen HOST12 fields are internal failures rather than invented VMfail",
          missing.Validate() == NativeHost12Status::SourceReadFailed && missing.result.state.count == 0);
}

void CheckConditionalMsrs(TestState& state) {
    HostFixture ignored;
    ignored.fields[kVmcsFieldExitControls] = 1ULL << 9;
    for (const auto field : {kVmcsFieldHostPat, kVmcsFieldHostEfer, kVmcsFieldHostPerfGlobalCtrl,
                            kVmcsFieldHostSCet, kVmcsFieldHostSsp, kVmcsFieldHostInterruptSspTable}) ignored.fields.erase(field);
    Check(state, "native HOST12 never reads conditional host MSRs when their virtual loads are disabled",
          ignored.Validate() == NativeHost12Status::Valid && ignored.reads[kVmcsFieldHostPat] == 0 &&
              ignored.reads[kVmcsFieldHostEfer] == 0 && ignored.reads[kVmcsFieldHostSCet] == 0);
    HostFixture pat;
    pat.fields[kVmcsFieldHostPat] = (kPat & ~0xFFULL) | 2;
    Check(state, "native HOST12 rejects reserved PAT memory types only for an enabled load",
          pat.Validate() == NativeHost12Status::InvalidHost && pat.result.failure_field == kVmcsFieldHostPat);
    HostFixture efer;
    efer.fields[kVmcsFieldHostEfer] &= ~(1ULL << 8);
    Check(state, "native HOST12 requires both EFER long-mode bits for a 64-bit host load",
          efer.Validate() == NativeHost12Status::InvalidHost && efer.result.failure_field == kVmcsFieldHostEfer);
    HostFixture perf;
    perf.fields[kVmcsFieldExitControls] |= 1ULL << 12;
    perf.capabilities.perf_known = false;
    Check(state, "native HOST12 reports an unknown PERF mask as unsupported without reading a value",
          perf.Validate() == NativeHost12Status::Unsupported && perf.reads[kVmcsFieldHostPerfGlobalCtrl] == 0);
    perf.capabilities.perf_known = true;
    perf.fields[kVmcsFieldHostPerfGlobalCtrl] = 1ULL << 12;
    Check(state, "native HOST12 checks PERF reserved bits against an explicit capability mask",
          perf.Validate() == NativeHost12Status::InvalidHost && perf.result.failure_field == kVmcsFieldHostPerfGlobalCtrl);
}

void CheckCet(TestState& state) {
    bool without_wp = true;
    for (const bool load : {false, true}) {
        HostFixture value;
        value.fields[kVmcsFieldHostCr4] |= 1ULL << 23;
        value.fields[kVmcsFieldHostCr0] &= ~(1ULL << 16);
        if (!load) value.fields[kVmcsFieldExitControls] &= ~(1ULL << 28);
        without_wp &= value.Validate() == NativeHost12Status::InvalidHost;
    }
    Check(state, "native HOST12 enforces CET write protection independently of CET loading", without_wp);
    HostFixture alignment;
    alignment.fields[kVmcsFieldHostSsp] |= 1;
    Check(state, "native HOST12 validates loaded SSP even when host CR4.CET is disabled",
          alignment.Validate() == NativeHost12Status::InvalidHost && alignment.result.failure_field == kVmcsFieldHostSsp);
    HostFixture reserved;
    reserved.fields[kVmcsFieldHostSCet] |= 1ULL << 6;
    Check(state, "native HOST12 rejects reserved CET bits", reserved.Validate() == NativeHost12Status::InvalidHost);
    HostFixture busy;
    busy.fields[kVmcsFieldHostSCet] |= 0xC00;
    Check(state, "native HOST12 rejects mutually exclusive CET tracker states", busy.Validate() == NativeHost12Status::InvalidHost);
    HostFixture active;
    active.fields[kVmcsFieldHostCr4] |= 1ULL << 23;
    active.fields[kVmcsFieldHostSCet] = 7;
    Check(state, "native HOST12 architectural validation does not disguise active CET as reserved state",
          active.Validate() == NativeHost12Status::Valid);
    HostFixture no_ibt;
    no_ibt.capabilities.cet_ibt = false;
    Check(state, "native HOST12 validates CET bits against separate SS and IBT capabilities",
          no_ibt.Validate() == NativeHost12Status::InvalidHost);
    no_ibt.fields[kVmcsFieldHostSCet] = 1;
    Check(state, "native HOST12 accepts supported SS-only CET state without IBT",
          no_ibt.Validate() == NativeHost12Status::Valid);
    no_ibt.capabilities.cet_ss = false;
    no_ibt.capabilities.cet_ibt = true;
    Check(state, "native HOST12 cannot borrow shadow-stack enable bits from IBT support",
          no_ibt.Validate() == NativeHost12Status::InvalidHost);
}

}  // namespace

void RunNativeHost12Contract(TestState& state) {
    CheckCore(state);
    CheckRejectedState(state);
    CheckConditionalMsrs(state);
    CheckCet(state);
}

}  // namespace knhv_tests
