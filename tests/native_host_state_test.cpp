#include "test_support.h"
#include "knhv_native_host_state.h"

namespace knhv_tests {

void RunNativeHostStateContract(const fs::path& root, TestState& state) {
    using namespace knhv;
    const NativeCetState source{0x2060 | kNativeCr4Cet, 8, 0xFFFF800000001000ULL, 0xFFFF800000002000ULL};
    NativeCetStatePair pair{};
    const bool owned = BuildNativeCetStatePair(source, true, 0x2000, ~u64{0}, pair);
    Check(state, "owned root clears CET without changing the Windows guest state",
          owned && pair.root.cr4 == (source.cr4 & ~kNativeCr4Cet) && pair.root.s_cet == 0 &&
              pair.root.ssp == 0 && pair.root.interrupt_ssp_table == 0 &&
              pair.guest.cr4 == source.cr4 && pair.guest.s_cet == source.s_cet &&
              pair.guest.ssp == source.ssp && pair.guest.interrupt_ssp_table == source.interrupt_ssp_table &&
              SelectNativeRootCr4(source.cr4, true) == pair.root.cr4);
    Check(state, "default host state retains the original CET contract",
          BuildNativeCetStatePair(source, false, 0x2000, ~u64{0}, pair) &&
              pair.root.cr4 == source.cr4 && pair.root.s_cet == source.s_cet && pair.root.ssp == source.ssp &&
              pair.root.interrupt_ssp_table == source.interrupt_ssp_table &&
              SelectNativeRootCr4(source.cr4, false) == source.cr4);
    const bool fixed = BuildNativeCetStatePair(source, true, kNativeCr4Cet, ~u64{0}, pair);
    Check(state, "owned root rejects a CPU that requires CET in host CR4",
          !fixed && pair.root.cr4 == 0 && pair.guest.cr4 == 0);
    bool refused = true;
    for (const u64 enable : {1ULL, 2ULL, 4ULL}) {
        auto active = source;
        active.s_cet |= enable;
        refused &= !BuildNativeCetStatePair(active, true, 0x2000, ~u64{0}, pair);
    }
    Check(state, "owned root does not silently accept active supervisor CET modes", refused);
    Check(state, "selected root CR4 still satisfies the local VMX fixed-one mask",
          !BuildNativeCetStatePair(source, true, 0x2000, 0x60, pair));
    const auto setup = ReadText(root / "src/vmx/vmx_vmcs.cpp", state);
    const auto begin = setup.find("knhv::NativeCetStatePair cetState{}");
    const auto end = setup.find("const u64 guestEfer", begin);
    const auto selection = begin != std::string::npos && end != std::string::npos ?
        setup.substr(begin, end - begin) : std::string{};
    Check(state, "baseline CET validation uses required local masks without nested diagnostics",
          ContainsInOrder(selection, {
              "ReadMsrSafe(MSR_IA32_VMX_CR4_FIXED0, &cr4Fixed0)",
              "ReadMsrSafe(MSR_IA32_VMX_CR4_FIXED1, &cr4Fixed1)",
              "knhv::BuildNativeCetStatePair", "cr4Fixed0, cr4Fixed1, cetState"}) &&
              !Contains(selection, "NestedCapabilitySample"));
}

}  // namespace knhv_tests
