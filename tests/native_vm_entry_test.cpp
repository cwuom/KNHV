#include "test_support.h"
#include "knhv_native_vm_entry.h"
#include <array>

namespace knhv_tests {

extern "C" knhv::u64 HvTestNativeVmEntry(const knhv::NativeVmEntryControl* control,
    knhv::u64 current, const knhv::u64* input, knhv::u64* output);

void RunNativeVmEntryContract(TestState& state) {
    using namespace knhv;
    constexpr u64 owner = 0xFFFF800000001000ULL;
    constexpr u64 vmcs01 = 0x5000;
    constexpr u64 vmcs02 = 0x9000;
    NativeVmEntryControl control;
    const bool initialized = InitializeNativeVmEntryControl(control, owner, vmcs01);
    Check(state, "the native entry tail binds a root control page to its CPU and VMCS01",
          initialized && IsNativeVmEntryControlValid(control, owner, vmcs01) &&
              control.action == NativeVmEntryAction::Resume01 && control.sequence == 0 &&
              !InitializeNativeVmEntryControl(control, owner, vmcs01));
    Check(state, "entry control rejects foreign CPU and physical VMCS ownership",
          initialized && !IsNativeVmEntryControlValid(control, owner + 0x1000, vmcs01) &&
              !IsNativeVmEntryControlValid(control, owner, vmcs02));
    const bool launched = ArmNativeVmEntryControl(control, vmcs02, vmcs02, 1, false);
    Check(state, "a clear physical VMCS02 selects VMLAUNCH independently of virtual launch state",
          launched && control.action == NativeVmEntryAction::Launch02 &&
              control.phase == NativeVmEntryPhase::Pending02 &&
              IsNativeVmEntryControlValid(control, owner, vmcs02));
    Check(state, "a pending native entry cannot be rebound to another instruction",
          launched && !ArmNativeVmEntryControl(control, vmcs02, vmcs02, 2, true));
    Check(state, "rollback requires both actual VMCS01 recovery and the issued entry sequence",
          launched && !RestoreNativeVmEntryControl(control, vmcs02, 1) &&
              !RestoreNativeVmEntryControl(control, vmcs01, 2) &&
              RestoreNativeVmEntryControl(control, vmcs01, 1) &&
              control.action == NativeVmEntryAction::Resume01 &&
              IsNativeVmEntryControlValid(control, owner, vmcs01));
    Check(state, "a recovered entry sequence cannot be replayed",
          !ArmNativeVmEntryControl(control, vmcs02, vmcs02, 1, false) &&
              !RestoreNativeVmEntryControl(control, vmcs01, 1));
    const bool resumed = ArmNativeVmEntryControl(control, vmcs02, vmcs02, 2, true);
    Check(state, "only an already launched physical VMCS02 selects VMRESUME",
          resumed && control.action == NativeVmEntryAction::Resume02 &&
              IsNativeVmEntryControlValid(control, owner, vmcs02));
    auto corrupt = control;
    corrupt.action = static_cast<NativeVmEntryAction>(99);
    auto wrong_version = control;
    ++wrong_version.version;
    Check(state, "the native tail rejects unknown actions and unrecognized control metadata",
          resumed && !IsNativeVmEntryControlValid(corrupt, owner, vmcs02) &&
              !IsNativeVmEntryControlValid(wrong_version, owner, vmcs02));
    NativeVmEntryControl malformed;
    Check(state, "invalid owner and unaligned VMCS pages cannot initialize entry control",
          !InitializeNativeVmEntryControl(malformed, 0, vmcs01) &&
              !InitializeNativeVmEntryControl(malformed, owner, vmcs01 + 1) && malformed.signature == 0);

    std::array<u64, 15> input{}, output{};
    for (u32 index = 0; index < input.size(); ++index) input[index] = 0xA123000000000000ULL + index * 0x1037U;
    Check(state, "the production resume tail restores every guest GPR including arbitrary R13 and R15",
          HvTestNativeVmEntry(&control, vmcs02, input.data(), output.data()) == 0 && output == input);
    auto launch_control = control;
    launch_control.action = NativeVmEntryAction::Launch02;
    output.fill(0);
    Check(state, "the production launch tail restores the same complete guest register set",
          HvTestNativeVmEntry(&launch_control, vmcs02, input.data(), output.data()) == 1 && output == input);
    Check(state, "the real assembly entry guard rejects a foreign VMCS and unknown action",
          HvTestNativeVmEntry(&control, vmcs01, input.data(), output.data()) == 2 &&
              HvTestNativeVmEntry(&corrupt, vmcs02, input.data(), output.data()) == 2 &&
              HvTestNativeVmEntry(&wrong_version, vmcs02, input.data(), output.data()) == 2);
    const bool recovered = RestoreNativeVmEntryControl(control, vmcs01, 2);
    output.fill(0);
    Check(state, "the default VMCS01 assembly branch preserves the complete guest register set",
          recovered && HvTestNativeVmEntry(&control, vmcs01, input.data(), output.data()) == 0 && output == input);
    auto wrong_root = control;
    wrong_root.action = NativeVmEntryAction::Launch02;
    auto unaligned_owner = control;
    ++unaligned_owner.owner;
    Check(state, "assembly and C++ reject invalid root actions and misaligned control owners",
          recovered && !IsNativeVmEntryControlValid(wrong_root, owner, vmcs01) &&
              HvTestNativeVmEntry(&wrong_root, vmcs01, input.data(), output.data()) == 2 &&
              !IsNativeVmEntryControlValid(unaligned_owner, unaligned_owner.owner, vmcs01) &&
              HvTestNativeVmEntry(&unaligned_owner, vmcs01, input.data(), output.data()) == 2);
}

}  // namespace knhv_tests
