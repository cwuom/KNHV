#pragma once

#include <windows.h>

#include "nested_model_support.h"

#include <filesystem>
#include <fstream>
#include <initializer_list>
#include <iostream>
#include <regex>
#include <string>
#include <string_view>

namespace knhv { struct NativeVmxMsrBank; }

namespace knhv_tests {

namespace fs = std::filesystem;

struct TestState {
    int passed = 0;
    int failed = 0;
};

void Check(TestState& state, std::string_view name, bool condition,
           std::string_view detail = {});
std::string ReadText(const fs::path& path, TestState& state);
bool Contains(const std::string& text, std::string_view token);
bool ContainsInOrder(const std::string& text,
                     std::initializer_list<std::string_view> tokens);
bool Matches(const std::string& text, std::string_view expression);

struct Options {
    fs::path root;
    fs::path driver;
    bool driver_explicit = false;
    std::wstring service = L"KNHV";
    bool hardware = false;
    bool runtime = false;
    bool start = false;
    bool stop = false;
    bool signature = false;
    bool allow_test_root = false;
    bool help = false;
};

bool ParseOptions(int argc, wchar_t** argv, Options& options);
void PrintUsage();

void RunSourceContract(const fs::path& root, TestState& state);
void RunNestedModelContract(const fs::path& root, TestState& state);
void RunNestedAdmissionContract(TestState& state);
void RunGuestMemoryWalkContract(TestState& state);
void RunVmxArchSemanticsContract(TestState& state);
void RunNativeSelectorSnapshotContract(TestState& state);
void RunNativeVmcsSwitchContract(TestState& state);
void RunNativeVmcsStateContract(TestState& state);
void RunNativeVmcs02Contract(TestState& state);
void RunNativeVmexitContract(const fs::path& root, TestState& state);
void RunNativeReflectionContract(TestState& state);
void RunNativeReflectionCommitContract(const fs::path& root, TestState& state);
void RunNativeHost12Contract(TestState& state);
void RunNativeHostCapabilitiesContract(TestState& state);
void RunNativeEntryValidationContract(TestState& state);
void RunNativeEntryEventContract(const fs::path& root, TestState& state);
void RunNativeVmxMsrsContract(const fs::path& root, TestState& state);
void RunNativeVmxProfileContract(TestState& state);
knhv::NativeVmxMsrBank BuildTestNativeVmxMsrBank(bool true_controls = true, bool optional = true);
void RunNativeMsrFaultContract(TestState& state);
void RunNativeMsrListsContract(TestState& state);
void RunNativeMsrPreflightContract(const fs::path& root, TestState& state);
void RunNativeMsrTransferContract(TestState& state);
void RunNativeMsrLiveContract(const fs::path& root, TestState& state);
void RunNativeMsrStoreMemoryContract(const fs::path& root, TestState& state);
void RunNativeMsrHostRuntimeContract(const fs::path& root, TestState& state);
void RunNativeTscAuxContract(const fs::path& root, TestState& state);
void RunNativeDebugctlCapabilityContract(const fs::path& root, TestState& state);
void RunNativeMsrEntryShadowContract(const fs::path& root, TestState& state);
void RunNativeMsrEntryBindingContract(const fs::path& root, TestState& state);
void RunNativeMsrEntryFailureContract(const fs::path& root, TestState& state);
void RunNativeMsrExitBindingContract(const fs::path& root, TestState& state);
void RunNativeVmxAbortContract(const fs::path& root, TestState& state);
void RunNativeRootMsrContract(const fs::path& root, TestState& state);
void RunNativeRootNmiContract(const fs::path& root, TestState& state);
void RunNativeNmiGuardContract(const fs::path& root, TestState& state);
void RunNativePrivateStopContract(const fs::path& root, TestState& state);
void RunNativeNmiDeliveryContract(TestState& state);
void RunNativeNmiWindowContract(TestState& state);
void RunNativeNmiKickContract(TestState& state);
void RunNativeNmiKickAsmContract(TestState& state);
void RunNativeNmiStepContract(TestState& state);
void RunNativeNmiInjectionContract(TestState& state);
void RunNativeNmiTransferContract(TestState& state);
void RunNativeNmiInjectionAsmContract(TestState& state);
void RunNativeRetirementContract(const fs::path& root, TestState& state);
void RunNativeVmxCompletionContract(const fs::path& root, TestState& state);
void RunNativeVmxeContract(TestState& state);
void RunNativeL2GuestContract(TestState& state);
void RunNativeL2ContinueContract(TestState& state);
void RunNativeL2ContinueCommitContract(const fs::path& root, TestState& state);
void RunNativeL2TransitionContract(TestState& state);
void RunNativeL2ExecutionContract(TestState& state);
void RunNativeL2RootContract(TestState& state);
void RunNativeVmEntryContract(TestState& state);
void RunNativeEntryStartContract(const fs::path& root, TestState& state);
void RunNativeStartupPreparationContract(TestState& state);
void RunNativeRootCapturePlanContract(TestState& state);
void RunNativePublishedProfileContract(TestState& state);
void RunNativeHostPagingContract(TestState& state);
void RunNativeHostStateContract(const fs::path& root, TestState& state);
void RunNativeMemoryContract(const fs::path& root, TestState& state);
void RunNativeGuestMemoryContract(TestState& state);
void RunNativeOperandDispatchContract(TestState& state);
void RunNativeInvalidationContract(const fs::path& root, TestState& state);
void RunNativeTeardownContract(const fs::path& root, TestState& state);
void RunNativeSealedTeardownContract(TestState& state);
void RunNativeCetBootstrapContract(TestState& state);
void RunNativeCetUserStateContract(TestState& state);
void RunNativeCetUserMsrContract(TestState& state);
void RunNativeCetUserTransferContract(TestState& state);
void RunNativeSspProgramContract(TestState& state);
void RunNativeSspBridgeAsmContract(TestState& state);
void RunNativeSspBridgeWiringContract(const fs::path& root, TestState& state);
void RunNativeHandoffContract(const fs::path& root, TestState& state);
void RunNativeHandoffMappingContract(const fs::path& root, TestState& state);
void RunNativeCallLayoutContract(const fs::path& root, TestState& state);
void RunNativeFarCallContract(TestState& state);
void RunNativeLaunchFrameContract(TestState& state);
void RunNativeLaunchCommitContract(TestState& state);
void RunNativeLaunchRecoveryProgramContract(TestState& state);
void RunNativeLaunchRecoveryAsmContract(TestState& state);
void RunNativeLaunchRetargetContract(TestState& state);
void RunNativeLaunchAttemptContract(TestState& state);
void RunNativeLaunchAttemptAsmContract(TestState& state);
void RunNativeFirstExitContract(TestState& state);
void RunNativeFirstExitAsmContract(TestState& state);
void RunNativeSourcePagingContract(TestState& state);
void RunNativeCpuFreezeContract(TestState& state);
void RunNativeReturnProofContract(TestState& state);
void RunNativeReturnValidationContract(TestState& state);
void RunNativeReturnMappingContract(TestState& state);
void RunNativeStopFreezeContract(TestState& state);
void RunNativeReturnPreflightContract(TestState& state);
void RunNativeNestedReleaseContract(const fs::path& root, TestState& state);
void RunNativeRestoreContract(TestState& state);
void RunNativeXstateLayoutContract(TestState& state);
void RunNativeXstateCpuidContract(TestState& state);
void RunNativeXstateTransitionContract(TestState& state);
void RunNativeXstatePreservationContract(TestState& state);
void RunNativeCetSupervisorStateContract(TestState& state);
void RunNativeXstateTransferContract(TestState& state);
void RunLaunchRejectionContract(const fs::path& root, TestState& state);
void RunProviderV2Contract(TestState& state);
void RunOwnerObservationModelContract(TestState& state);
void RunTargetEvidenceModelContract(TestState& state);
void RunTargetEvidenceCodecContract(TestState& state);
void RunTargetEvidenceSignatureContract(TestState& state);
void RunTargetEvidenceWriterContract(TestState& state);
void RunTargetEvidenceSnapshotContract(TestState& state);
void RunTargetEvidenceSnapshotCodecContract(TestState& state);
void RunTargetEvidenceSnapshotGateContract(TestState& state);
void RunTargetEvidenceCollectorContract(TestState& state);
void RunEptTimeModelContract(TestState& state);
void RunVmxProbeEptContract(TestState& state);
void RunVmxProbeRoundTripContract(TestState& state);
void RunEptCpuAckContract(TestState& state);
void RunEpt12WalkContract(TestState& state);
void RunNestedTscModelContract(TestState& state);
void RunVmcs02ModelContract(TestState& state);
void RunVmcsShadowModelContract(TestState& state);
void RunIommuModelContract(TestState& state);
void RunExitModelContract(TestState& state);
void RunCpuPolicyModelContract(TestState& state);
void RunCpuMatrixModelContract(TestState& state);
void RunVmxCapabilityModelContract(TestState& state);
void RunVmxProbeCaptureContract(TestState& state);
void RunVmxDecodeModelContract(TestState& state);
void RunVpidModelContract(TestState& state);
void RunWhpModelContract(TestState& state);
void RunInterruptModelContract(TestState& state);
void RunNestedEntryContract(TestState& state);
void RunNestedPersistenceContract(TestState& state);
void RunArtifactContract(const fs::path& root, const fs::path& driver,
                         TestState& state);
void RunSignatureContract(const fs::path& driver, bool allow_test_root,
                          TestState& state);
void RunHardwareContract(TestState& state);
void RunServiceContract(const std::wstring& name, bool start, bool stop,
                        TestState& state);

}  // namespace knhv_tests
