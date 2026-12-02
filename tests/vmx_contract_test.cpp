#include "test_support.h"

using namespace knhv_tests;

int wmain(int argc, wchar_t** argv) {
    Options options;
    if (!ParseOptions(argc, argv, options)) {
        PrintUsage();
        return 2;
    }
    if (options.help) {
        PrintUsage();
        return 0;
    }

    TestState state;
    RunSourceContract(options.root, state);
    RunProviderV2Contract(state);
    RunOwnerObservationModelContract(state);
    RunTargetEvidenceModelContract(state);
    RunTargetEvidenceCodecContract(state);
    RunTargetEvidenceSignatureContract(state);
    RunTargetEvidenceWriterContract(state);
    RunTargetEvidenceSnapshotContract(state);
    RunTargetEvidenceSnapshotCodecContract(state);
    RunTargetEvidenceSnapshotGateContract(state);
    RunEptTimeModelContract(state);
    RunVmxProbeEptContract(state);
    RunVmxProbeRoundTripContract(state);
    RunEptCpuAckContract(state);
    RunEpt12WalkContract(state);
    RunNestedTscModelContract(state);
    RunVmcs02ModelContract(state);
    RunVmcsShadowModelContract(state);
    RunIommuModelContract(state);
    RunExitModelContract(state);
    RunCpuPolicyModelContract(state);
    RunCpuMatrixModelContract(state);
    RunVmxCapabilityModelContract(state);
    RunVmxProbeCaptureContract(state);
    RunVmxDecodeModelContract(state);
    RunVpidModelContract(state);
    RunWhpModelContract(state);
    RunInterruptModelContract(state);
    RunNestedAdmissionContract(state);
    RunGuestMemoryWalkContract(state);
    RunVmxArchSemanticsContract(state);
    RunNativeSelectorSnapshotContract(state);
    RunNativeVmcsSwitchContract(state);
    RunNativeVmcsStateContract(state);
    RunNativeVmcs02Contract(state);
    RunNativeVmexitContract(options.root, state);
    RunNativeReflectionContract(state);
    RunNativeReflectionCommitContract(options.root, state);
    RunNativeHost12Contract(state);
    RunNativeHostCapabilitiesContract(state);
    RunNativeEntryValidationContract(state);
    RunNativeEntryEventContract(options.root, state);
    RunNativeVmxMsrsContract(options.root, state);
    RunNativeVmxProfileContract(state);
    RunNativeMsrFaultContract(state);
    RunNativeMsrListsContract(state);
    RunNativeMsrPreflightContract(options.root, state);
    RunNativeMsrTransferContract(state);
    RunNativeMsrLiveContract(options.root, state);
    RunNativeMsrStoreMemoryContract(options.root, state);
    RunNativeMsrHostRuntimeContract(options.root, state);
    RunNativeTscAuxContract(options.root, state);
    RunNativeDebugctlCapabilityContract(options.root, state);
    RunNativeMsrEntryShadowContract(options.root, state);
    RunNativeMsrEntryBindingContract(options.root, state);
    RunNativeMsrEntryFailureContract(options.root, state);
    RunNativeMsrExitBindingContract(options.root, state);
    RunNativeVmxAbortContract(options.root, state);
    RunNativeRootMsrContract(options.root, state);
    RunNativeRootNmiContract(options.root, state);
    RunNativeNmiGuardContract(options.root, state);
    RunNativePrivateStopContract(options.root, state);
    RunNativeNmiDeliveryContract(state);
    RunNativeNmiWindowContract(state);
    RunNativeNmiKickContract(state);
    RunNativeNmiKickAsmContract(state);
    RunNativeNmiStepContract(state);
    RunNativeNmiInjectionContract(state);
    RunNativeNmiTransferContract(state);
    RunNativeNmiInjectionAsmContract(state);
    RunNativeRetirementContract(options.root, state);
    RunNativeVmxCompletionContract(options.root, state);
    RunNativeVmxeContract(state);
    RunNativeL2GuestContract(state);
    RunNativeL2ContinueContract(state);
    RunNativeL2ContinueCommitContract(options.root, state);
    RunNativeL2TransitionContract(state);
    RunNativeL2ExecutionContract(state);
    RunNativeL2RootContract(state);
    RunNativeVmEntryContract(state);
    RunNativeEntryStartContract(options.root, state);
    RunNativeStartupPreparationContract(state);
    RunNativeRootCapturePlanContract(state);
    RunNativePublishedProfileContract(state);
    RunNativeHostPagingContract(state);
    RunNativeHostStateContract(options.root, state);
    RunNativeMemoryContract(options.root, state);
    RunNativeGuestMemoryContract(state);
    RunNativeOperandDispatchContract(state);
    RunNativeInvalidationContract(options.root, state);
    RunNativeTeardownContract(options.root, state);
    RunNativeSealedTeardownContract(state);
    RunNativeCetBootstrapContract(state);
    RunNativeCetUserStateContract(state);
    RunNativeCetUserMsrContract(state);
    RunNativeCetUserTransferContract(state);
    RunNativeSspProgramContract(state);
    RunNativeSspBridgeAsmContract(state);
    RunNativeSspBridgeWiringContract(options.root, state);
    RunNativeHandoffContract(options.root, state);
    RunNativeHandoffMappingContract(options.root, state);
    RunNativeCallLayoutContract(options.root, state);
    RunNativeFarCallContract(state);
    RunNativeLaunchFrameContract(state);
    RunNativeLaunchCommitContract(state);
    RunNativeLaunchRecoveryProgramContract(state);
    RunNativeLaunchRecoveryAsmContract(state);
    RunNativeLaunchRetargetContract(state);
    RunNativeLaunchAttemptContract(state);
    RunNativeLaunchAttemptAsmContract(state);
    RunNativeFirstExitContract(state);
    RunNativeFirstExitAsmContract(state);
    RunNativeSourcePagingContract(state);
    RunNativeCpuFreezeContract(state);
    RunNativeReturnProofContract(state);
    RunNativeReturnValidationContract(state);
    RunNativeReturnMappingContract(state);
    RunNativeStopFreezeContract(state);
    RunNativeReturnPreflightContract(state);
    RunNativeNestedReleaseContract(options.root, state);
    RunNativeRestoreContract(state);
    RunNativeXstateLayoutContract(state);
    RunNativeXstateCpuidContract(state);
    RunNativeXstateTransitionContract(state);
    RunNativeXstatePreservationContract(state);
    RunNativeCetSupervisorStateContract(state);
    RunNativeXstateTransferContract(state);
    RunLaunchRejectionContract(options.root, state);
    RunNestedEntryContract(state);
    RunNestedPersistenceContract(state);
    if (options.hardware) RunHardwareContract(state);
    if (options.signature || options.runtime || options.driver_explicit) {
        RunArtifactContract(options.root, options.driver, state);
    }
    if (options.signature) {
        RunSignatureContract(options.driver, options.allow_test_root, state);
    }
    if (options.runtime) {
        RunServiceContract(options.service, options.start, options.stop, state);
    }

    std::cout << "\nDriver tests: " << state.passed << " passed, "
              << state.failed << " failed\n";
    return state.failed == 0 ? 0 : 1;
}
