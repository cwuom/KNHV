#include "test_support.h"

#include "knhv_launch_rejection.h"

namespace knhv_tests {
namespace {

struct DiagnosticRecord {
    volatile long LaunchRejectReason = 0;
    uint64_t LaunchRejectArg0 = 0;
    uint64_t LaunchRejectArg1 = 0;
};

void CheckPublishedRejection(TestState& state, std::string_view name,
                             const knhv::LaunchRejection& rejection,
                             long reason, uint64_t arg0, uint64_t arg1) {
    DiagnosticRecord record;
    bool published = false;
    bool argumentsReady = false;
    const bool rejected = knhv::PublishLaunchRejection(
        record, rejection, [&](volatile long* destination, long value) {
            published = true;
            argumentsReady = record.LaunchRejectArg0 == arg0 &&
                             record.LaunchRejectArg1 == arg1;
            *destination = value;
        });
    Check(state, name,
          rejected && published && argumentsReady &&
              record.LaunchRejectReason == reason &&
              record.LaunchRejectArg0 == arg0 &&
              record.LaunchRejectArg1 == arg1);
}

void CheckWaitpkgDiagnostics(TestState& state) {
    CheckPublishedRejection(state, "WAITPKG read failure identifies its MSR",
                             knhv::CheckLaunchWaitpkg(false, 0),
                             3, 0, 0x48B);
    CheckPublishedRejection(state, "WAITPKG rejection preserves capability",
                             knhv::CheckLaunchWaitpkg(true, 0x12345678),
                             4, 0x12345678, 0x48B);
    Check(state, "WAITPKG optional-one support retains launch acceptance",
          knhv::CheckLaunchWaitpkg(true, 0x0400000000000000ULL).Reason ==
              LaunchRejectNone);
    Check(state, "WAITPKG mandatory-one support retains launch acceptance",
          knhv::CheckLaunchWaitpkg(true, 0x04000000).Reason ==
              LaunchRejectNone);
}

void CheckUserCetDiagnostics(TestState& state) {
    const knhv::CetUserContract unavailable{48, true, true, false};
    CheckPublishedRejection(state, "U_CET read failure identifies its MSR",
                             knhv::CheckLaunchUserCet(false, 0, unavailable),
                             5, 0, 0x6A0);
    const uint64_t enabled[] = {1, 2, 4, 0xFFFF800000000007ULL};
    for (const uint64_t value : enabled) {
        CheckPublishedRejection(state, "active U_CET retains every source bit",
                                 knhv::CheckLaunchUserCet(true, value, unavailable),
                                 6, value, 0x6A0);
    }
    Check(state, "zero U_CET retains launch acceptance",
          knhv::CheckLaunchUserCet(true, 0, unavailable).Reason == LaunchRejectNone);
    Check(state, "inactive U_CET configuration retains launch acceptance",
          knhv::CheckLaunchUserCet(true, 0xFFFF800000000018ULL, {48, true, true, true}).Reason ==
              LaunchRejectNone);
    for (const uint64_t value : {1ULL, 3ULL, 4ULL, 7ULL, 0x38ULL, 0x400ULL, 0x800ULL,
                                 0xFFFF800000002004ULL}) {
        Check(state, "private CET_U admits valid active user controls without requiring native XSS selection",
            knhv::CheckLaunchUserCet(true, value, {48, true, true, true}).Reason == LaunchRejectNone);
    }
    for (const uint64_t value : {1ULL << 6, 1ULL << 9, 0xC00ULL, 1ULL << 48}) {
        CheckPublishedRejection(state, "invalid user control preserves its exact rejection value",
            knhv::CheckLaunchUserCet(true, value, {48, true, true, true}), 14, value, 0x6A0);
    }
    Check(state, "inactive nonzero user controls also require private preservation",
        knhv::CheckLaunchUserCet(true, 0x18, unavailable).Reason == LaunchRejectUCetActive);
    Check(state, "user controls cannot enable a physical CET feature that is absent",
        knhv::CheckLaunchUserCet(true, 1, {48, false, true, true}).Reason == LaunchRejectUCetInvalid &&
        knhv::CheckLaunchUserCet(true, 4, {48, true, false, true}).Reason == LaunchRejectUCetInvalid);
    Check(state, "user bitmap canonicality follows CPU57 independently of root paging",
        knhv::CheckLaunchUserCet(true, 0x1000000000004ULL, {57, true, true, true}).Reason == LaunchRejectNone &&
        knhv::CheckLaunchUserCet(true, 0x1000000000004ULL, {48, true, true, true}).Reason == LaunchRejectUCetInvalid);
}

void CheckPl3AndFredDiagnostics(TestState& state) {
    const knhv::CetUserContract unavailable{48, true, true, false};
    CheckPublishedRejection(state, "PL3_SSP read failure identifies its MSR",
                             knhv::CheckLaunchPl3Ssp(false, 0, unavailable),
                             7, 0, 0x6A7);
    const uint64_t pointers[] = {4, 0xFFFF800000001004ULL};
    for (const uint64_t value : pointers) {
        CheckPublishedRejection(state, "nonzero PL3_SSP retains its raw value",
                                 knhv::CheckLaunchPl3Ssp(true, value, unavailable),
                                 8, value, 0x6A7);
    }
    Check(state, "zero PL3_SSP retains launch acceptance",
          knhv::CheckLaunchPl3Ssp(true, 0, unavailable).Reason == LaunchRejectNone);
    for (const uint64_t value : {4ULL, 0xFFFF800000001004ULL}) {
        Check(state, "private CET_U admits aligned nonzero PL3 with bit2 independently of live SSP",
            knhv::CheckLaunchPl3Ssp(true, value, {48, true, true, true}).Reason == LaunchRejectNone);
    }
    for (const uint64_t value : {1ULL, 2ULL, 3ULL, 1ULL << 48}) {
        CheckPublishedRejection(state, "invalid PL3 preserves its exact rejection value",
            knhv::CheckLaunchPl3Ssp(true, value, {48, true, true, true}), 15, value, 0x6A7);
    }
    Check(state, "PL3 uses CPU57 canonicality and still requires physical shadow stacks",
        knhv::CheckLaunchPl3Ssp(true, 0x1000000000004ULL, {57, true, true, true}).Reason == LaunchRejectNone &&
        knhv::CheckLaunchPl3Ssp(true, 0x1000000000004ULL, {48, true, true, true}).Reason == LaunchRejectPl3SspInvalid &&
        knhv::CheckLaunchPl3Ssp(true, 4, {48, false, true, true}).Reason == LaunchRejectPl3SspInvalid);
    CheckPublishedRejection(state, "active FRED preserves CR4 and its mask",
                             knhv::CheckLaunchFred(0x100B50EF8ULL),
                             9, 0x100B50EF8ULL, 0x100000000ULL);
    Check(state, "inactive FRED retains launch acceptance",
          knhv::CheckLaunchFred(0xB50EF8).Reason == LaunchRejectNone);
}

void CheckLaunchXssDiagnostics(TestState& state) {
    constexpr uint64_t saved = 0x1000;
    constexpr uint64_t different = 0x1800;
    CheckPublishedRejection(state, "XSS read failure records the MSR identity",
                             knhv::CheckLaunchXss(false, 0, saved, saved),
                             10, 0, 0xDA0);
    CheckPublishedRejection(state, "XSS live drift records the live and saved values",
                             knhv::CheckLaunchXss(true, different, saved, saved),
                             11, different, saved);
    CheckPublishedRejection(state, "XSS guest snapshot mismatch records both values",
                             knhv::CheckLaunchXss(true, saved, saved, different),
                             12, different, saved);
    Check(state, "XSS matching snapshots allow first entry at zero or nonzero",
          knhv::CheckLaunchXss(true, 0, 0, 0).Reason == LaunchRejectNone &&
              knhv::CheckLaunchXss(true, saved, saved, saved).Reason == LaunchRejectNone);
}

void CheckPlainXsaveDiagnostics(TestState& state) {
    CheckPublishedRejection(state, "XSAVE rejection records observed and expected sizes",
                             knhv::CheckLaunchXsaveSize(976, 1024),
                             13, 976, 1024);
    Check(state, "the XSAVE size check accepts matching sizes",
          knhv::CheckLaunchXsaveSize(976, 976).Reason == LaunchRejectNone);
}

void CheckPublication(TestState& state) {
    DiagnosticRecord record;
    record.LaunchRejectReason = 2;
    record.LaunchRejectArg0 = 0x1234;
    record.LaunchRejectArg1 = 0x5678;
    bool published = false;
    const bool rejected = knhv::PublishLaunchRejection(
        record, {}, [&](volatile long*, long) { published = true; });
    Check(state, "accepted checks preserve an existing failure diagnostic",
          !rejected && !published && record.LaunchRejectReason == 2 &&
              record.LaunchRejectArg0 == 0x1234 &&
              record.LaunchRejectArg1 == 0x5678);
    CheckPublishedRejection(state, "PT read failure keeps its reason and args",
                             {LaunchRejectPtMsrRead, 0x239C27EB, 0x570},
                             1, 0x239C27EB, 0x570);
    CheckPublishedRejection(state, "active PT keeps its reason and args",
                             {LaunchRejectPtTraceActive, 0x3001, 0x239C27EB},
                             2, 0x3001, 0x239C27EB);
}

void CheckRollbackDiagnostics(const fs::path& root, TestState& state) {
    const auto lifecycle = ReadText(root / "src/core/vmm.cpp", state);
    const auto crash = ReadText(root / "src/vmx/vmx_crash.cpp", state);
    const auto capability = ReadText(root / "src/vmx/nested_capability_probe.cpp", state);
    Check(state, "native capability publication rejects a complete matrix from a previous launch",
          ContainsInOrder(capability, {"bool PublishNestedCapabilityObservation()",
              "g_NestedCapabilityGeneration", "knhv::BuildVmxCapabilityMatrix(",
              "if (matrix.valid_count != 0 && matrix.generation != generation)",
              "knhv::NestedRuntimeReason::GenerationInvalid", "return false;",
              "knhv::BuildNestedRuntimeProfile(", "g_NestedCapabilityMatrix = matrix;"}));
    Check(state, "early startup rejection runs rollback under the lifecycle owner",
          ContainsInOrder(lifecycle, {"auto rejectStart = [](NTSTATUS status)",
              "StopHypervisorInternal(true);", "return status;",
              "BeginNestedCapabilityObservation();"}));
    Check(state, "all-core launch rechecks the allocated CPU count after preflight",
          ContainsInOrder(lifecycle, {"ALLCPU staged bring-up", "WaitTargetOperation(i, deadline",
              "if (!IsStartupProcessorCountStable())", "return rejectTopologyChange();",
              "InterlockedExchange(&g_HvLaunchProbeCompleted, 1);", "if constexpr (kUseBroadcastLaunch)"}));
    const std::string all_core_success = "[KNHV] all-core runtime contract passed:";
    Check(state, "all-core success is recorded only after the last topology gate and Running",
          ContainsInOrder(lifecycle, {"all-core final", "PublishNestedCapabilityObservation()",
              "if (!IsStartupProcessorCountStable())", "return rejectTopologyChange();",
              "InterlockedExchange(&g_HvLifecycle, kHvLifecycleRunning);",
              all_core_success.c_str()}) &&
              lifecycle.find(all_core_success) == lifecycle.rfind(all_core_success));
    Check(state, "a topology mismatch reports the observed count and rolls back",
          ContainsInOrder(lifecycle, {"static bool IsStartupProcessorCountStable()",
              "KeQueryActiveProcessorCountEx(ALL_PROCESSOR_GROUPS)",
              "if (observed == g_ProcessorCount) return true;",
              "processor count changed", "g_ProcessorCount, observed", "return false;",
              "const auto rejectTopologyChange", "StopHypervisorInternal(true);",
              "ReleaseCoordinatorAffinity(", "STATUS_DEVICE_CONFIGURATION_ERROR"}));
    Check(state, "both stop paths finish diagnostic cleanup before publishing idle",
          ContainsInOrder(lifecycle, {"static void CompleteNativeStop()",
              "g_ProcessorCount = 0", "g_HostCr3 = 0", "g_VmxBasic = 0",
              "ResetNestedCapabilityObservation();", "ReleaseStoppedHvCrashBlob();",
              "InterlockedExchange(&g_HvLifecycle, kHvLifecycleIdle);"}) &&
          ContainsInOrder(lifecycle, {"void StopHypervisorInternal(bool startRollback)",
              "if (!g_VcpuData)", "CompleteNativeStop();", "return;",
              "ExFreePoolWithTag(releasedVcpus, TAG_HV00);",
              "CompleteNativeStop();"}) &&
          !Contains(lifecycle, "ReleaseHvCrashBlob();"));
    Check(state, "crash storage release requires a quiesced stop owner without a callback",
          ContainsInOrder(crash, {"void ReleaseStoppedHvCrashBlob()",
              "kHvLifecycleStopping", "g_VcpuData != nullptr", "IsHypervisorQuarantined()",
              "g_HvBugCheckReasonRegistered", "ExFreePoolWithTag(g_HvCrashBlob, TAG_HVCB)"}));
    Check(state, "callback removal holds the lifecycle through diagnostic cleanup",
          ContainsInOrder(crash, {"void UnregisterSecondaryDumpCallback()",
              "IsHypervisorQuarantined()", "InterlockedCompareExchange(", "&g_HvLifecycle,",
              "kHvLifecycleStopping", "kHvLifecycleIdle", "KeDeregisterBugCheckReasonCallback(",
              "KeBugCheckEx(", "g_HvBugCheckReasonRegistered = false;",
              "ReleaseStoppedHvCrashBlob();", "InterlockedExchange(&g_HvLifecycle, kHvLifecycleIdle);"}));
}

void CheckDumpReclamation(const fs::path& root, TestState& state) {
    const auto lifecycle = ReadText(root / "src/core/vmm.cpp", state);
    const auto crash = ReadText(root / "src/vmx/vmx_crash.cpp", state);
    Check(state, "stop unpublishes diagnostic vcpus before releasing any backing",
          ContainsInOrder(lifecycle, {"void StopHypervisorInternal(bool startRollback)",
              "if (!StopRuntimeWatchdog())", "if (rendezvousFailed || HasUnresolvedVcpu() ||",
              "HasUnresolvedTargetWork()", "kHvLifecycleQuarantined", "return;",
              "InterlockedExchangePointer(", "&g_VcpuData), nullptr)",
              "auto& vcpu = releasedVcpus[i]", "WriteHvTrace(&vcpu, i, HvTraceEventRollbackDone)",
              "MmFreeContiguousMemory(vcpu.VmxOnVirt)", "ExFreePoolWithTag(vcpu.TraceRing, TAG_HVTR)",
              "ExFreePoolWithTag(releasedVcpus, TAG_HV00)"}));

    const auto begin = crash.find("void CaptureHvCrashBlob(");
    const auto end = crash.find("extern \"C\" VOID HvSecondaryDumpDataCallback(", begin);
    const auto capture = begin != std::string::npos && end != std::string::npos
                             ? crash.substr(begin, end - begin) : std::string{};
    const auto firstRead = capture.find("g_VcpuData");
    Check(state, "crash capture keeps its header when the detached CPU view is empty",
          ContainsInOrder(capture, {"ReadPointerAcquire(", "&g_VcpuData",
              "const u32 availableSnapshots = vcpus ? g_ProcessorCount : 0U;",
              "blob->SnapshotCount = snapshotCount;", "blob->BugcheckCode = bugcheckCode;",
              "i < snapshotCount", "const VcpuContext& vcpu = vcpus[i]",
              "vcpu.TraceRing[slot]"}) &&
          firstRead != std::string::npos &&
          capture.find("g_VcpuData", firstRead + 1) == std::string::npos);
}

void CheckTargetWorkerHandleClose(const fs::path& root, TestState& state) {
    const auto stop = ReadText(root / "src/vmx/vmx_stop.cpp", state);
    Check(state, "a failed target worker close leaves the handle owned",
          ContainsInOrder(stop, {"static NTSTATUS CloseCompletedTargetWork",
              "ZwClose(work->ThreadHandle)", "closeStatus != STATUS_SUCCESS",
              "return closeStatus;", "work->ThreadHandle = nullptr;",
              "return STATUS_SUCCESS;"}));
    Check(state, "an on-time target wait requires closure before returning the worker result",
          ContainsInOrder(stop, {"NTSTATUS WaitTargetOperation",
              "if (waitStatus == STATUS_SUCCESS)", "closeStatus = CloseCompletedTargetWork(work);",
              "if (closeStatus == STATUS_SUCCESS) return work->Result;",
              "} else if (waitStatus == STATUS_TIMEOUT)"}));
    Check(state, "late confirmation and reclamation cannot bypass a failed target worker close",
          ContainsInOrder(stop, {"NTSTATUS WaitTargetOperation", "ResolveTargetWorkTimeout(",
              "ZwWaitForSingleObject(threadHandle, FALSE, &grace) != STATUS_SUCCESS",
              "closeStatus = CloseCompletedTargetWork(work);",
              "return closeStatus == STATUS_SUCCESS;",
              "CanConfirmLateTargetStop(*work, work->Result)",
              "*unresolved = true;", "if (closeStatus != STATUS_SUCCESS) return closeStatus;",
              "return waitStatus == STATUS_TIMEOUT ? STATUS_IO_TIMEOUT : waitStatus;"}) &&
          ContainsInOrder(stop, {"bool HasUnresolvedTargetWork()",
              "g_HvTargetCpuWork[i].ThreadHandle != nullptr", "return true;"}));
}

void CheckNativeProbeCoverage(const fs::path& root, TestState& state) {
    const auto probe = ReadText(root / "HV_PROBE_TESTER/native_vmx_probe.cpp", state);
    Check(state, "native probe uses the same active masks as the CPU matrix",
          Contains(probe, "../preflight/cpu_matrix_topology.h") &&
          ContainsInOrder(probe, {"const auto topology = QueryActiveProcessorTopology();",
              "const auto& processors = topology.processors;"}) &&
          !Contains(probe, "GetActiveProcessorCount(group)"));
    Check(state, "native probe confirms the original CPU coordinates before reporting success",
          ContainsInOrder(probe, {"const auto confirmed = QueryActiveProcessorTopology();",
              "confirmed.processors != processors", "return 2;",
              "VERDICT: every active logical processor"}));
    Check(state, "native probe joins unique in-range processor indices returned by the driver",
          ContainsInOrder(probe, {"const bool sameProcessor = round == 0 || ebx == result.ebx;",
              "result.ebx < seen.size() && !seen[result.ebx]", "seen[result.ebx] = 1;"}));
}

}  // namespace

void RunLaunchRejectionContract(const fs::path& root, TestState& state) {
    const auto launch = ReadText(root / "src/vmx/vmx_launch.cpp", state);
    Check(state, "both XSAVE layouts enter their own diagnostic stage",
          ContainsInOrder(launch, {"InterlockedExchange(&vcpu->LaunchCheckStage, LaunchCheckXsaveLayout);",
              "CaptureXstateCapabilities(", "vcpu->XstateCapabilities)",
              "VcpuFailed", "return 0;", "XstatePreservationFormat::Xsaves",
              "XstatePreservationFormat::Xsave", "ValidateXstatePreservationCpu("}) &&
          ContainsInOrder(launch, {"privateStatus != knhv::XstatePreservationStatus::Success",
              "VcpuFailed", "return 0;", "LaunchCheckVmxProfile"}));
    CheckWaitpkgDiagnostics(state);
    CheckUserCetDiagnostics(state);
    CheckPl3AndFredDiagnostics(state);
    CheckPlainXsaveDiagnostics(state);
    CheckLaunchXssDiagnostics(state);
    CheckPublication(state);
    CheckRollbackDiagnostics(root, state);
    CheckDumpReclamation(root, state);
    CheckTargetWorkerHandleClose(root, state);
    CheckNativeProbeCoverage(root, state);
}

}  // namespace knhv_tests
