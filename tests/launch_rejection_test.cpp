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
    CheckPublishedRejection(state, "U_CET read failure identifies its MSR",
                             knhv::CheckLaunchUserCet(false, 0),
                             5, 0, 0x6A0);
    const uint64_t enabled[] = {1, 2, 4, 0x8000000000000007ULL};
    for (const uint64_t value : enabled) {
        CheckPublishedRejection(state, "active U_CET retains every source bit",
                                 knhv::CheckLaunchUserCet(true, value),
                                 6, value, 0x6A0);
    }
    Check(state, "zero U_CET retains launch acceptance",
          knhv::CheckLaunchUserCet(true, 0).Reason == LaunchRejectNone);
    Check(state, "inactive U_CET configuration retains launch acceptance",
          knhv::CheckLaunchUserCet(true, 0x8000000000000018ULL).Reason ==
              LaunchRejectNone);
}

void CheckPl3AndFredDiagnostics(TestState& state) {
    CheckPublishedRejection(state, "PL3_SSP read failure identifies its MSR",
                             knhv::CheckLaunchPl3Ssp(false, 0),
                             7, 0, 0x6A7);
    const uint64_t pointers[] = {1, 0x1234567812345678ULL, ~0ULL};
    for (const uint64_t value : pointers) {
        CheckPublishedRejection(state, "nonzero PL3_SSP retains its raw value",
                                 knhv::CheckLaunchPl3Ssp(true, value),
                                 8, value, 0x6A7);
    }
    Check(state, "zero PL3_SSP retains launch acceptance",
          knhv::CheckLaunchPl3Ssp(true, 0).Reason == LaunchRejectNone);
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
    Check(state, "early startup rejection runs rollback under the lifecycle owner",
          ContainsInOrder(lifecycle, {"auto rejectStart = [](NTSTATUS status)",
              "StopHypervisorInternal(true);", "return status;",
              "BeginNestedCapabilityObservation();"}));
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

}  // namespace

void RunLaunchRejectionContract(const fs::path& root, TestState& state) {
    const auto launch = ReadText(root / "src/vmx/vmx_launch.cpp", state);
    Check(state, "both XSAVE layouts enter their own diagnostic stage",
          Contains(launch,
              "InterlockedExchange(&vcpu->LaunchCheckStage, LaunchCheckXsaveLayout);\n"
              "        if (g_XsavesEnabled) {") &&
          ContainsInOrder(launch, {"CheckLaunchXsaveSize(localXsaveAreaSize,",
              "VcpuFailed", "return 0;", "LaunchCheckVmxProfile"}));
    CheckWaitpkgDiagnostics(state);
    CheckUserCetDiagnostics(state);
    CheckPl3AndFredDiagnostics(state);
    CheckPlainXsaveDiagnostics(state);
    CheckLaunchXssDiagnostics(state);
    CheckPublication(state);
    CheckRollbackDiagnostics(root, state);
    CheckDumpReclamation(root, state);
}

}  // namespace knhv_tests
