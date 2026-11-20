#pragma once

#include <windows.h>

#include <filesystem>
#include <fstream>
#include <initializer_list>
#include <iostream>
#include <regex>
#include <string>
#include <string_view>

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
void RunSyntheticGuestBackingContract(TestState& state);
void RunVmxArchSemanticsContract(TestState& state);
void RunNativeSelectorSnapshotContract(TestState& state);
void RunNativeVmcsSwitchContract(TestState& state);
void RunNativeRestoreContract(TestState& state);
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
void RunNestedExecutionContract(TestState& state);
void RunSyntheticReflectionContract(TestState& state);
void RunNestedExitPacketContract(TestState& state);
void RunArtifactContract(const fs::path& root, const fs::path& driver,
                         TestState& state);
void RunSignatureContract(const fs::path& driver, bool allow_test_root,
                          TestState& state);
void RunHardwareContract(TestState& state);
void RunServiceContract(const std::wstring& name, bool start, bool stop,
                        TestState& state);

}  // namespace knhv_tests
