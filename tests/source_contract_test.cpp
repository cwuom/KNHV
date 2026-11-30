#include "test_support.h"
#include "resident_probe_session.h"

#include <algorithm>
#include <array>
#include <cstdint>

namespace knhv_tests {
namespace {

std::string Source(const fs::path& root, std::string_view relative,
                   TestState& state) {
    return ReadText(root / relative, state);
}

void CheckResidentProbeCompletion(TestState& state) {
    using knhv::DecideResidentProbeCompletion;
    using State = knhv::KnHvClientSessionState;
    using Action = knhv::ResidentProbeCompletion;
    Check(state, "resident preparation publishes on the original open reservation",
          DecideResidentProbeCompletion(State::Preparing, true, true) == Action::Publish);
    Check(state, "a closed file or changed binding cannot publish a resident preparation",
          DecideResidentProbeCompletion(State::Preparing, false, true) == Action::Discard &&
              DecideResidentProbeCompletion(State::Preparing, true, false) == Action::Discard);
    Check(state, "only the original preparation can return its cancelled slot",
          DecideResidentProbeCompletion(State::Cancelled, false, true) == Action::Cancel &&
              DecideResidentProbeCompletion(State::Cancelled, false, false) == Action::Discard);
    Check(state, "an old preparation cannot modify an empty or published slot",
          DecideResidentProbeCompletion(State::Empty, true, true) == Action::Discard &&
              DecideResidentProbeCompletion(State::Published, true, true) == Action::Discard);
}

void CheckResidentProbeReleaseLog(TestState& state) {
    using namespace knhv;
    ResidentProbeReleaseLog evidence = {};
    evidence.Record({{1, 9, 0}, ResidentProbeReleasePath::Explicit, true});
    for (u32 index = 1; index < kResidentProbeReleaseCapacity; ++index) {
        evidence.Record({{index + 1U, 9, 0}, ResidentProbeReleasePath::Cleanup, false});
    }
    const auto& first = evidence.records[0];
    const auto& last = evidence.records[kResidentProbeReleaseCapacity - 1U];
    Check(state, "resident release log preserves actual results through its full capacity",
          evidence.count == kResidentProbeReleaseCapacity && !evidence.overflow &&
              first.key.client_id == 1 && first.released &&
              last.key.client_id == kResidentProbeReleaseCapacity &&
              last.path == ResidentProbeReleasePath::Cleanup && !last.released);
    evidence.Record({{99, 9, 0}, ResidentProbeReleasePath::Unload, true});
    Check(state, "resident release log marks overflow without overwriting evidence",
          evidence.count == kResidentProbeReleaseCapacity && evidence.overflow &&
              first.key.client_id == 1 && last.key.client_id == kResidentProbeReleaseCapacity);
}

void CheckResidentProbeAllocationRelease(TestState& state) {
    using namespace knhv;
    struct Allocation {
        const ResidentProbeReleaseLog* log;
        u32 releases;
        u32 records_at_release;
    };
    const auto release = +[](Allocation* probe) {
        probe->records_at_release = probe->log->count;
        ++probe->releases;
    };
    ResidentProbeReleaseLog evidence = {};
    const HvSessionKey key{11, 4, 0};
    constexpr ResidentProbeReleasePath paths[] = {
        ResidentProbeReleasePath::Explicit, ResidentProbeReleasePath::Cleanup,
        ResidentProbeReleasePath::Unload, ResidentProbeReleasePath::Discarded};
    for (auto path : paths) {
        Allocation probe{&evidence, 0, 0};
        Allocation* owned = &probe;
        const u32 before = evidence.count;
        ReleaseResidentProbeAllocation(owned, release, key, path, evidence);
        const auto& receipt = evidence.records[before];
        Check(state, "software pool release precedes the receipt for this session and path",
              probe.releases == 1 && probe.records_at_release == before && owned == nullptr &&
                  evidence.count == before + 1 && !evidence.overflow && receipt.released &&
                  receipt.path == path && receipt.key.client_id == key.client_id &&
                  receipt.key.generation == key.generation);
        ReleaseResidentProbeAllocation(owned, release, key, path, evidence);
        Check(state, "an already cleared owner cannot return the allocation again",
              probe.releases == 1 && evidence.count == before + 1);
    }
    while (evidence.count < kResidentProbeReleaseCapacity) {
        evidence.Record({key, ResidentProbeReleasePath::Cleanup, true});
    }
    Allocation probe{&evidence, 0, 0};
    Allocation* owned = &probe;
    ReleaseResidentProbeAllocation(owned, release, key, ResidentProbeReleasePath::Unload, evidence);
    Check(state, "release evidence overflow cannot prevent a software allocation from being freed",
          probe.releases == 1 && owned == nullptr && evidence.overflow &&
              evidence.count == kResidentProbeReleaseCapacity);
}

void CheckLineLimits(const fs::path& root, TestState& state) {
    const std::array<fs::path, 6> roots = {
        root / "src", root / "tests", root / "tools",
        root / "HV_PROBE_TESTER", root / "benchmarks", root / "preflight"};
    for (const fs::path& directory : roots) {
        if (!fs::exists(directory)) continue;
        for (const fs::directory_entry& entry :
             fs::recursive_directory_iterator(directory)) {
            if (!entry.is_regular_file()) continue;
            const std::string extension = entry.path().extension().string();
            if (extension != ".cpp" && extension != ".h" &&
                extension != ".asm" && extension != ".inc" &&
                extension != ".ps1" && extension != ".bat") {
                continue;
            }
            std::ifstream file(entry.path());
            const bool readable = file.good();
            std::size_t line_count = 0;
            std::string line;
            while (std::getline(file, line)) ++line_count;
            const bool read_complete = !file.bad();
            Check(state, "file stays below 2000 lines",
                  readable && read_complete && line_count <= 2000,
                  entry.path().generic_string());
        }
    }
}

void CheckNoStaleReferenceNames(const fs::path& root, TestState& state) {
    const std::array<fs::path, 2> roots = {root / "src", root / "tests"};
    bool clean = true;
    std::string first_match;
    for (const fs::path& directory : roots) {
        if (!fs::exists(directory)) continue;
        for (const fs::directory_entry& entry :
             fs::recursive_directory_iterator(directory)) {
            if (!entry.is_regular_file()) continue;
            const std::string content = ReadText(entry.path(), state);
            const std::string forbidden = std::string("Hyper") + "Dbg";
            if (content.find(forbidden) != std::string::npos ||
                content.find("hyper" + std::string("dbg")) !=
                    std::string::npos) {
                clean = false;
                if (first_match.empty()) first_match = entry.path().string();
            }
        }
    }
    Check(state, "implementation has no stale reference-project names", clean,
          first_match);
}

void CheckProjectIdentity(const fs::path& root, TestState& state) {
    const std::string cmake = Source(root, "CMakeLists.txt", state);
    const std::string presets = Source(root, "CMakePresets.json", state);
    const std::string settings = Source(root, ".vscode/settings.json", state);
    const std::string readme = Source(root, "README.md", state);
    const std::string build_script =
        Source(root, "tools/Build-Driver.ps1", state);
    const std::string standalone_script =
        Source(root, "HV_PROBE_TESTER/build_msvc.bat", state);

    Check(state, "build targets use the KNHV identity",
          Contains(cmake, "project(KNHV") &&
              Contains(cmake, "wdk_add_driver(KNHV") &&
              Contains(cmake, "KNHV_ContractTests") &&
              Contains(cmake, "KNHV_FAULT_INJECTION") &&
              Contains(cmake, "OBJECT_DEPENDS") &&
              Contains(cmake, "vmx_asm.inc") &&
              Contains(presets, "KNHV Debug") &&
              Contains(presets, "KNHV.sys"));
    Check(state, "editor configuration resolves KNHV headers through CMake",
          Contains(settings, "${workspaceFolder}/src/include") &&
              Contains(settings, "compile_commands.json"));
    Check(state, "README documents the current project name and layout",
          Contains(readme, "# KNHV") && Contains(readme, "src/core") &&
              Contains(readme, "src/vmx") && Contains(readme, "KNHV.sys"));
    Check(state, "nested driver targets remain independently buildable",
          Contains(cmake, "KNHV_BUILD_NESTED_DRIVERS") &&
              Contains(cmake, "KNHV_Control") &&
              Contains(cmake, "KNHV_NestedTest") &&
              Contains(cmake, "KNHV-Control") &&
              Contains(cmake, "KNHV-NestedTest"));
    const std::string nested_probe =
        Source(root, "HV_PROBE_TESTER/nested_probe.cpp", state);
    Check(state, "nested probe uses the public device ABI",
          Contains(cmake, "KNHV_NestedProbe") &&
              Contains(presets, "KNHV_NestedProbe") &&
              Contains(nested_probe, "CreateFileW") &&
              Contains(nested_probe, "IOCTL_KNHV_NESTED_INSTRUCTION") &&
              Contains(nested_probe, "IOCTL_KNHV_REFLECT_EXIT"));
    const std::string native_probe =
        Source(root, "HV_PROBE_TESTER/native_vmx_probe.cpp", state);
    Check(state, "native probe is named and classified by the build",
          !fs::exists(root / "HV_PROBE_TESTER/hv_probe.cpp") &&
              Contains(native_probe, "kProbeLeaf") &&
              Contains(cmake, "KNHV_NativeVmxProbe") &&
              Contains(presets, "KNHV_NativeVmxProbe") &&
              Contains(cmake, "KNHV_ARTIFACT_ROOT") &&
              Contains(cmake, "RUNTIME_OUTPUT_DIRECTORY") &&
              Contains(cmake, "PDB_OUTPUT_DIRECTORY") &&
              Contains(cmake, "/INCREMENTAL:NO") &&
              Contains(readme, "bin/KNHV_NativeVmxProbe.exe") &&
              Contains(readme, "sys/KNHV.sys"));
    Check(state, "build helpers preserve the artifact layout",
          Contains(build_script, "KNHV_ARTIFACT_ROOT") &&
              Contains(build_script, "Join-Path $BuildDirectory \"sys\"") &&
              Contains(build_script, "Join-Path $BuildDirectory \"bin\"") &&
              Contains(build_script, "KNHV_NativeVmxProbe.exe") &&
              Contains(standalone_script, "native_vmx_probe.cpp") &&
              Contains(standalone_script, "build\\standalone") &&
              Contains(standalone_script, "/Fo:") &&
              Contains(standalone_script, "/INCREMENTAL:NO") &&
              Contains(standalone_script, "KNHV_NativeVmxProbe.exe"));
    Check(state, "kernel targets enforce W4 and warnings as errors",
          Contains(cmake, ":/W4>") && Contains(cmake, ":/WX>"));
}

void CheckNestedImplementation(const fs::path& root, TestState& state) {
    const std::string abi = Source(root, "src/include/knhv_abi.h", state);
    const std::string nested = Source(root, "src/include/knhv_nested.h", state);
    const std::string admission_header =
        Source(root, "src/include/knhv_nested_admission.h", state);
    const std::string admission_source =
        Source(root, "src/nested/nested_admission.cpp", state);
    const std::string admission_test =
        Source(root, "tests/nested_admission_test.cpp", state);
    const std::string nested_model_test =
        Source(root, "tests/nested_model_test.cpp", state);
    const std::string vmcs = Source(root, "src/nested/nested_vmcs.cpp", state);
    const std::string arch_rules =
        Source(root, "src/nested/vmx_arch_rules.cpp", state);
    const std::string instructions =
        Source(root, "src/nested/nested_instructions.cpp", state);
    const std::string native_bridge =
        Source(root, "src/vmx/nested_vmx_bridge.cpp", state);
    const std::string boot = Source(root, "src/boot/boot_contract.cpp", state);
    const std::string control =
        Source(root, "src/control/control_device.cpp", state);
    const std::string ioctl =
        Source(root, "src/include/knhv_control_ioctl.h", state);
    const std::string readme = Source(root, "README.md", state);
    Check(state, "isolated nested session binds its own paging backing",
          Contains(control, "BindSyntheticGuestBacking(") &&
              !Contains(control, "*guest_physical = linear;"));
    Check(state, "isolated backing is allocated in complete pages before device publication",
          ContainsInOrder(control,
              {"NTSTATUS InitializeControlDriver", "if (nested_test_driver != FALSE)",
               "ExAllocatePool2(", "POOL_FLAG_NON_PAGED",
               "sizeof(SyntheticGuestPagePool)", "STATUS_INSUFFICIENT_RESOURCES",
               "SyntheticGuestPagePool)->slots",
               "IoCreateSymbolicLink", "FreeSyntheticGuestPages(*extension)",
               "IoDeleteDevice(device)", "~DO_DEVICE_INITIALIZING"}) &&
          ContainsInOrder(control,
              {"bool InitializeNestedSession", "session - extension.sessions",
               "InitializeSyntheticGuestBacking(session->guest_memory",
               "extension.synthetic_guest_pages[slot]", "BindSyntheticGuestBacking"}));
    Check(state, "isolated backing is reset at session retirement before freeing its pool",
          ContainsInOrder(control,
              {"void ResetClientSession", "ResetSyntheticGuestBacking(session->guest_memory)",
               "RtlZeroMemory(session, sizeof(*session))"}) &&
          ContainsInOrder(control,
              {"void KnHvUnloadControlDriver", "IoReleaseRemoveLockAndWait",
               "ReleaseAllSessions(extension)", "FreeSyntheticGuestPages(*extension)",
               "IoDeleteDevice(device)"}));
    const std::string test_driver =
        Source(root, "src/test_driver/nested_test_driver.cpp", state);
    Check(state, "isolated EPT self-test reads back from the owned table destinations",
          ContainsInOrder(test_driver,
              {"bool ReadResidentProbeEntry", "index = kVmxProbePayloadPageCount",
               "storage.inventory.pages[index].backing_physical",
               "physical - base >= PAGE_SIZE", "ResidentPage(storage, index)",
               "RtlCopyMemory(destination, page + (physical - base), length)",
               "NTSTATUS VerifyResidentProbeTables", "auto& inventory = storage.inventory",
               "inventory.identity = identity", "auto& frames = storage.frames",
               "MmGetPhysicalAddress(ResidentPage(storage, index))",
               "BuildVmxProbeEptImage", "address.physical_bits, frames, storage.image)",
               "RtlCopyMemory(storage.ept_tables[level]",
               "storage.image.entries[level], PAGE_SIZE",
               "const Ept12Memory readback{&storage, ReadResidentProbeEntry}",
               "storage.space.max_physical_address_bits = address.physical_bits",
               "storage.nx_supported = address.nx == VmxProbeNxState::Supported",
               "const VmxProbeResidentBacking backing{inventory, storage.image, frames, storage.space",
               "storage.guest_tables, readback, FindResidentProbePayload",
               "storage.nx_supported",
               "VerifyVmxProbePreparedBacking(backing, identity, storage.image.ept_pointer,",
               "kSelfCheckTicket, storage.payload[kCodePageIndex], storage.payload[kResultPageIndex]"}) &&
              !Contains(test_driver, "MmMapIoSpace") && !Contains(test_driver, "__vmx"));
    Check(state, "isolated EPT self-test releases its temporary pages before device publication",
          ContainsInOrder(test_driver,
              {"ResidentProbeSelftestResult PrepareResidentProbe(",
               "PrepareVmxProbePayload(kSelfCheckTicket, storage.payload[kCodePageIndex]",
               "storage.payload[kResultPageIndex]",
               "PrepareVmxProbeGuestTables(storage.guest_tables)",
               "VerifyVmxProbeGuestTranslations(space, storage.guest_tables)",
               "VerifyResidentProbeTables(storage, space, identity, result)",
               "ExAllocatePool2(POOL_FLAG_NON_PAGED", "void FreeResidentProbe",
               "ExFreePoolWithTag(pool, kProbeReadbackTag)",
               "ResidentProbeSelftestResult RunResidentProbeSelftest(const VmxProbeCapabilityObservation&",
               "identity{kSelfCheckSession, address.generation, address.logical_index}",
               "AllocateResidentProbe()", "PrepareResidentProbe(*storage, identity, observation)",
               "FreeResidentProbe(*storage)",
               "NTSTATUS DriverEntry", "CaptureVmxProbeCapabilityObservation(kSelfCheckGeneration)",
               "RunResidentProbeSelftest(observation)",
               "return knhv::KnHvInitializeControlDriver"}));
    Check(state, "isolated VMCS preparation uses a separately owned page and the same CPU sample",
          ContainsInOrder(test_driver,
              {"UCHAR ept_tables", "VmxProbeVmcsPage vmcs", "VmxProbeEptImage image",
               "offsetof(KnHvSoftwareResidentProbe, vmcs) == kResidentPageCount * PAGE_SIZE",
               "NTSTATUS PrepareResidentVmcsPage", "MmGetPhysicalAddress(&storage.vmcs)",
               "VmxProbeVmcsBacking vmcs{storage.vmcs_frame, observation, storage.vmcs}",
               "PrepareVmxProbeVmcsPage(observation, storage.inventory",
               "VerifyUnexposedVmxProbeVmcs(vmcs, storage.inventory)",
               "KnHvSoftwareResidentProbe* PrepareSessionResidentProbe",
               "CaptureVmxProbeCapabilityObservation(key.client_id)",
               "PrepareResidentProbe(*storage, identity, observation)",
               "probe session VMCS page:"}) && !Contains(test_driver, "__vmx"));
    Check(state, "failed isolated registration returns the slot without publishing its key",
          ContainsInOrder(control,
              {"NTSTATUS HandleRegisterClient", "HvRegisterClientOut response = {}",
               "!InitializeNestedSession(*extension, session)", "ReleaseClientSession(",
               "response.status = HvStatus::NestedUnavailable", "} else {",
               "response.client_id = client_id", "response.generation = generation"}));
    Check(state, "isolated resident preparation runs between reservation and publication",
          ContainsInOrder(control,
              {"bool CompleteResidentProbeRegistration", "prepare(key)", "const bool prepared = staged != nullptr",
               "KeAcquireSpinLock(&extension.state_lock", "DecideResidentProbeCompletion(session.state",
               "IsControlFileOpen(owner_file)", "SessionMatchesKey",
               "session.resident_probe = staged", "KnHvClientSessionState::Published",
               "ReleaseResidentProbeAllocation(staged", "ResidentProbeReleasePath::Discarded",
               "ResidentProbeCompletion::Cancel", "ReleaseClientSession(extension, &session)",
               "KeReleaseSpinLock(&extension.state_lock", "probe session cancelled:"}) &&
          ContainsInOrder(control,
              {"NTSTATUS HandleRegisterClient", "AllocateSession(extension, owner_file)",
               "KeReleaseSpinLock(&extension->state_lock, old_irql);\n    if (",
               "CompleteResidentProbeRegistration(", "*output = response;"}));
    Check(state, "file cleanup cancels an in-flight preparation without reusing its slot",
          ContainsInOrder(control,
              {"void ReleaseSessionsForFile", "KnHvClientSessionState::Preparing",
               "KnHvClientSessionState::Cancelled", "ReleaseClientSession"}) &&
          ContainsInOrder(control,
              {"KnHvClientSession* FindSession", "KnHvClientSessionState::Published",
               "session->owner_file == owner_file", "SessionMatchesKey"}));
    Check(state, "only the isolated driver supplies a resident preparation and release pair",
          ContainsInOrder(test_driver,
              {"PrepareSessionResidentProbe", "PrepareResidentProbe", "ReleaseSessionResidentProbe",
               "KnHvResidentProbeLifecycle", "PrepareSessionResidentProbe, ReleaseSessionResidentProbe",
               "KnHvInitializeControlDriverWithProbe"}) &&
          ContainsInOrder(control,
              {"void ResetClientSession", "session->resident_probe", "resident_lifecycle.release",
               "RtlZeroMemory(session, sizeof(*session))"}));
    const auto control_header = Source(root, "src/control/knhv_control_device.h", state);
    Check(state, "the unloadable control device releases software-owned allocations synchronously",
          Contains(control_header, "void (*release)(KnHvSoftwareResidentProbe* backing)") &&
          Contains(control_header, "KnHvSoftwareResidentProbe* resident_probe") &&
          ContainsInOrder(control,
              {"void ResetClientSession", "ReleaseResidentProbeAllocation(session->resident_probe",
               "RtlZeroMemory(session, sizeof(*session))"}) &&
          ContainsInOrder(test_driver,
              {"void FreeResidentProbe", "ExFreePoolWithTag(pool, kProbeReadbackTag)",
               "void ReleaseSessionResidentProbe", "FreeResidentProbe(*backing)"}) &&
          !Contains(test_driver, "VmxProbeRoundTrip") &&
          !Contains(test_driver, "TryReleasePages(") &&
          !Contains(test_driver, "RetainForHardware(") &&
          !Contains(test_driver, "AuthorizeEntry("));
    Check(state, "explicit release returns success only after returning the software allocation",
          ContainsInOrder(control,
              {"NTSTATUS HandleReleaseSession",
               "ReleaseClientSession(*extension, session, ResidentProbeReleasePath::Explicit)",
               "KeReleaseSpinLock(&extension->state_lock, old_irql)",
               "return SetIrpResult(irp, STATUS_SUCCESS, 0);"}) &&
          ContainsInOrder(control,
              {"void ReleaseClientSession", "ResetClientSession(extension, session, path)",
               "--extension.active_sessions"}));
    Check(state, "isolated release evidence is emitted only after the device is drained",
          ContainsInOrder(control,
              {"void KnHvUnloadControlDriver", "IoReleaseRemoveLockAndWait",
               "ReleaseAllSessions(extension)", "FreeSyntheticGuestPages(*extension)",
               "PrintResidentProbeReleases(*extension)", "IoDeleteDevice(device)"}));
    Check(state, "isolated IOCTL observes operand failures inside its session lock",
          ContainsInOrder(control,
              {"const VmxInstruction instruction = input->instruction;",
               "KeAcquireSpinLock(&extension->state_lock",
               "DispatchSyntheticInstruction(session->guest_memory",
               "session->nested_vcpu, session_key, instruction, request_id",
               "KeReleaseSpinLock(&extension->state_lock"}));
    Check(state, "nested ABI is versioned and size checked",
          Contains(abi, "kAbiVersion") &&
              Contains(abi, "IsVersionedBufferValid") &&
              Contains(abi, "kFlagSyntheticSnapshot") &&
              Contains(abi, "struct HvSessionKey") &&
              Contains(nested, "struct NestedVcpu"));
    Check(state, "VMCS12 field rules enforce control masks",
          Contains(vmcs, "reserved_zero_mask") &&
              Contains(vmcs, "(requested | allowed0) & allowed1") &&
              Contains(vmcs, "ValidateEntryState") &&
              Contains(vmcs, "WriteNestedVmcsFieldRaw") &&
              Contains(nested_model_test, "entry-time validation"));
    Check(state, "nested instruction dispatch separates VMfail and #UD",
          Contains(instructions, "Vmxon") &&
              Contains(instructions, "InjectUndefinedInstruction") &&
              Contains(instructions, "ReflectNestedExit"));
    Check(state, "nested instruction ABI validates opcode operand shapes",
          Contains(nested, "kInstructionSourceIsMemory") &&
              Contains(instructions, "IsVmxInstructionShapeValid") &&
              Contains(instructions, "IsVmwriteOperandShapeValid") &&
              Contains(nested_model_test, "register destination form"));
    Check(state, "nested instruction execution has an admission gate",
          Contains(nested, "BindNestedAdmission") &&
              Contains(nested, "IsNestedAdmissionActive") &&
              Contains(instructions, "HvStatus::NestedUnavailable") &&
              Contains(control, "BuildSyntheticNestedAdmission"));
    Check(state, "nested instructions honor per-feature admission masks",
          Contains(admission_header, "IsNestedAdmissionFeatureGranted") &&
              Contains(admission_source, "required_ept_vpid_caps") &&
              Contains(vmcs, "IsAdmissionFeatureGranted") &&
              Contains(vmcs, "AdvanceNestedGeneration") &&
              Contains(instructions, "kVmxFeatureInvept") &&
              Contains(instructions, "kNestedInvvpidAllContexts") &&
              Contains(nested_model_test, "masks EPT invalidation"));
    Check(state, "native nested bridge publishes verified VMX completion and status flags",
          Contains(native_bridge, "return knhv_native::CompleteNativeVmxInstruction(") &&
              Contains(native_bridge, "vcpu->NestedLastRflags = result.rflags;") &&
              Contains(native_bridge, "context->HaltVm = 1"));
    Check(state, "native nested bridge does not use host mappings as guest backing",
          !Contains(native_bridge, "MmGetPhysicalAddress(") &&
              !Contains(native_bridge, "MmGetVirtualForPhysical(") &&
              !Contains(native_bridge, "MmIsAddressValid("));
    Check(state, "native nested bridge rejects absent backing before dispatch",
          ContainsInOrder(native_bridge,
              {"DecodeInstruction(", "BeginNativeOperand(",
               "HvStatus::NestedUnavailable", "RecordNestedResult(",
               "InjectGuestException(context, 6, false);", "return false;",
               "DispatchNestedPreparedWithOperands("}));
    Check(state, "nested EPT paths validate the complete EPTP encoding",
          Contains(instructions, "DecodeEptPointer") &&
              Contains(arch_rules, "DecodeEptPointer") &&
              Contains(arch_rules, "IsEptpConfigValid") &&
              Contains(nested_model_test, "invalid EPTP encoding"));
    Check(state, "nested layer admission is explicit and fail-closed",
          Contains(admission_header, "NestedLayerOffer") &&
              Contains(admission_header, "NestedAdmissionRequest") &&
              Contains(admission_source, "ParentNotForwarding") &&
              Contains(admission_source, "SyntheticNotAllowed") &&
              Contains(admission_test, "third-level hypervisor"));
    Check(state, "BootL0 contract records owner uniqueness and recovery",
          Contains(boot, "owner_count") && Contains(boot, "Recovery") &&
              Contains(boot, "HandoffWindows"));
    Check(state, "control device uses buffered IO and a restricted ACL",
          Contains(ioctl, "METHOD_BUFFERED") &&
              Contains(control, "SDDL_DEVOBJ_SYS_ALL_ADM_ALL") &&
              Contains(control, "IoAcquireRemoveLock") &&
              Contains(control, "VersionedInputFits") &&
              Contains(ioctl, "IOCTL_KNHV_RELEASE_SESSION") &&
              Contains(control, "KnHvDispatchUnsupported") &&
              Contains(control, "owner_file") &&
              Contains(control, "ReleaseSessionsForFile") &&
              Contains(control, "ReadPointerAcquire(&file->FsContext) == file") &&
              ContainsInOrder(control,
                  {"NTSTATUS KnHvDispatchDeviceControl", "!IsControlFileOpen(owner_file)",
                   "switch (stack->Parameters.DeviceIoControl.IoControlCode)"}));
    Check(state, "control cleanup retires the file before returning its sessions",
          Contains(control, "MajorFunction[IRP_MJ_CLEANUP] = KnHvDispatchCleanupOrClose") &&
              Contains(control, "MajorFunction[IRP_MJ_CLOSE] = KnHvDispatchCleanupOrClose") &&
              ContainsInOrder(control,
                  {"NTSTATUS KnHvDispatchCleanupOrClose", "IoAcquireRemoveLock(",
                   "KeAcquireSpinLock(&extension->state_lock", "IsControlFileOpen(owner_file)",
                   "InterlockedExchangePointer(&owner_file->FsContext, nullptr)",
                   "ReleaseSessionsForFile(extension, owner_file)",
                   "KeReleaseSpinLock(&extension->state_lock", "IoReleaseRemoveLock(",
                   "return CompleteIrp(irp, result, 0);"}));
    Check(state, "client registration revalidates its file while owning the session lock",
          ContainsInOrder(control,
              {"NTSTATUS HandleRegisterClient", "KeAcquireSpinLock(&extension->state_lock",
               "!IsControlFileOpen(owner_file)", "KeReleaseSpinLock(&extension->state_lock",
               "return SetIrpResult(irp, STATUS_INVALID_HANDLE", "AllocateSession(extension, owner_file)"}));
    Check(state, "nested runtime status is exposed as a read-only contract",
          Contains(ioctl, "IOCTL_KNHV_QUERY_NESTED_RUNTIME") &&
              Contains(ioctl, "HvQueryNestedRuntimeOut") &&
              Contains(control, "HandleQueryNestedRuntime") &&
              Contains(control, "ClassifyNestedRuntimeProfile") &&
              Contains(control, "InitializeNestedRuntimeProfile"));
    Check(state, "large session cleanup avoids stack temporaries",
          Contains(control, "RtlZeroMemory(session, sizeof(*session));") &&
              !Contains(control, "extension->sessions[index] = {};") &&
              !Contains(control, "*session = {};"));
    Check(state, "nested vcpu initialization avoids stack temporaries",
          Contains(vmcs, "bytes[index] = 0;") &&
              !Contains(vmcs, "*vcpu = {};"));
    const std::size_t handler_begin = control.find("NTSTATUS HandleQueryCaps");
    const std::size_t dispatch_begin =
        control.find("extern \"C\" NTSTATUS KnHvDispatchCreate");
    const bool handlers_defer_completion =
        handler_begin != std::string::npos &&
        dispatch_begin != std::string::npos && dispatch_begin > handler_begin &&
        control.substr(handler_begin, dispatch_begin - handler_begin)
                .find("CompleteIrp") == std::string::npos;
    Check(state, "remove lock is released before IRP completion",
          handlers_defer_completion &&
              ContainsInOrder(control,
                              {"const ULONG_PTR information = irp->IoStatus.Information;",
                               "IoReleaseRemoveLock(&extension->remove_lock, irp);",
                               "return CompleteIrp(irp, result, information);"}));

    const std::string control_inf =
        Source(root, "drivers/control/KNHV-Control.inf", state);
    const std::string nested_inf =
        Source(root, "drivers/nested_test/KNHV-NestedTest.inf", state);
    Check(state, "the two driver packages have separate services",
          Contains(control_inf, "AddService=KNHV-Control") &&
              Contains(nested_inf, "AddService=KNHV-NestedTest") &&
              Contains(control_inf, "KNHV-Control.cat") &&
              Contains(nested_inf, "KNHV-NestedTest.cat"));
    Check(state, "auxiliary driver packages run from the Driver Store",
          Contains(control_inf, "PnpLockdown=1") &&
              Contains(control_inf, "DriverCopyFiles=13") &&
              Contains(control_inf, "ServiceBinary=%13%\\KNHV-Control.sys") &&
              Contains(nested_inf, "PnpLockdown=1") &&
              Contains(nested_inf, "DriverCopyFiles=13") &&
              Contains(nested_inf,
                       "ServiceBinary=%13%\\KNHV-NestedTest.sys"));
    Check(state, "auxiliary drivers do not execute physical VMXON",
          Contains(control, "MakeFallbackCapabilitySnapshot") &&
              !Contains(control, "__vmx_on") &&
              !Contains(control, "__writemsr"));
    Check(state, "synthetic nested capability is laboratory-only",
          Contains(readme, "kFlagSyntheticSnapshot") &&
              Contains(readme, "laboratory-only") &&
              Contains(readme, "file-object binding") &&
              Contains(readme, "does not verify") &&
              Contains(control, "synthetic_model") &&
              Contains(control, "virtualization_ready") &&
              Contains(control, "!synthetic_model"));
}

void CheckModuleBoundaries(const fs::path& root, TestState& state) {
    struct ModuleContract {
        std::string_view file;
        std::array<std::string_view, 2> symbols;
    };
    const std::array<ModuleContract, 10> modules = {{
        {"src/core/vmm.cpp", {"StartHypervisor", "StopHypervisorInternal"}},
        {"src/core/vmm_state.cpp", {"g_HvLifecycle", "WriteHvTrace"}},
        {"src/vmx/vmx_features.cpp",
         {"InitializeVmxFeatureContract", "BuildVmxCapabilityProfile"}},
        {"src/vmx/vmx_diagnostics.cpp",
         {"VmWriteChecked", "IsValidGuestState"}},
        {"src/vmx/vmx_crash.cpp",
         {"CaptureHvCrashBlob", "RegisterSecondaryDumpCallback"}},
        {"src/vmx/vmx_teardown_state.cpp",
         {"HvClearCurrentVmcsAndRecord", "UpdateNativeTeardownContract"}},
        {"src/vmx/vmx_exit.cpp", {"VmExitHandler", "HandleMsrRead"}},
        {"src/vmx/vmx_vmcs.cpp", {"SetupVmcs", "GetTssBase"}},
        {"src/vmx/vmx_launch.cpp",
         {"PrepareHvCallback", "LaunchBroadcastDpcRoutine"}},
        {"src/vmx/vmx_stop.cpp", {"StopHvCallback", "QueueTargetOperation"}},
    }};

    for (const ModuleContract& module : modules) {
        const std::string content = Source(root, module.file, state);
        bool present = !content.empty();
        for (const std::string_view symbol : module.symbols) {
            present = present && Contains(content, symbol);
        }
        Check(state, "module owns its declared responsibility", present,
              module.file);
    }

    const std::string facade = Source(root, "src/core/vmm.cpp", state);
    Check(state, "lifecycle facade remains compact",
          std::count(facade.begin(), facade.end(), '\n') <= 2000,
          "src/core/vmm.cpp");
}

void CheckPublicInterface(const fs::path& root, TestState& state) {
    const std::string header = Source(root, "src/include/vmm.h", state);
    const std::array<std::string_view, 7> api = {
        "extern \"C\" NTSTATUS StartHypervisor();",
        "extern \"C\" void StopHypervisor();",
        "extern \"C\" bool IsHypervisorStopComplete();",
        "extern \"C\" bool IsHypervisorQuarantined();",
        "extern \"C\" void QuarantineHypervisorImage();",
        "bool InitializeVmxFeatureContract();",
        "u32 GetXsaveStateSize();",
    };
    bool complete = true;
    for (const std::string_view declaration : api) {
        complete = complete && Contains(header, declaration);
    }
    Check(state, "public lifecycle API is explicit", complete,
          "src/include/vmm.h");
    Check(state, "public header does not include implementation",
          !Contains(header, "vmm_internal.h"), "src/include/vmm.h");
}

std::string AssemblySources(const fs::path& root, TestState& state) {
    static constexpr std::array<std::string_view, 4> kAssemblyFiles = {
        "src/asm/vmx_asm.inc",
        "src/asm/vmx_entry.asm",
        "src/asm/vmx_instructions.asm",
        "src/asm/vmx_launch.asm",
    };
    std::string result;
    for (const std::string_view relative : kAssemblyFiles) {
        result.append("\n; source: ");
        result.append(relative);
        result.push_back('\n');
        result.append(ReadText(root / relative, state));
    }
    return result;
}

void CheckAssemblyContract(const fs::path& root, TestState& state) {
    const std::string assembly = AssemblySources(root, state);
    const bool split = !fs::exists(root / "src/asm/arch.asm") &&
                       fs::exists(root / "src/asm/vmx_asm.inc") &&
                       fs::exists(root / "src/asm/vmx_entry.asm") &&
                       fs::exists(root / "src/asm/vmx_instructions.asm") &&
                       fs::exists(root / "src/asm/vmx_launch.asm");
    Check(state, "assembly is split by responsibility", split,
          "src/asm");
    const std::array<std::string_view, 11> required = {
        "PUBLIC HvVmWrite",
        "vmwrite rcx, rdx",
        "PUBLIC HvVmReadChecked",
        "vmread r8, rcx",
        "xsaves64 [rsp]",
        "xrstors64 [rsp]",
        "call VmExitHandler",
        "call HvClearCurrentVmcsAndRecord",
        "call HvCaptureFatalSnapshotPreVmxoff",
        "call MarkCurrentVcpuParked",
        "call HvFatalBugCheck",
    };
    bool complete = true;
    for (const std::string_view token : required) {
        complete = complete && Contains(assembly, token);
    }
    Check(state, "assembly and C++ use the documented ABI", complete,
          "src/asm");
    const std::size_t vmwrite_begin = assembly.find("HvVmWrite proc");
    const std::size_t vmwrite_end =
        assembly.find("HvVmWrite endp", vmwrite_begin);
    const std::string vmwrite =
        vmwrite_begin != std::string::npos && vmwrite_end > vmwrite_begin
            ? assembly.substr(vmwrite_begin, vmwrite_end - vmwrite_begin)
            : std::string{};
    Check(state, "VMWRITE keeps field and value in the C++ ABI order",
          Contains(vmwrite, "vmwrite rcx, rdx") &&
              !Contains(vmwrite, "vmwrite rdx, rcx"),
          "RCX=field, RDX=value");
    const std::string internal =
        Source(root, "src/include/vmm_internal.h", state);
    const std::string diagnostics =
        Source(root, "src/vmx/vmx_diagnostics.cpp", state);
    Check(state, "VMWRITE call sites preserve the field-value contract",
          Contains(internal, "u64 HvVmWrite(u64 field, u64 value)") &&
              ContainsInOrder(diagnostics,
                              {"HvVmWrite(field, value)",
                               "const bool success = VmxOk(flags)"}),
          "field is passed in RCX and value in RDX");
    Check(state, "assembly has no old reference-project symbol",
          assembly.find(std::string("Hyper") + "Dbg") == std::string::npos &&
              assembly.find("hyper" + std::string("dbg")) ==
                  std::string::npos);

    const std::string common = Source(root, "src/include/common.h", state);
    Check(state, "guest frame offsets are guarded by static assertions",
          std::count(common.begin(), common.end(), '\n') > 0 &&
              Contains(common, "offsetof(GuestContext, Rax) == 0x1000") &&
              Contains(common, "offsetof(GuestContext, GuestXcr0) == 0x1108") &&
              Contains(common, "sizeof(GuestContext) <= 0x1178"));
}

void CheckFeatureGates(const fs::path& root, TestState& state) {
    const std::string main = Source(root, "src/core/main.cpp", state);
    const std::string features = Source(root, "src/vmx/vmx_features.cpp", state);
    const std::string exit = Source(root, "src/vmx/vmx_exit.cpp", state);
    const std::string vmcs = Source(root, "src/vmx/vmx_vmcs.cpp", state);
    const std::string internal = Source(root, "src/include/vmm_internal.h", state);
    const std::string launch = Source(root, "src/vmx/vmx_launch.cpp", state);
    const std::string launchRejection =
        Source(root, "src/include/knhv_launch_rejection.h", state);

    Check(state, "vendor is checked before VMX capability reads",
          ContainsInOrder(main, {"genuineIntel", "VMX_BASIC"}));
    Check(state, "firmware VMX policy is never provisioned by the driver",
          !Contains(main, "__writemsr(MSR_IA32_FEATURE_CONTROL") &&
              Contains(main, "IA32_FEATURE_CONTROL_VMXON_OUTSIDE_SMX"));
    Check(state, "legacy floating-point state has a fail-closed gate",
          Contains(main, "CR0.EM or CR0.TS") &&
              Contains(main, "CPUID_1_EDX_FXSR"));
    Check(state, "feature contract is sticky for one run",
          Contains(features, "g_VmxFeatureContractInitialized") &&
              Contains(features, "g_VmxFeatureContractValid"));
    Check(state, "XSAVES uses one immutable host mask",
          Contains(features, "g_XsavesMask") &&
              Contains(features, "g_HostXssMask"));
    Check(state, "CET entry and exit controls are paired",
          Contains(features, "VM_EXIT_LOAD_CET_STATE") &&
              Contains(features, "VM_ENTRY_LOAD_CET_STATE") &&
              Contains(vmcs, "HOST_S_CET") && Contains(vmcs, "GUEST_S_CET"));
    Check(state, "unsupported guest MSRs are intercepted",
          Contains(exit, "IsIntelPtMsr") && Contains(exit, "IsCetStateMsr") &&
              Contains(exit, "ConfigureMsrBitmap"));
    Check(state, "optional instructions use an all-CPU profile",
          Contains(internal, "kGuestOptionalProfileMask") &&
              Contains(Source(root, "src/core/vmm.cpp", state),
                       "g_VmxGuestOptionalProfileCandidate"));
    Check(state, "per-cpu launch rejects preserve Intel PT evidence",
          Contains(launchRejection, "LaunchRejectPtMsrRead") &&
              Contains(launchRejection, "LaunchRejectPtTraceActive") &&
              Contains(launch, "LaunchRejectArg0") &&
              Contains(launch, "cpuid7_ebx"));
    Check(state, "initial XSS validation and launch rollback leave the MSR untouched",
          ContainsInOrder(launch, {"vcpu->GuestXss = hostXss;",
              "LaunchCheckXss", "ReadMsrSafe(MSR_IA32_XSS, &currentXss)",
              "CheckLaunchXss", "RecordLaunchRejection", "LaunchCheckReady"}) &&
              !Contains(launch, "WriteMsrSafe(MSR_IA32_XSS") &&
              !Contains(launch, "__writemsr(MSR_IA32_XSS"));
    Check(state, "launch marks control register recovery before either write",
          ContainsInOrder(launch, {"vcpu->OriginalCr0 = localCr0;",
              "vcpu->OriginalCr4 = localCr4;",
              "restoreControlRegisters = true;",
              "__writecr0(AdjustCr0(", "__writecr4(AdjustCr4(",
              "__except (EXCEPTION_EXECUTE_HANDLER)", "if (restoreControlRegisters)",
              "__writecr0(vcpu->OriginalCr0);", "__writecr4(vcpu->OriginalCr4);",
              "InterlockedExchange(&vcpu->State, VcpuFailed);"}));
    Check(state, "launch records VMX and VMCS ownership before tracing",
          ContainsInOrder(launch, {"const u64 vmxonFlags = HvVmxOn",
              "vmxActive = VmxOk(vmxonFlags);", "HvTraceEventPostVmxon",
              "const u64 vmptrldFlags =", "&vcpu->VmcsCurrent,",
              "VmcsCurrentStateActive", "HvTraceEventPostVmptrld"}));
}

void CheckTeardownContract(const fs::path& root, TestState& state) {
    const std::string lifecycle = Source(root, "src/core/vmm.cpp", state);
    const std::string stop = Source(root, "src/vmx/vmx_stop.cpp", state);
    const std::string teardown =
        Source(root, "src/vmx/vmx_teardown_state.cpp", state);
    const std::string crash = Source(root, "src/vmx/vmx_crash.cpp", state);
    const std::string assembly = AssemblySources(root, state);

    Check(state, "start claims the lifecycle with an atomic transition",
          ContainsInOrder(lifecycle, {"kHvLifecycleStarting",
                                       "InterlockedCompareExchange"}));
    Check(state, "stop uses finite target deadlines and retries",
          Contains(stop, "kTargetOperationTimeout100ns") &&
              Contains(stop, "kStopRetryLimit") &&
              Contains(stop, "WaitTargetOperation"));
    Check(state, "the persistent watchdog uses the driver-managed system thread lifetime",
          ContainsInOrder(stop, {"VOID RuntimeWatchdogThread", "PsTerminateSystemThread(STATUS_SUCCESS)",
              "NTSTATUS StartRuntimeWatchdog", "PsCreateSystemThread(",
              "nullptr, nullptr, RuntimeWatchdogThread", "g_HvRuntimeWatchdogThread = threadHandle"}) &&
          ContainsInOrder(stop, {"NTSTATUS QueueTargetOperation", "IoCreateSystemThread(",
              "TargetCpuWorker"}));
    Check(state, "an interrupted watchdog join cannot permit storage reclamation",
          ContainsInOrder(stop, {"bool StopRuntimeWatchdog", "if (!threadHandle) return true;",
              "InterlockedExchange(&g_HvRuntimeWatchdogStop, 1)",
              "ZwWaitForSingleObject(threadHandle, FALSE, nullptr)",
              "waitStatus != STATUS_SUCCESS", "return false;", "ZwClose(threadHandle)",
              "closeStatus != STATUS_SUCCESS", "return false;", "g_HvRuntimeWatchdogThread = nullptr",
              "return true;"}) &&
          ContainsInOrder(lifecycle, {"void StopHypervisorInternal(bool startRollback)",
              "if (!StopRuntimeWatchdog())", "QuarantineUnresolvedTargetWork()", "return;",
              "MmFreeContiguousMemory"}) &&
          ContainsInOrder(lifecycle, {"bool IsHypervisorStopComplete",
              "g_HvRuntimeWatchdogThread == nullptr"}));
    Check(state, "single CPU startup publishes its watchdog before entering the running lifecycle",
          ContainsInOrder(lifecycle, {"DEBUG single-CPU runtime contract passed",
              "StartRuntimeWatchdog(debugCpu)", "kHvLifecycleRunning",
              "ReleaseCoordinatorAffinity", "return STATUS_SUCCESS;", "ALLCPU staged bring-up"}));
    Check(state, "stop recognizes confirmed completion only after joining the worker",
          ContainsInOrder(stop, {"NTSTATUS WaitTargetOperation",
              "const bool stopExecuting", "work->Operation == TargetOperationStop",
              "state == TargetWorkExecuting", "ResolveTargetWorkTimeout",
              "ZwWaitForSingleObject(threadHandle, FALSE, &grace)",
              "STATUS_SUCCESS", "CloseCompletedTargetWork(work)",
              "CanConfirmLateTargetStop(*work, work->Result)",
              "TargetWorkTimeoutDisposition::StopConfirmed",
              "return STATUS_SUCCESS;", "TargetWorkTimeoutDisposition::Drained",
              "return STATUS_IO_TIMEOUT;", "*unresolved = true;"}));
    Check(state, "stop confirmation requires the exact stop worker and released VMCS",
          ContainsInOrder(stop, {"bool CanConfirmLateTargetStop",
              "work.Operation != TargetOperationStop", "result != STATUS_SUCCESS",
              "TargetWorkSucceeded", "IsNativeProcessorStopConfirmed"}) &&
          ContainsInOrder(teardown, {"bool IsNativeProcessorStopConfirmed",
              "IsNativeStopCompletionConfirmed",
              "VcpuStopped", "LaunchStageStopped", "TeardownQuiesced",
              "TeardownRequest", "VmcsCurrentStateNone"}));
    Check(state, "a late launch DPC is drained before rollback keeps the timeout",
          ContainsInOrder(stop, {"void DrainTargetLaunchDpc",
              "KeRemoveQueueDpcEx(&work.Dpc, TRUE)", "&work.DpcQueued, 0",
              "NTSTATUS WaitTargetLaunchDpc", "waitStatus == STATUS_TIMEOUT",
              "ResolveLaunchDpcTimeout", "KeRemoveQueueDpc(&work->Dpc)",
              "kTargetCancelGrace100ns", "&grace", "LaunchDpcTimeoutDisposition::Completed",
              "DrainTargetLaunchDpc(*work)", "return STATUS_IO_TIMEOUT;",
              "*unresolved = true;"}));
    Check(state, "normal worker completion and retry require native release evidence",
          ContainsInOrder(stop, {"operation == TargetOperationStop",
              "StopHvCallback(", "result = IsNativeProcessorReleased(g_VcpuData[work->ProcessorIndex])",
              "TargetWorkSucceeded"}) &&
          ContainsInOrder(stop, {"NTSTATUS StopTargetProcessorWithRetries",
              "IsNativeProcessorReleased(*vcpu)", "return STATUS_SUCCESS;", "QueueTargetOperation"}) &&
          !Contains(stop, "IsVcpuStopTerminal("));
    Check(state, "final native coordinator is selected after draining work and confirming release",
          ContainsInOrder(lifecycle, {"const long reservedState",
              "if (!unresolved && !stopFailed && !HasUnresolvedTargetWork()",
              "i != reservedProcessor", "IsNativeProcessorReleased(g_VcpuData[i])",
              "BindCoordinatorToProcessor(nativeProcessor", "StopTargetProcessorWithRetries(reservedProcessor"}));
    Check(state, "native release proof gates coordinator binding and resource reclamation",
          ContainsInOrder(lifecycle, {"bool HasUnresolvedVcpu()",
              "!IsNativeProcessorReleased(g_VcpuData[i])", "return true;",
              "static bool StopUnreleasedProcessors()",
              "BindCoordinatorToProcessor(reservedProcessor", "void StopHypervisorInternal",
              "if (!StopRuntimeWatchdog())", "if (HasUnresolvedTargetWork())",
              "HasUnresolvedVcpu() && !StopUnreleasedProcessors()",
              "if (rendezvousFailed || HasUnresolvedVcpu() ||",
              "HasUnresolvedTargetWork()", "MmFreeContiguousMemory"}));
    Check(state, "unresolved work enters quarantine",
          ContainsInOrder(lifecycle, {"HasUnresolvedTargetWork()",
                                       "PinImageForParkedCpu()",
                                       "kHvLifecycleQuarantined"}));
    Check(state, "native release preserves rollback routes and checks VMCS ownership",
          ContainsInOrder(teardown, {"bool IsNativeProcessorReleased",
              "state == VcpuStopped", "return IsNativeProcessorStopConfirmed(vcpu)",
              "state == VcpuUninitialized && stage == LaunchStageNone", "state == VcpuFailed",
              "stage == LaunchStageEntry", "stage == LaunchStageVmxOn", "stage == LaunchStageAbort",
              "IsNativeLaunchReleaseConfirmed", "TeardownRequest", "VmcsCurrentStateNone"}));
    Check(state, "native teardown validates the descriptor contract",
          Contains(teardown, "UpdateNativeTeardownContract") &&
              Contains(teardown, "IsNativeTeardownSegmentValid"));
    Check(state, "stop retry prints 32-bit event fields at their declared width",
          ContainsInOrder(stop, {"stop retry: attempt=", "intr=0x%08X",
                                 "entry=0x%08X exit=0x%08X",
                                 "vectoring=0x%08X pending_dbg=0x%08X"}));
    Check(state, "teardown selector evidence is invalidated before VMREAD",
          ContainsInOrder(teardown, {"bool UpdateNativeTeardownContract",
              "&vcpu->NativeSelectorSnapshotValid, 0",
              "VmReadChecked(GUEST_CS_SELECTOR"}));
    Check(state, "teardown publishes selector evidence after a complete read",
          ContainsInOrder(teardown, {"if (!readOk)",
              "CaptureNativeSelectorSnapshot", "vcpu->NativeSelectorSnapshot =",
              "&vcpu->NativeSelectorSnapshotValid, 1"}));
    Check(state, "stop records both selector tuples and exact mismatch masks",
          Contains(stop, "selector_snapshot=%ld") &&
              Contains(stop, "guest_sel=%016llX/%016llX") &&
              Contains(stop, "host_sel=%016llX/%016llX") &&
              Contains(stop, "mismatch=0x%02X width=0x%02X"));
    const auto restoreBegin = assembly.find("HvRestoreStateAndReturn proc");
    const auto restoreEnd = assembly.find("HvRestoreStateAndReturn endp", restoreBegin);
    const auto restore = restoreBegin != std::string::npos && restoreEnd > restoreBegin
        ? assembly.substr(restoreBegin, restoreEnd - restoreBegin) : std::string{};
    Check(state, "native restore stages owned descriptor state before VMCLEAR",
          ContainsInOrder(restore, {"CTX_NATIVE_RESTORE", "RST_GDTR_BASE",
              "RST_DATA_SELECTORS", "call HvClearCurrentVmcsAndRecord"}));
    Check(state, "native restore reloads data selectors before FS and GS bases",
          ContainsInOrder(restore, {"vmxoff", "lgdt fword ptr [r9 + RST_GDTR_LIMIT]",
              "mov ds, ax", "mov es, ax", "mov ecx, MSR_FS_BASE",
              "mov fs, r11w\n    wrmsr", "mov ecx, MSR_GS_BASE",
              "mov gs, r11w\n    wrmsr", "mov dr7, rax"}));
    Check(state, "teardown checks data descriptor caches before native restore",
          Contains(teardown, "GUEST_DS_BASE") && Contains(teardown, "GUEST_ES_BASE") &&
              Contains(teardown, "GUEST_FS_AR_BYTES") &&
              Contains(teardown, "IsNativeDataSegmentRestorable") &&
              Contains(teardown, "HvNativeTeardownRejectDataCache"));
    const auto unload = Source(root, "src/vmx/vmx_diagnostics.cpp", state);
    Check(state, "only authenticated native unload publishes the restore image",
          ContainsInOrder(unload, {"authenticatedUnload && descriptorContractSafe",
              "VMEXIT_NATIVE_RESTORE_OFFSET", "&vcpu->NativeRestoreState",
              "c->AbortVm = 1"}));
    Check(state, "fatal assembly path records before VMXOFF",
          ContainsInOrder(assembly, {"HvCaptureFatalSnapshotPreVmxoff",
                                     "MarkCurrentVcpuParked", "vmxoff"}));
    Check(state, "native allocations use the current WDK pool API",
          Contains(lifecycle, "ExAllocatePool2") &&
              !Contains(lifecycle, "ExAllocatePoolWithTag") &&
              Contains(crash, "ExAllocatePool2") &&
              !Contains(crash, "ExAllocatePoolWithTag"));
}

void CheckFaultInjectionContract(const fs::path& root, TestState& state) {
    const std::string cmake = Source(root, "CMakeLists.txt", state);
    const std::string internal = Source(root, "src/include/vmm_internal.h", state);
    const std::string state_source = Source(root, "src/core/vmm_state.cpp", state);
    Check(state, "fault injection is opt-in at configure time",
          Contains(cmake, "KNHV_FAULT_INJECTION") &&
              Contains(cmake, "KNHV_TEST_FAIL_CPU") &&
              Contains(cmake, "KNHV_TEST_FAIL_STAGE"));
    Check(state, "fault stages are named and bounded",
          Contains(internal, "HvFaultBeforeVmxon") &&
              Contains(internal, "HvFaultTeardown") &&
              Contains(state_source, "ShouldInjectFault"));
}

void CheckBenchmarkContract(const fs::path& root, TestState& state) {
    const std::string cmake = Source(root, "CMakeLists.txt", state);
    const std::string build_script =
        Source(root, "tools/Build-Driver.ps1", state);
    const std::string run_script =
        Source(root, "tools/Run-Benchmarks.ps1", state);
    const std::string readme = Source(root, "README.md", state);
    const std::string common = Source(root, "benchmarks/bench_common.cpp", state);
    const std::string provenance =
        Source(root, "cmake/WriteBenchmarkProvenance.cmake", state);
    const std::array<std::string_view, 5> names = {
        "KNHV_NativeLikeBench", "KNHV_VmxExitBench", "KNHV_TscQpcBench",
        "KNHV_EptHookBench", "KNHV_DeviceIoBench"};
    bool targets_present = Contains(cmake, "KNHV_BUILD_BENCHMARKS") &&
                           Contains(cmake, "bcrypt") &&
                           Contains(cmake, "knhv_set_artifact_layout(${target} program)");
    bool artifacts_documented = true;
    for (const std::string_view name : names) {
        targets_present = targets_present && Contains(cmake, name);
        artifacts_documented =
            artifacts_documented && Contains(build_script, std::string(name) + ".exe") &&
            Contains(readme, std::string(name) + ".exe");
    }
    Check(state, "benchmark targets and artifact layout are explicit",
          targets_present && artifacts_documented);
    Check(state, "benchmarks compile the build-time Git provenance",
          Contains(cmake, "add_dependencies(${target} KNHV_BenchmarkProvenance)") &&
              Contains(cmake, "BYPRODUCTS \"${_knhv_bench_provenance}\"") &&
              Contains(common, "#include \"knhv_benchmark_provenance.h\"") &&
              Contains(provenance, "#define KNHV_BENCH_GIT") &&
              Contains(provenance, "#define KNHV_BENCH_SOURCE_DIRTY"));
    Check(state, "benchmark sources are present and user-mode only",
          fs::exists(root / "benchmarks/bench_common.h") &&
              fs::exists(root / "benchmarks/bench_common.cpp") &&
              !Contains(common, "__vmx") && !Contains(common, "__writemsr") &&
              Contains(common, "knhv-bench-1"));
    Check(state, "benchmark candidate mode fails closed",
          Contains(common, "KNHVControl") &&
              Contains(common, "KNHV_BOOT_L0") &&
              Contains(common, "not-comparable") &&
              Contains(common, "kExitBlocked"));
    Check(state, "benchmark runner records reproducible provenance",
          Contains(run_script, "knhv-bench-run-1") &&
              Contains(run_script, "expected_exit_code") &&
              Contains(run_script, "physical_dma_enabled") &&
              Contains(run_script, "SkipNativeGate"));
}

void CheckPreflightContract(const fs::path& root, TestState& state) {
    const std::string cmake = Source(root, "CMakeLists.txt", state);
    const std::string build_script =
        Source(root, "tools/Build-Driver.ps1", state);
    const std::string readme = Source(root, "README.md", state);
    const std::string common =
        Source(root, "preflight/preflight_common.cpp", state);
    const std::string header = Source(root, "preflight/preflight.h", state);
    Check(state, "preflight target and artifact are explicit",
          Contains(cmake, "KNHV_BUILD_PREFLIGHT") &&
              Contains(cmake, "KNHV_Preflight") &&
              Contains(cmake, "preflight/preflight_common.cpp") &&
              Contains(build_script, "KNHV_Preflight.exe") &&
              Contains(readme, "KNHV_Preflight.exe"));
    Check(state, "preflight is read-only and fail-closed",
          Contains(header, "GateState") &&
              Contains(common, "knhv-preflight-1") &&
              Contains(common, "EvaluateOwnerGate") &&
              Contains(common, "owner_gate") &&
              Contains(common, "EnumSystemFirmwareTables") &&
              Contains(common, "0x52414D44U") &&
              Contains(common, "DeviceIoControl") &&
              Contains(common, "IA32_FEATURE_CONTROL") &&
              Contains(common, "kExitBlocked") &&
              !Contains(common, "__vmx") && !Contains(common, "__writemsr"));
}

void CheckCpuMatrixProbeContract(const fs::path& root, TestState& state) {
    const std::string cmake = Source(root, "CMakeLists.txt", state);
    const std::string presets = Source(root, "CMakePresets.json", state);
    const std::string build_script =
        Source(root, "tools/Build-Driver.ps1", state);
    const std::string readme = Source(root, "README.md", state);
    const std::string probe = Source(root, "preflight/cpu_matrix_probe.cpp", state);
    Check(state, "CPU matrix probe has a reproducible executable artifact",
          Contains(cmake, "KNHV_BUILD_CPU_MATRIX") &&
              Contains(cmake, "KNHV_CpuMatrix") &&
              Contains(presets, "KNHV_CpuMatrix") &&
              Contains(build_script, "KNHV_CpuMatrix.exe") &&
              Contains(readme, "KNHV_CpuMatrix.exe"));
    Check(state, "CPU matrix verifies topology as well as per-processor CPUID",
          ContainsInOrder(probe, {"GetCurrentProcessorNumberEx", "SetThreadGroupAffinity",
              "__cpuidex", "GetThreadGroupAffinity", "knhv-cpu-matrix-1", "affinity_restored"}) &&
          ContainsInOrder(Source(root, "preflight/cpu_matrix_topology.h", state),
              {"GetActiveProcessorCount(ALL_PROCESSOR_GROUPS)", "GetLogicalProcessorInformationEx(RelationGroup",
               "DecodeActiveProcessorTopology", "processors.size() != topology.expected_count"}) &&
          ContainsInOrder(probe, {"QueryActiveProcessorTopology();", "QueryActiveProcessorTopology();",
              "confirmed.processors != processors", "collection.topology_error == ERROR_SUCCESS"}));
    Check(state, "CPU matrix probe never performs privileged bring-up",
          Contains(probe, "read_only") &&
              Contains(probe, "privileged_controls") &&
              Contains(probe, "no VMXON") &&
              !Contains(probe, "__vmx") &&
              !Contains(probe, "__readmsr") &&
              !Contains(probe, "__writemsr") &&
              !Contains(probe, "DeviceIoControl"));
}

void CheckEptTimeContract(const fs::path& root, TestState& state) {
    const std::string ept_header = Source(root, "src/include/knhv_ept.h", state);
    const std::string ept_source = Source(root, "src/ept/ept_model.cpp", state);
    const std::string time_header = Source(root, "src/include/knhv_time.h", state);
    const std::string time_source = Source(root, "src/time/time_contract.cpp", state);
    const std::string cmake = Source(root, "CMakeLists.txt", state);
    Check(state, "EPT model exposes bounded pointer and mapping contracts",
          Contains(ept_header, "EptpConfig") &&
              Contains(ept_header, "ResolveNestedEpt") &&
              Contains(ept_header, "ResolveEptComposition") &&
              Contains(ept_header, "CanPublishEptHook") &&
              Contains(ept_source, "kEptPhysicalAddressMask") &&
              Contains(ept_source, "kEptMappingFlagHostOwned"));
    Check(state, "EPT composition rejects ambiguous and stale mappings",
              Contains(ept_source, "HasMappingOverlap") &&
              Contains(ept_source, "MemoryTypeConflict") &&
              Contains(ept_source, "kEptCompositionMaxMappings") &&
              Contains(ept_source,
                       "l1_mapping->flags & kEptMappingFlagHostOwned"));
    Check(state, "EPT model publishes generations only after acknowledgements",
          Contains(ept_source, "BeginEptGeneration") &&
              Contains(ept_source, "AcknowledgeEptGeneration") &&
              Contains(ept_source, "PublishEptGeneration"));
    Check(state, "EPT hook updates use an auditable transaction lifecycle",
          Contains(ept_header, "EptHookMetadata") &&
              Contains(ept_header, "EptHookTransaction") &&
              Contains(ept_source, "BeginEptHookUpdate") &&
              Contains(ept_source, "IsEptHookTransactionLive") &&
              Contains(ept_source, "PublishEptHookUpdate") &&
              Contains(ept_source, "RollbackEptHookUpdate") &&
              Contains(ept_source, "QuarantineEptHookUpdate") &&
              Contains(ept_source, "ExpireEptHookUpdate"));
    const std::string ept_test =
        Source(root, "tests/ept_time_model_test.cpp", state);
    Check(state, "EPT hook tests cover rollback, budget, and overflow paths",
          Contains(ept_test, "hook transaction can roll back") &&
              Contains(ept_test, "expired published hook updates") &&
              Contains(ept_test, "rate budget") &&
              Contains(ept_test, "physical address overflow"));
    Check(state, "time model uses fixed-point transforms and monotonic gates",
          Contains(time_header, "TscTransform") &&
              Contains(time_header, "ComposeTscTransforms") &&
              Contains(time_source, "_umul128") &&
              Contains(time_source, "DriftExceeded") &&
              Contains(time_source, "kTimeFlagMonotonicClamp") &&
              Contains(time_source, "deadline_virtual_tsc <= now_virtual_tsc") &&
              Contains(time_source, "virtual_tsc < state->last_virtual_tsc") &&
              Contains(time_header, "NestedTimeState") &&
              Contains(time_source, "ReadNestedTime") &&
              Contains(ept_test, "generation-bound deadline"));
    Check(state, "EPT and time models are shared by the build graph",
          Contains(cmake, "src/ept/ept_model.cpp") &&
              Contains(cmake, "src/time/time_contract.cpp") &&
              Contains(cmake, "tests/ept_time_model_test.cpp"));
    Check(state, "pure EPT and time models contain no physical VMX instructions",
          !Contains(ept_source, "__vmx") && !Contains(ept_source, "__writemsr") &&
              !Contains(time_source, "__vmx") &&
              !Contains(time_source, "__writemsr"));
}

void CheckVmcs02Contract(const fs::path& root, TestState& state) {
    const std::string header = Source(root, "src/include/knhv_vmcs02.h", state);
    const std::string source = Source(root, "src/nested/vmcs02_model.cpp", state);
    const std::string test = Source(root, "tests/vmcs02_model_test.cpp", state);
    Check(state, "VMCS02 model exposes a separate image and policy",
          Contains(header, "Vmcs12Model") &&
              Contains(header, "Vmcs02Policy") &&
              Contains(header, "Vmcs02Image") &&
              Contains(source, "BuildVmcs02Model"));
    Check(state, "VMCS02 binds an L1 EPTP to a composed EPT02 root",
          Contains(header, "Vmcs02EptBinding") &&
              Contains(source, "BuildVmcs02ModelWithEpt") &&
              Contains(source, "ResolveVmcs02Ept") &&
              Contains(test, "separates L1 and composed roots"));
    Check(state, "VMCS02 exposes a generation-bound VPID namespace",
          Contains(header, "Vmcs02VpidBinding") &&
              Contains(source, "BindVmcs02Vpid") &&
              Contains(source, "ResolveVmcs02Vpid") &&
              Contains(test, "distinct L0 namespace"));
    Check(state, "VMCS02 model applies allowed masks and fixed CR checks",
          Contains(source, "AdjustControl") &&
              Contains(source, "IsFixedCrValid") &&
              Contains(source, "kVmcs02PrimaryActivateSecondary") &&
              Contains(source, "EptCompositionRequired"));
    Check(state, "VMCS02 tests cover success and fail-closed paths",
              Contains(test, "applies the L0 policy") &&
              Contains(test, "invalid EPTP") &&
              Contains(test, "contradictory policy controls"));
    Check(state, "VMCS02 model cannot execute physical VMX instructions",
          !Contains(source, "__vmx") && !Contains(source, "__writemsr") &&
              !Contains(source, "VMWRITE") && !Contains(source, "VMLAUNCH"));
    Check(state, "VMCS02 reader checks vCPU VMCS pointer ownership",
          Contains(source, "IsVmcsPointerOwned") &&
              Contains(test, "pointer outside the vCPU table"));
}

void CheckNestedExecutionContract(const fs::path& root, TestState& state) {
    const std::string header =
        Source(root, "src/include/knhv_nested_execution.h", state);
    const std::string source =
        Source(root, "src/nested/nested_execution.cpp", state);
    const std::string test =
        Source(root, "tests/nested_execution_test.cpp", state);
    const std::string cmake = Source(root, "CMakeLists.txt", state);
    Check(state, "nested execution exposes an explicit lifecycle context",
          Contains(header, "NestedExecutionContext") &&
              Contains(header, "NestedExecutionState") &&
              Contains(source, "PrepareNestedExecution") &&
              Contains(source, "RecordNestedExecutionExit") &&
              Contains(test, "binds all generations"));
    Check(state, "nested execution binds EPT, VPID, time, and interrupt state",
          Contains(header, "kNestedExecutionFlagEptBound") &&
              Contains(header, "kNestedExecutionFlagVpidBound") &&
              Contains(header, "kNestedExecutionFlagTimeBound") &&
              Contains(header, "kNestedExecutionFlagInterruptBound") &&
              Contains(source, "IsVmcs02EptBindingCompatible") &&
              Contains(source, "IsVmcs02VpidBindingCompatible") &&
              Contains(source, "IsNestedTimeStateValid") &&
              Contains(source, "IsInterruptStateValid"));
    Check(state, "nested execution rejects stale and quarantined transitions",
          Contains(source, "GenerationMismatch") &&
              Contains(source, "QuarantineRequired") &&
              Contains(test, "stale lifecycle generations") &&
              Contains(test, "quarantines a live context"));
    Check(state, "nested execution model is included in every pure target",
          Contains(cmake, "src/nested/nested_execution.cpp") &&
              Contains(cmake, "src/include/knhv_nested_execution.h") &&
              Contains(cmake, "tests/nested_execution_test.cpp"));
    Check(state, "nested execution model cannot execute physical VMX",
          !Contains(source, "__vmx") && !Contains(source, "__writemsr") &&
              !Contains(source, "VMWRITE") && !Contains(source, "VMLAUNCH"));
}

void CheckNestedExitPacketContract(const fs::path& root, TestState& state) {
    const std::string header =
        Source(root, "src/include/knhv_nested_exit.h", state);
    const std::string source =
        Source(root, "src/nested/nested_exit.cpp", state);
    const std::string test =
        Source(root, "tests/nested_exit_test.cpp", state);
    const std::string cmake = Source(root, "CMakeLists.txt", state);
    Check(state, "nested exit packet carries VMCS and generation identity",
          Contains(header, "NestedExitPacketV2") &&
              Contains(header, "l0_generation") &&
              Contains(header, "vmcs02_id") &&
              Contains(source, "IsNestedExitPacketV2Valid") &&
              Contains(test, "copies bounded VM-exit metadata"));
    Check(state, "nested exit packet validates optional architectural fields",
          Contains(header, "kNestedExitPacketFlagHasInterruption") &&
              Contains(header, "kNestedExitPacketFlagHasGuestPhysical") &&
              Contains(source, "IsInterruptionInfoValid") &&
              Contains(source, "reserved_tail") &&
              Contains(test, "interruption reserved bits"));
    Check(state, "nested exit packet reuses the exit policy gate",
          Contains(header, "EvaluateNestedExitPacketV2") &&
              Contains(source, "EvaluateExit") &&
              Contains(source, "GenerationMismatch") &&
              Contains(test, "quarantined before reflection"));
    Check(state, "nested exit packet is wired into pure build targets",
          Contains(cmake, "src/nested/nested_exit.cpp") &&
              Contains(cmake, "src/include/knhv_nested_exit.h") &&
              Contains(cmake, "tests/nested_exit_test.cpp"));
    Check(state, "nested exit packet performs no physical VMX operation",
          !Contains(source, "__vmx") && !Contains(source, "__writemsr") &&
              !Contains(source, "VMWRITE") && !Contains(source, "VMLAUNCH"));
}

void CheckVmcsShadowContract(const fs::path& root, TestState& state) {
    const std::string header =
        Source(root, "src/include/knhv_vmcs_shadow.h", state);
    const std::string source =
        Source(root, "src/nested/vmcs_shadow_model.cpp", state);
    const std::string test =
        Source(root, "tests/vmcs_shadow_model_test.cpp", state);
    const std::string cmake = Source(root, "CMakeLists.txt", state);
    Check(state, "VMCS shadow exposes link and bitmap contracts",
          Contains(header, "VmcsShadowCapabilities") &&
              Contains(header, "VmcsShadowConfig") &&
              Contains(header, "VmcsShadowImage") &&
              Contains(source, "ConfigMatchesCapabilities"));
    Check(state, "VMCS shadow routes bitmap misses to the shadow image",
          Contains(source, "ClassifyVmcsShadowAccess") &&
              Contains(source, "ApplyVmcsShadowAccess") &&
              Contains(source, "ReflectExit") &&
              Contains(source, "dirty_bitmap"));
    Check(state, "VMCS shadow lifecycle gates clear, rebind, and quarantine",
          Contains(source, "ClearVmcsShadow") &&
              Contains(source, "RebindVmcsShadow") &&
              Contains(source, "QuarantineVmcsShadow") &&
              Contains(test, "CPU migration") &&
              Contains(test, "quarantine blocks"));
    Check(state, "VMCS shadow model is wired into drivers and host tests",
          Contains(cmake, "src/nested/vmcs_shadow_model.cpp") &&
              Contains(cmake, "tests/vmcs_shadow_model_test.cpp"));
    Check(state, "VMCS shadow model performs no physical VMX operation",
          !Contains(source, "__vmx") && !Contains(source, "__vmread") &&
              !Contains(source, "__vmwrite") && !Contains(source, "VMWRITE") &&
              !Contains(source, "VMLAUNCH"));
}

void CheckIommuContract(const fs::path& root, TestState& state) {
    const std::string header = Source(root, "src/include/knhv_iommu.h", state);
    const std::string source = Source(root, "src/iommu/iommu_model.cpp", state);
    const std::string test = Source(root, "tests/iommu_model_test.cpp", state);
    const std::string cmake = Source(root, "CMakeLists.txt", state);
    Check(state, "IOMMU model exposes device, domain, and mapping contracts",
          Contains(header, "IommuDeviceProfile") &&
              Contains(header, "IommuDomain") &&
              Contains(header, "IommuDmaMapping") &&
              Contains(source, "PrepareIommuAssignment"));
    Check(state, "IOMMU assignment enforces isolation, reset, and generation",
          Contains(source, "kIommuDeviceHasRmrr") &&
              Contains(source, "kIommuDeviceResetReliable") &&
              Contains(source, "GenerationMismatch") &&
              Contains(source, "QuarantineIommuAssignment"));
    Check(state, "nested DMA translation is fail-closed",
          Contains(source, "ResolveNestedDma") &&
              Contains(source, "kIommuMappingHostOwned") &&
              Contains(test, "nested DMA translation") &&
              Contains(test, "unpinned DMA mappings"));
    Check(state, "IOMMU model is wired into drivers and host tests",
          Contains(cmake, "src/iommu/iommu_model.cpp") &&
              Contains(cmake, "tests/iommu_model_test.cpp"));
    Check(state, "IOMMU model performs no physical device or VMX access",
          !Contains(source, "IoGetDmaAdapter") &&
              !Contains(source, "MmMapIoSpace") &&
              !Contains(source, "DeviceIoControl") &&
              !Contains(source, "__vmx") && !Contains(source, "__writemsr"));
}

void CheckExitContract(const fs::path& root, TestState& state) {
    const std::string header = Source(root, "src/include/knhv_exit.h", state);
    const std::string source = Source(root, "src/exit/exit_model.cpp", state);
    const std::string test = Source(root, "tests/exit_model_test.cpp", state);
    const std::string cmake = Source(root, "CMakeLists.txt", state);
    Check(state, "exit model separates policy, records, and decisions",
          Contains(header, "ExitPolicy") && Contains(header, "ExitRecord") &&
              Contains(header, "ExitDecision") &&
              Contains(source, "EvaluateExit"));
    Check(state, "exit model reflects approved VMX and EPT paths",
          Contains(source, "kExitPolicyReflectVmx") &&
              Contains(source, "kExitPolicyReflectEpt") &&
              Contains(source, "ReflectToL1"));
    Check(state, "exit model quarantines unknown and host-owned exits",
          Contains(source, "ExitClass::Unknown") &&
              Contains(source, "kExitRecordHostOwned") &&
              Contains(test, "unknown exits never resume"));
    Check(state, "exit model is included in driver and host test graphs",
          Contains(cmake, "src/exit/exit_model.cpp") &&
              Contains(cmake, "tests/exit_model_test.cpp"));
    Check(state, "exit model executes no VMX or device operation",
          !Contains(source, "__vmx") && !Contains(source, "__writemsr") &&
              !Contains(source, "DeviceIoControl"));
}

void CheckCpuPolicyContract(const fs::path& root, TestState& state) {
    const std::string header =
        Source(root, "src/include/knhv_cpu_policy.h", state);
    const std::string source =
        Source(root, "src/vmx/cpu_policy_model.cpp", state);
    const std::string test =
        Source(root, "tests/cpu_policy_model_test.cpp", state);
    const std::string cmake = Source(root, "CMakeLists.txt", state);
    Check(state, "CPU policy model exposes bounded CPUID and MSR rules",
          Contains(header, "CpuidPolicy") && Contains(header, "MsrPolicy") &&
              Contains(header, "FilterCpuid") &&
              Contains(source, "EvaluateMsrAccess"));
    Check(state, "CPU policy hides unsupported VMX and topology state",
          Contains(source, "kCpuidExposeVmx") &&
              Contains(source, "kCpuidPreserveTopology") &&
              Contains(test, "hides VMX") &&
              Contains(test, "hides topology"));
    Check(state, "CPU policy fails closed for unknown or sensitive MSRs",
          Contains(source, "InjectGeneralProtection") &&
              Contains(source, "kMsrIa32Efer") &&
              Contains(test, "unknown MSRs") &&
              Contains(test, "sensitive EFER"));
    Check(state, "CPU policy model is wired into drivers and tests",
          Contains(cmake, "src/vmx/cpu_policy_model.cpp") &&
              Contains(cmake, "tests/cpu_policy_model_test.cpp"));
    Check(state, "CPU policy model performs no physical register access",
          !Contains(source, "__cpuid") && !Contains(source, "__readmsr") &&
              !Contains(source, "__writemsr") && !Contains(source, "__vmx"));
}

void CheckCpuMatrixContract(const fs::path& root, TestState& state) {
    const std::string header =
        Source(root, "src/include/knhv_cpu_matrix.h", state);
    const std::string source =
        Source(root, "src/vmx/cpu_matrix_model.cpp", state);
    const std::string test =
        Source(root, "tests/cpu_matrix_model_test.cpp", state);
    const std::string cmake = Source(root, "CMakeLists.txt", state);
    Check(state, "CPU matrix exposes fixed-layout sample and summary contracts",
          Contains(header, "CpuMatrixSample") &&
              Contains(header, "CpuMatrixSummary") &&
              Contains(header, "kCpuMatrixMaxProcessors") &&
              Contains(source, "BuildCpuMatrixSummary"));
    Check(state, "CPU matrix distinguishes incomplete and mixed processors",
          Contains(source, "CpuMatrixState::Incomplete") &&
              Contains(source, "CpuMatrixState::CompleteMixed") &&
              Contains(test, "mixed feature capabilities") &&
              Contains(test, "incomplete sample set"));
    Check(state, "CPU matrix requires explicit features for uniform readiness",
          Contains(source, "IsCpuMatrixUniform") &&
              Contains(source, "feature_intersection") &&
              Contains(test, "uniform complete summary"));
    Check(state, "CPU matrix model is wired into drivers and host tests",
          Contains(cmake, "src/vmx/cpu_matrix_model.cpp") &&
              Contains(cmake, "tests/cpu_matrix_model_test.cpp") &&
              Contains(cmake, "src/include/knhv_cpu_matrix.h"));
    Check(state, "CPU matrix model performs no privileged hardware access",
          !Contains(source, "__cpuid") && !Contains(source, "__readmsr") &&
              !Contains(source, "__writemsr") && !Contains(source, "__vmx"));
}

void CheckVmxCapabilityContract(const fs::path& root, TestState& state) {
    const std::string header =
        Source(root, "src/include/knhv_vmx_capability.h", state);
    const std::string source =
        Source(root, "src/vmx/vmx_capability_model.cpp", state);
    const std::string runtime_header =
        Source(root, "src/include/knhv_nested_runtime.h", state);
    const std::string runtime_source =
        Source(root, "src/nested/nested_runtime.cpp", state);
    const std::string probe =
        Source(root, "src/vmx/nested_capability_probe.cpp", state);
    const std::string preflight =
        Source(root, "src/vmx/vmx_probe_preflight.cpp", state);
    const std::string capture =
        Source(root, "src/vmx/vmx_probe_address_capture.cpp", state);
    const std::string test =
        Source(root, "tests/vmx_capability_model_test.cpp", state);
    const std::string cmake = Source(root, "CMakeLists.txt", state);
    Check(state, "VMX capability model exposes control and matrix contracts",
          Contains(header, "VmxControlCapability") &&
              Contains(header, "VmxCapabilitySample") &&
              Contains(header, "VmxCapabilityMatrix") &&
              Contains(source, "NormalizeVmxControlSet"));
    Check(state, "VMX capability model validates control dependencies",
          Contains(source, "kVmxPrimaryActivateSecondary") &&
              Contains(source, "kVmxSecondaryEnableEpt") &&
              Contains(source, "kVmxSecondaryEnableVpid") &&
              Contains(test, "explicit dependencies") &&
              Contains(test, "without basic EPT capability"));
    Check(state, "VMX capability matrix fails closed on mixed CPUs",
          Contains(source, "VmxCapabilityMatrixState::CompleteMixed") &&
              Contains(source, "ept_vpid_intersection") &&
              Contains(test, "mixed EPT capabilities"));
    Check(state, "VMX capability model is wired into host and driver graphs",
          Contains(cmake, "src/vmx/vmx_capability_model.cpp") &&
              Contains(cmake, "tests/vmx_capability_model_test.cpp") &&
              Contains(cmake, "src/include/knhv_vmx_capability.h"));
    Check(state, "VMX capability model performs no privileged access",
          !Contains(source, "__cpuid") && !Contains(source, "__readmsr") &&
              !Contains(source, "__writemsr") && !Contains(source, "__vmx") &&
              !Contains(source, "DeviceIoControl"));
    Check(state, "nested runtime keeps observation separate from execution",
          Contains(runtime_header, "Observed = 1") &&
              Contains(runtime_header, "ExecutableCandidate") &&
              Contains(runtime_source, "EngineNotIntegrated") &&
              Contains(test, "requires an integrated engine"));
    Check(state, "nested capability probe samples all required VMX MSRs",
          ContainsInOrder(preflight,
              {"kVmxPrimaryActivateSecondary", "ReadPairCapability(source, MSR_IA32_VMX_PROCBASED_CTLS2",
               "sample.secondary_controls.allowed_one & ept_or_vpid", "MSR_IA32_VMX_EPT_VPID_CAP"}) &&
              Contains(probe, "CaptureNestedCapabilitySample") &&
              Contains(probe, "BuildNestedRuntimeProfile") &&
              Contains(probe, "&matrix, false"));
    Check(state, "probe timer samples are separate from native engine admission",
          ContainsInOrder(preflight,
              {"CollectVmxProbeCapabilityObservation", "kVmxPinActivatePreemptionTimer",
               "source.read_msr(source.context, MSR_IA32_VMX_MISC", "DecodeVmxProbeTimerCapability"}) &&
              ContainsInOrder(probe,
              {"void CaptureNestedCapabilitySample", "CaptureVmxProbeCapabilityObservation(generation)",
               "NestedCapabilitySample = observation.sample", "NestedProbeTimerCapability = observation.timer"}) &&
              ContainsInOrder(probe,
              {"bool PublishNestedCapabilityObservation", "BuildNestedRuntimeProfile(",
               "&matrix, false", "nested probe timer: sampled="}));
    Check(state, "nested capability observation is wired into the build",
          Contains(cmake, "src/vmx/nested_capability_probe.cpp") &&
              Contains(cmake, "src/nested/nested_runtime.cpp") &&
              Contains(cmake, "src/include/knhv_nested_runtime.h"));
    const std::string isolated_driver =
        Source(root, "src/test_driver/nested_test_driver.cpp", state);
    Check(state, "native and isolated paths use the same read-only capability sampler",
          Contains(probe, "CaptureVmxProbeCapabilityObservation(") &&
              ContainsInOrder(isolated_driver,
                  {"CaptureVmxProbeCapabilityObservation(kSelfCheckGeneration)",
                   "ClassifyVmxProbeCapabilityGaps(observation.sample", "probe control observation:"}) &&
              ContainsInOrder(capture,
                  {"CaptureVmxProbeCapabilityObservation", "KeGetCurrentIrql()",
                   "current > DISPATCH_LEVEL", "KeRaiseIrqlToDpcLevel()",
                   "KeGetCurrentProcessorNumberEx(&processor)", "CollectVmxProbeCapabilityObservation",
                   "__finally", "KeLowerIrql(previous)"}) &&
              !Contains(capture, "__writemsr") && !Contains(capture, "__vmx"));
    Check(state, "private probe preflight reports only selected capability prerequisites",
          Contains(cmake, "src/vmx/vmx_probe_preflight.cpp") &&
          ContainsInOrder(probe,
              {"CaptureVmxProbeCapabilityObservation(generation)", "NestedProbeAddressSample = observation.address",
               "bool PublishNestedCapabilityObservation", "ClassifyVmxProbeCapabilityGaps(",
               "sample, timer, vcpu.NestedProbeAddressSample, generation, index)",
               "nested probe prerequisites: eligible=", "BuildNestedRuntimeProfile(", "&matrix, false"}));
}

void CheckInterruptContract(const fs::path& root, TestState& state) {
    const std::string header =
        Source(root, "src/include/knhv_interrupt.h", state);
    const std::string source =
        Source(root, "src/interrupt/interrupt_model.cpp", state);
    const std::string test =
        Source(root, "tests/interrupt_model_test.cpp", state);
    const std::string cmake = Source(root, "CMakeLists.txt", state);
    Check(state, "interrupt model exposes bounded events and decisions",
          Contains(header, "InterruptState") &&
              Contains(header, "PostedInterruptDescriptor") &&
              Contains(source, "SelectInterrupt"));
    Check(state, "interrupt model orders and gates pending injection",
          Contains(source, "Priority") && Contains(source, "IsBlocked") &&
              Contains(test, "priority") && Contains(test, "STI"));
    Check(state, "posted interrupts drain through the virtual event queue",
          Contains(source, "DrainPostedInterrupt") &&
              Contains(source, "kInterruptEventPosted") &&
              Contains(test, "posted interrupt"));
    Check(state, "posted interrupt batches fail without partial publication",
          Contains(source, "posted_count") &&
              Contains(source, "QueueFull") &&
              Contains(test, "atomically"));
    Check(state, "interrupt model is wired into drivers and tests",
          Contains(cmake, "src/interrupt/interrupt_model.cpp") &&
              Contains(cmake, "tests/interrupt_model_test.cpp"));
    Check(state, "interrupt model does not access physical APIC state",
          !Contains(source, "MmMapIoSpace") &&
              !Contains(source, "__readmsr") && !Contains(source, "__vmx"));
}

void CheckVpidContract(const fs::path& root, TestState& state) {
    const std::string header = Source(root, "src/include/knhv_vpid.h", state);
    const std::string source = Source(root, "src/vmx/vpid_model.cpp", state);
    const std::string test = Source(root, "tests/vpid_model_test.cpp", state);
    const std::string cmake = Source(root, "CMakeLists.txt", state);
    Check(state, "VPID model exposes versioned lease and shootdown contracts",
          Contains(header, "VpidLease") &&
              Contains(header, "ShootdownRequest") &&
              Contains(header, "ReclaimVpid") &&
              Contains(source, "CompleteShootdown"));
    Check(state, "VPID reclaim requires a completed matching shootdown",
          ContainsInOrder(source, {"bool ReclaimVpid", "ShootdownStateKind::Completed",
              "InvalidationCoversVpid"}) &&
              Contains(test, "cannot be reclaimed"));
    Check(state, "VPID model gates all-context invalidation and timeouts",
          Contains(source, "kShootdownAllowAllContext") &&
              Contains(source, "TimedOut") &&
              Contains(test, "explicit opt-in") &&
              Contains(test, "marked timed out"));
    Check(state, "VPID model is wired into drivers and host tests",
          Contains(cmake, "src/vmx/vpid_model.cpp") &&
              Contains(cmake, "tests/vpid_model_test.cpp"));
    Check(state, "VPID model executes no physical invalidation instruction",
          !Contains(source, "__vmx") && !Contains(source, "__invvpid") &&
              !Contains(source, "__invept") && !Contains(source, "__writemsr"));
}

void CheckWhpContract(const fs::path& root, TestState& state) {
    const std::string header = Source(root, "src/include/knhv_whp.h", state);
    const std::string source = Source(root, "src/whp/whp_model.cpp", state);
    const std::string test = Source(root, "tests/whp_model_test.cpp", state);
    const std::string cmake = Source(root, "CMakeLists.txt", state);
    Check(state, "WHP model exposes capability, partition, and vCPU contracts",
          Contains(header, "WhpCapabilities") &&
              Contains(header, "WhpPartition") &&
              Contains(header, "WhpVcpu") &&
              Contains(source, "CreateWhpPartition"));
    Check(state, "WHP model requires capabilities before nested configuration",
          Contains(source, "kWhpCapNestedVmx") &&
              Contains(source, "kWhpPartitionEnableNestedVmx") &&
              Contains(test, "without capability"));
    Check(state, "WHP model routes exits and rejects stale generations",
          Contains(source, "EvaluateWhpExit") &&
              Contains(source, "GenerationMismatch") &&
              Contains(test, "routes CPUID") &&
              Contains(test, "stale generations"));
    Check(state, "WHP model is wired into drivers and host tests",
          Contains(cmake, "src/whp/whp_model.cpp") &&
              Contains(cmake, "tests/whp_model_test.cpp"));
    Check(state, "WHP model performs no direct VMX or device operations",
          !Contains(source, "WHvCreatePartition") &&
              !Contains(source, "WHvRunVirtualProcessor") &&
              !Contains(source, "__vmx") && !Contains(source, "__writemsr") &&
              !Contains(source, "DeviceIoControl"));
}

void CheckWhpBrokerContract(const fs::path& root, TestState& state) {
    const std::string broker =
        Source(root, "src/broker/whp_broker.cpp", state);
    const std::string cmake = Source(root, "CMakeLists.txt", state);
    const std::string presets = Source(root, "CMakePresets.json", state);
    const std::string build_script =
        Source(root, "tools/Build-Driver.ps1", state);
    const std::string readme = Source(root, "README.md", state);
    Check(state, "WHP broker target and artifact are explicit",
          Contains(cmake, "KNHV_BUILD_WHP_BROKER") &&
              Contains(cmake, "KNHV_WHPBroker") &&
              Contains(presets, "KNHV_WHPBroker") &&
              Contains(build_script, "KNHV_WHPBroker.exe") &&
              Contains(readme, "KNHV_WHPBroker.exe"));
    Check(state, "WHP broker records a bounded capability snapshot",
          Contains(broker, "WHvGetCapability") &&
              Contains(broker, "LoadLibraryExW") &&
              Contains(broker, "RequiredQueriesPresent") &&
              Contains(broker, "knhv-whp-probe-1") &&
              Contains(broker, "partition_create_attempted"));
    Check(state, "WHP broker remains read-only and fail-closed",
          Contains(broker, "kExitBlocked") &&
              Contains(broker, "partition runner is not enabled") &&
              !Contains(broker, "WHvCreatePartition") &&
              !Contains(broker, "WHvSetupPartition") &&
              !Contains(broker, "WHvMapGpaRange") &&
              !Contains(broker, "WHvCreateVirtualProcessor") &&
              !Contains(broker, "WHvRunVirtualProcessor") &&
              !Contains(broker, "__vmx") && !Contains(broker, "__writemsr"));
}

void CheckAbiV2Contract(const fs::path& root, TestState& state) {
    const std::string abi = Source(root, "src/include/knhv_abi.h", state);
    const std::string ioctl =
        Source(root, "src/include/knhv_control_ioctl.h", state);
    const std::string provider = Source(root, "src/include/knhv_provider.h", state);
    const std::string implementation =
        Source(root, "src/provider/provider_v2.cpp", state);
    const std::string control =
        Source(root, "src/control/control_device.cpp", state);
    const std::string cmake = Source(root, "CMakeLists.txt", state);
    const std::string probe =
        Source(root, "HV_PROBE_TESTER/nested_probe.cpp", state);
    Check(state, "ABI v2 exposes bounded capability and lease structures",
          Contains(abi, "kAbiV2Version") &&
              Contains(abi, "HvCapabilitySnapshotV2") &&
              Contains(abi, "HvOwnerLeaseV2") &&
              Contains(abi, "IsAbiV2BufferValid") &&
              Contains(abi, "kAbiV2MaxStructSize"));
    Check(state, "ABI v2 IOCTLs are explicitly versioned",
          Contains(ioctl, "IOCTL_KNHV_QUERY_CAPS_V2") &&
              Contains(ioctl, "IOCTL_KNHV_ACQUIRE_LEASE_V2") &&
              Contains(ioctl, "IOCTL_KNHV_RELEASE_LEASE_V2"));
    Check(state, "provider v2 selection is shared and fail-closed",
          Contains(provider, "SelectProviderV2") &&
              Contains(provider, "LeaseMatchesCapabilityV2") &&
              Contains(implementation, "RequiredFeaturesKnown") &&
              Contains(implementation, "HardwareOwnerConflict") &&
              Contains(implementation, "kLeaseFlagSynthetic") &&
              !Contains(implementation, "__vmx") &&
              !Contains(implementation, "__writemsr"));
    Check(state, "control validates V2 leases and reports current synthetic admission",
          Contains(cmake, "src/provider/provider_v2.cpp") &&
              ContainsInOrder(control, {"HandleAcquireLeaseV2", "VersionedV2InputFits",
                  "if (use_unique_lease) request.flags &= ~kAcquireFlagUniqueSyntheticLease;",
                  "FindSession(extension, request.session,", "SelectProviderV2(",
                  "SyntheticSessionAdmissionStatus(", "IssueSyntheticLeaseIdentity(",
                  "session->lease = output->response.lease;", "HandleReleaseLeaseV2", "MatchesIssuedLease(",
                  "HandleQuerySession", "SyntheticSessionAdmissionStatus(", "IOCTL_KNHV_QUERY_CAPS_V2"}));
    Check(state, "release v2 validates the buffered input before touching the session",
          ContainsInOrder(control, {"NTSTATUS HandleReleaseLeaseV2", "const HvReleaseLeaseV2In request = *input;",
              "IsReleaseLeaseV2RequestValid(request, input_length)", "MatchesIssuedLease(",
              "session->lease_active = 0;", "output->request_id = request.request_id;"}) &&
              !Contains(control, "output->request_id = input->request_id;"));
    Check(state, "nested probe exercises the v2 lease lifecycle",
          Contains(probe, "QueryCapsV2") && Contains(probe, "QueryNestedRuntime") &&
              ContainsInOrder(probe, {"bool CheckQuarantinedSlot", "CheckLeaseRenewal(",
                  "QuerySession(", "ReleaseLeaseV2(", "AcquireSyntheticLease(",
                  "knhv::HvStatus::Quarantined", "probe quarantine:"}) &&
              Contains(probe, "IOCTL_KNHV_ACQUIRE_LEASE_V2"));
}

void CheckOwnerObservationContract(const fs::path& root, TestState& state) {
    const std::string header =
        Source(root, "src/include/knhv_owner_observation.h", state);
    const std::string implementation =
        Source(root, "src/provider/owner_observation.cpp", state);
    const std::string cmake = Source(root, "CMakeLists.txt", state);
    const std::string preflight =
        Source(root, "preflight/preflight_common.cpp", state);
    const std::string readme = Source(root, "README.md", state);
    Check(state, "owner observation contract is versioned and bounded",
          Contains(header, "OwnerObservation") &&
              Contains(header, "OwnerGateResult") &&
              Contains(header, "kOwnerObservationMaxStructSize") &&
              Contains(header, "IsOwnerObservationValid") &&
              Contains(implementation, "EvaluateOwnerGate") &&
              Contains(implementation, "ContradictoryEvidence"));
    Check(state, "owner observation model is shared by contract builds",
          Contains(cmake, "src/provider/owner_observation.cpp") &&
              Contains(cmake, "tests/owner_observation_model_test.cpp") &&
              Contains(cmake, "knhv_owner_observation.h"));
    Check(state, "owner observation remains a pure fail-closed model",
          !Contains(implementation, "__vmx") &&
              !Contains(implementation, "__writemsr") &&
              Contains(readme, "owner observation") &&
              Contains(preflight, "no VMXON"));
}

void CheckTargetEvidenceContract(const fs::path& root, TestState& state) {
    const std::string header =
        Source(root, "src/include/knhv_target_evidence.h", state);
    const std::string implementation =
        Source(root, "src/validation/target_evidence.cpp", state);
    const std::string test =
        Source(root, "tests/target_evidence_model_test.cpp", state);
    const std::string cmake = Source(root, "CMakeLists.txt", state);
    const std::string readme = Source(root, "README.md", state);
    Check(state, "target evidence exposes a bounded versioned manifest",
          Contains(header, "TargetEvidenceManifest") &&
              Contains(header, "TargetEvidenceGateRequest") &&
              Contains(header, "TargetEvidenceGateResult") &&
              Contains(header, "kTargetEvidenceMaxStructSize") &&
              Contains(implementation, "IsTargetEvidenceManifestValid"));
    Check(state, "target evidence binds profile stage flags and generation",
          Contains(implementation, "RequiredTargetEvidenceFlags") &&
              Contains(implementation, "GenerationMismatch") &&
              Contains(implementation, "SignatureUnverified") &&
              Contains(test, "dirty release source") &&
              Contains(test, "stale generation"));
    Check(state, "target evidence model is wired into drivers and tests",
          Contains(cmake, "src/validation/target_evidence.cpp") &&
              Contains(cmake, "tests/target_evidence_model_test.cpp") &&
              Contains(cmake, "knhv_target_evidence.h") &&
              Contains(readme, "target evidence manifest"));
    Check(state, "target evidence model performs no privileged operation",
          !Contains(implementation, "__vmx") &&
              !Contains(implementation, "__readmsr") &&
              !Contains(implementation, "__writemsr") &&
              !Contains(implementation, "DeviceIoControl"));
}

void CheckTargetEvidenceCodecContract(const fs::path& root,
                                      TestState& state) {
    const std::string header = Source(
        root, "src/include/knhv_target_evidence_codec.h", state);
    const std::string implementation = Source(
        root, "src/validation/target_evidence_codec.cpp", state);
    const std::string test =
        Source(root, "tests/target_evidence_codec_test.cpp", state);
    const std::string tool =
        Source(root, "tools/target_evidence_tool.cpp", state);
    const std::string cmake = Source(root, "CMakeLists.txt", state);
    const std::string presets = Source(root, "CMakePresets.json", state);
    const std::string build_script =
        Source(root, "tools/Build-Driver.ps1", state);
    const std::string readme = Source(root, "README.md", state);
    Check(state, "target evidence wire format is fixed and bounded",
          Contains(header, "TargetEvidenceWireHeader") &&
              Contains(header, "kTargetEvidenceWireMaxSize") &&
              Contains(header, "kTargetEvidenceWireEnvelopeSize") &&
              Contains(implementation, "ValidateHeader") &&
              Contains(implementation, "DigestMismatch"));
    Check(state, "target evidence codec covers corruption and callbacks",
          Contains(test, "payload tampering") &&
              Contains(test, "unsupported wire version") &&
              Contains(test, "MarkerVerifier") &&
              Contains(implementation, "BCryptHashData") &&
              Contains(header, "TargetEvidenceSignatureVerifier"));
    Check(state, "evidence tool is wired into both build configurations",
          Contains(cmake, "KNHV_BUILD_EVIDENCE_TOOL") &&
              Contains(cmake, "KNHV_EvidenceTool") &&
              Contains(presets, "KNHV_EvidenceTool") &&
              Contains(build_script, "KNHV_EvidenceTool.exe") &&
              Contains(readme, "KNHV_EvidenceTool.exe"));
    Check(state, "evidence codec and tool remain host-only",
          !Contains(implementation, "__vmx") &&
              !Contains(implementation, "__readmsr") &&
              !Contains(implementation, "__writemsr") &&
              !Contains(implementation, "DeviceIoControl") &&
              !Contains(tool, "DeviceIoControl") &&
              !Contains(tool, "VMXON"));
}

void CheckTargetEvidenceSignatureContract(const fs::path& root,
                                          TestState& state) {
    const std::string header = Source(
        root, "src/include/knhv_target_evidence_signature.h", state);
    const std::string implementation = Source(
        root, "src/validation/target_evidence_signature.cpp", state);
    const std::string test = Source(
        root, "tests/target_evidence_signature_test.cpp", state);
    const std::string tool = Source(
        root, "tools/target_evidence_tool.cpp", state);
    const std::string cmake = Source(root, "CMakeLists.txt", state);
    const std::string readme = Source(root, "README.md", state);
    Check(state, "signature verifier exposes bounded versioned records",
          Contains(header, "TargetEvidenceSignatureRequest") &&
              Contains(header, "TargetEvidenceSignatureResult") &&
              Contains(header, "kTargetEvidenceSignatureMaxPath") &&
              Contains(header, "PrivateTestRoot") &&
              Contains(implementation,
                       "IsTargetEvidenceSignatureResultValid"));
    Check(state, "signature verifier uses the offline WinVerifyTrust policy",
          Contains(implementation, "WinVerifyTrust") &&
              Contains(implementation, "WTD_REVOKE_NONE") &&
              Contains(implementation, "WTD_CACHE_ONLY_URL_RETRIEVAL") &&
              Contains(implementation, "WTD_STATEACTION_CLOSE"));
    Check(state, "signature verifier reports trusted and blocked evidence",
          Contains(test, "missing signature input") &&
              Contains(test, "private test root") &&
              Contains(tool, "--verify-signature") &&
              Contains(tool, "--allow-test-root") &&
              Contains(tool, "private_test_root_accepted"));
    Check(state, "signature verifier is built only for host tools and tests",
          Contains(cmake, "tests/target_evidence_signature_test.cpp") &&
              Contains(cmake, "src/validation/target_evidence_signature.cpp") &&
              Contains(cmake, "knhv_target_evidence_signature.h") &&
              Contains(cmake, "bcrypt wintrust") &&
              Contains(readme, "--verify-signature"));
    Check(state, "signature verifier performs no privileged operation",
          !Contains(implementation, "__vmx") &&
              !Contains(implementation, "__readmsr") &&
              !Contains(implementation, "__writemsr") &&
              !Contains(implementation, "DeviceIoControl") &&
              !Contains(tool, "DeviceIoControl") && !Contains(tool, "VMXON"));
}

void CheckTargetEvidenceWriterContract(const fs::path& root,
                                        TestState& state) {
    const std::string header = Source(
        root, "src/include/knhv_target_evidence_writer.h", state);
    const std::string implementation = Source(
        root, "src/validation/target_evidence_writer.cpp", state);
    const std::string test = Source(
        root, "tests/target_evidence_writer_test.cpp", state);
    const std::string tool = Source(
        root, "tools/target_evidence_tool.cpp", state);
    const std::string cmake = Source(root, "CMakeLists.txt", state);
    const std::string readme = Source(root, "README.md", state);
    Check(state, "manifest writer exposes bounded versioned records",
          Contains(header, "TargetEvidenceManifestWriteRequest") &&
              Contains(header, "TargetEvidenceManifestWriteResult") &&
              Contains(header, "kTargetEvidenceWriterMaxStructSize") &&
              Contains(header, "IsTargetEvidenceManifestWriteRequestValid") &&
              Contains(implementation, "BuildTargetEvidenceManifest"));
    Check(state, "manifest writer enforces evidence provenance policy",
          Contains(implementation, "kTargetEvidenceWriterFlagAllowSynthetic") &&
              Contains(implementation, "HardwareEvidenceRequired") &&
              Contains(implementation, "SignatureUntrusted") &&
              Contains(implementation, "SourceDirty") &&
              Contains(test, "synthetic evidence requires the allow flag") &&
              Contains(test, "native release commits a trusted signature"));
    Check(state, "manifest writer is used by synthetic package emission",
          Contains(tool, "TargetEvidenceSnapshot") &&
              Contains(tool, "BuildTargetEvidenceManifestFromSnapshot") &&
              Contains(cmake, "src/validation/target_evidence_writer.cpp") &&
              Contains(cmake, "tests/target_evidence_writer_test.cpp") &&
              Contains(cmake, "knhv_target_evidence_writer.h") &&
              Contains(readme, "manifest writer"));
    Check(state, "manifest writer remains a host-only boundary",
          !Contains(implementation, "__vmx") &&
              !Contains(implementation, "__readmsr") &&
              !Contains(implementation, "__writemsr") &&
              !Contains(implementation, "DeviceIoControl") &&
              !Contains(implementation, "WinVerifyTrust"));
}

void CheckTargetEvidenceSnapshotContract(const fs::path& root,
                                         TestState& state) {
    const std::string header =
        Source(root, "src/include/knhv_target_snapshot.h", state);
    const std::string implementation =
        Source(root, "src/validation/target_snapshot.cpp", state);
    const std::string test =
        Source(root, "tests/target_snapshot_test.cpp", state);
    const std::string tool =
        Source(root, "tools/target_evidence_tool.cpp", state);
    const std::string cmake = Source(root, "CMakeLists.txt", state);
    const std::string readme = Source(root, "README.md", state);
    Check(state, "target snapshot exposes bounded versioned records",
          Contains(header, "TargetEvidenceSnapshot") &&
              Contains(header, "TargetEvidenceSnapshotResult") &&
              Contains(header, "kTargetEvidenceSnapshotMaxStructSize") &&
              Contains(header, "ValidateTargetEvidenceSnapshot") &&
              Contains(implementation,
                       "BuildTargetEvidenceManifestFromSnapshot"));
    Check(state, "target snapshot recomputes CPU and VMX evidence",
          Contains(implementation, "BuildCpuMatrixSummary") &&
              Contains(implementation, "BuildVmxCapabilityMatrix") &&
              Contains(implementation, "GenerationMismatch") &&
              Contains(test, "forged CPU summary") &&
              Contains(test, "forged VMX summary"));
    Check(state, "target snapshot is wired into host tools and tests",
          Contains(cmake, "src/validation/target_snapshot.cpp") &&
              Contains(cmake, "tests/target_snapshot_test.cpp") &&
              Contains(cmake, "knhv_target_snapshot.h") &&
              Contains(tool, "MakeSyntheticSnapshot") &&
              Contains(readme, "snapshot adapter"));
    Check(state, "target snapshot remains a host-only boundary",
          !Contains(implementation, "__vmx") &&
              !Contains(implementation, "__readmsr") &&
              !Contains(implementation, "__writemsr") &&
              !Contains(implementation, "DeviceIoControl") &&
              !Contains(tool, "DeviceIoControl") &&
              !Contains(tool, "VMXON"));
}

void CheckTargetEvidenceSnapshotCodecContract(const fs::path& root,
                                              TestState& state) {
    const std::string header = Source(
        root, "src/include/knhv_target_snapshot_codec.h", state);
    const std::string implementation = Source(
        root, "src/validation/target_snapshot_codec.cpp", state);
    const std::string test =
        Source(root, "tests/target_snapshot_codec_test.cpp", state);
    const std::string tool =
        Source(root, "tools/target_evidence_tool.cpp", state);
    const std::string cmake = Source(root, "CMakeLists.txt", state);
    const std::string readme = Source(root, "README.md", state);
    const std::string gate_header = Source(
        root, "src/include/knhv_target_snapshot_gate.h", state);
    const std::string gate_implementation = Source(
        root, "src/validation/target_snapshot_gate.cpp", state);
    const std::string gate_test =
        Source(root, "tests/target_snapshot_gate_test.cpp", state);
    Check(state, "target snapshot codec exposes a bounded wire format",
          Contains(header, "TargetEvidenceSnapshotWireHeader") &&
              Contains(header, "kTargetEvidenceSnapshotWireMaxSize") &&
              Contains(header, "InspectTargetEvidenceSnapshotPackage") &&
              Contains(header, "GetTargetEvidenceSnapshotPackageDigest") &&
              Contains(header, "DecodeTargetEvidenceSnapshotPackage") &&
              Contains(implementation, "CalculatePayloadSize"));
    Check(state, "target snapshot codec integrity-checks and revalidates data",
          Contains(implementation, "BCryptHashData") &&
              Contains(implementation, "DigestMismatch") &&
              Contains(implementation, "IsTargetEvidenceSnapshotValid") &&
              Contains(test, "payload tampering") &&
              Contains(test, "embedded snapshot"));
    Check(state, "target snapshot codec is exposed by the evidence tool",
          Contains(cmake, "src/validation/target_snapshot_codec.cpp") &&
              Contains(cmake, "tests/target_snapshot_codec_test.cpp") &&
              Contains(cmake, "knhv_target_snapshot_codec.h") &&
              Contains(cmake, "src/validation/target_snapshot_gate.cpp") &&
              Contains(cmake, "tests/target_snapshot_gate_test.cpp") &&
              Contains(cmake, "knhv_target_snapshot_gate.h") &&
              Contains(tool, "--emit-synthetic-snapshot") &&
              Contains(tool, "--validate-snapshot") &&
              Contains(tool, "--gate-snapshot") &&
              Contains(readme, "validate-snapshot") &&
              Contains(readme, "gate-snapshot"));
    Check(state, "target snapshot codec remains a host-only boundary",
          !Contains(implementation, "__vmx") &&
              !Contains(implementation, "__readmsr") &&
              !Contains(implementation, "__writemsr") &&
              !Contains(implementation, "DeviceIoControl") &&
              !Contains(tool, "DeviceIoControl") &&
              !Contains(tool, "VMXON"));
    Check(state, "target snapshot gate binds decode and release policy",
          Contains(gate_header, "TargetEvidenceSnapshotGateResult") &&
              Contains(gate_header, "EvaluateTargetEvidenceSnapshotGate") &&
              Contains(gate_implementation,
                       "BuildTargetEvidenceManifestFromSnapshot") &&
              Contains(gate_implementation,
                       "EvaluateTargetEvidenceGate") &&
              Contains(gate_test, "profile mismatch") &&
              Contains(gate_test, "generation mismatch"));
    Check(state, "target snapshot gate remains host-only",
          !Contains(gate_implementation, "__vmx") &&
              !Contains(gate_implementation, "__readmsr") &&
              !Contains(gate_implementation, "DeviceIoControl"));
}

void CheckTargetEvidenceCollectorContract(const fs::path& root,
                                          TestState& state) {
    const std::string header =
        Source(root, "src/include/knhv_target_collector.h", state);
    const std::string implementation =
        Source(root, "src/validation/target_collector.cpp", state);
    const std::string test =
        Source(root, "tests/target_collector_test.cpp", state);
    const std::string cmake = Source(root, "CMakeLists.txt", state);
    const std::string readme = Source(root, "README.md", state);
    Check(state, "collector binding exposes versioned provenance records",
          Contains(header, "TargetEvidenceCollectorBinding") &&
              Contains(header, "TargetEvidenceCollectorBindingResult") &&
              Contains(header, "kTargetEvidenceCollectorFlagDigestVerified") &&
              Contains(implementation,
                       "ValidateTargetEvidenceCollectorBinding"));
    Check(state, "collector binding checks digest and generation identity",
          Contains(implementation, "DigestMismatch") &&
              Contains(implementation, "GenerationMismatch") &&
              Contains(implementation, "TimestampMismatch") &&
              Contains(implementation, "SignatureMismatch") &&
              Contains(test, "generation mismatch") &&
              Contains(test, "signature mismatch"));
    Check(state, "collector binding is wired into host contract tests",
          Contains(cmake, "src/validation/target_collector.cpp") &&
              Contains(cmake, "tests/target_collector_test.cpp") &&
              Contains(cmake, "knhv_target_collector.h") &&
              Contains(readme, "collector binding"));
    Check(state, "collector binding remains a host-only boundary",
          !Contains(implementation, "__vmx") &&
              !Contains(implementation, "__readmsr") &&
              !Contains(implementation, "__writemsr") &&
              !Contains(implementation, "DeviceIoControl") &&
              !Contains(implementation, "WinVerifyTrust"));
}

void CheckPureModels(TestState& state) {
    struct MsrBitmap {
        std::array<std::uint8_t, 0x1000> bytes{};

        static bool Resolve(std::uint32_t msr, bool write,
                            std::size_t& offset, std::uint8_t& mask) {
            std::uint32_t normalized = msr;
            std::uint32_t region = 0;
            if (msr <= 0x1FFFU) {
                region = write ? 0x800U : 0U;
            } else if (msr >= 0xC0000000U && msr <= 0xC0001FFFU) {
                region = write ? 0xC00U : 0x400U;
                normalized -= 0xC0000000U;
            } else {
                return false;
            }
            offset = region + ((normalized & 0x1FFFU) >> 3);
            mask = static_cast<std::uint8_t>(1U << (normalized & 7U));
            return offset < 0x1000U;
        }

        bool Set(std::uint32_t msr, bool write) {
            std::size_t offset = 0;
            std::uint8_t mask = 0;
            if (!Resolve(msr, write, offset, mask)) return false;
            bytes[offset] |= mask;
            return true;
        }

        bool IsSet(std::uint32_t msr, bool write) const {
            std::size_t offset = 0;
            std::uint8_t mask = 0;
            return Resolve(msr, write, offset, mask) &&
                   (bytes[offset] & mask) != 0;
        }

    } bitmap;

    Check(state, "MSR model accepts the low boundary", bitmap.Set(0, false));
    Check(state, "MSR model accepts the high boundary",
          bitmap.Set(0xC0001FFFU, true));
    Check(state, "MSR model separates read and write regions",
          bitmap.Set(0x1FFFU, false) && !bitmap.IsSet(0x1FFFU, true));
    Check(state, "MSR model rejects unsupported indices",
          !bitmap.Set(0x2000U, false) && !bitmap.Set(0x80000000U, true));

    const auto valid_xsave_mask = [](std::uint64_t mask,
                                     std::uint64_t supported) {
        return (mask & 3ULL) == 3ULL && (mask & ~supported) == 0;
    };
    Check(state, "XSTATE model requires x87 and SSE",
          !valid_xsave_mask(1ULL, 0x7ULL) &&
              valid_xsave_mask(0x7ULL, 0x7ULL));
    Check(state, "XSTATE model rejects an unenumerated component",
          !valid_xsave_mask(0xFULL, 0x7ULL));
}

}  // namespace

void RunSourceContract(const fs::path& root, TestState& state) {
    CheckResidentProbeCompletion(state);
    CheckResidentProbeReleaseLog(state);
    CheckResidentProbeAllocationRelease(state);
    CheckLineLimits(root, state);
    CheckNoStaleReferenceNames(root, state);
    CheckProjectIdentity(root, state);
    CheckNestedImplementation(root, state);
    CheckModuleBoundaries(root, state);
    CheckPublicInterface(root, state);
    CheckAssemblyContract(root, state);
    CheckFeatureGates(root, state);
    CheckTeardownContract(root, state);
    CheckFaultInjectionContract(root, state);
    CheckBenchmarkContract(root, state);
    CheckPreflightContract(root, state);
    CheckCpuMatrixProbeContract(root, state);
    CheckAbiV2Contract(root, state);
    CheckOwnerObservationContract(root, state);
    CheckTargetEvidenceContract(root, state);
    CheckTargetEvidenceCodecContract(root, state);
    CheckTargetEvidenceSignatureContract(root, state);
    CheckTargetEvidenceWriterContract(root, state);
    CheckTargetEvidenceSnapshotContract(root, state);
    CheckTargetEvidenceSnapshotCodecContract(root, state);
    CheckTargetEvidenceCollectorContract(root, state);
    CheckEptTimeContract(root, state);
    CheckVmcs02Contract(root, state);
    CheckNestedExecutionContract(root, state);
    CheckNestedExitPacketContract(root, state);
    CheckVmcsShadowContract(root, state);
    CheckIommuContract(root, state);
    CheckExitContract(root, state);
    CheckCpuPolicyContract(root, state);
    CheckCpuMatrixContract(root, state);
    CheckVmxCapabilityContract(root, state);
    CheckVpidContract(root, state);
    CheckWhpContract(root, state);
    CheckWhpBrokerContract(root, state);
    CheckInterruptContract(root, state);
    CheckPureModels(state);
    RunNestedModelContract(root, state);
}

}  // namespace knhv_tests
