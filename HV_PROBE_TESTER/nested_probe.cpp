#define WIN32_LEAN_AND_MEAN
#include <windows.h>

#include <cstdint>
#include <cstdio>
#include <cstring>
#include <cwchar>

#include "guest_operand_probe.h"
#include "knhv_control_ioctl.h"
#include "knhv_exit.h"
#include "knhv_synthetic_exit.h"

namespace {

constexpr wchar_t kDefaultDeviceName[] = L"\\\\.\\KNHVNestedTest";
constexpr knhv::u64 kRequestedFeatures =
    knhv::kCapEpt | knhv::kCapVpid | knhv::kCapNestedVmx |
    knhv::kCapVirtualTlbFlush;
constexpr knhv::u64 kTestPolicyHash = 0x4B4E485654455354ULL;
constexpr knhv::u32 kTestPolicyVersion = 1U;
constexpr knhv::u8 kTestProviderGuid[16] = {
    0x4b, 0x4e, 0x48, 0x56, 0x2d, 0x4e, 0x54, 0x53,
    0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01,
};
constexpr knhv::u64 kVmxonOperandLinear = 0U;
constexpr knhv::u64 kVmcsOperandLinear = sizeof(knhv::u64);
constexpr knhv::u32 kSyntheticGuestPages = 16U;
constexpr knhv::u64 kSyntheticVmcsGpa = 2ULL * knhv::kNestedPageSize;
constexpr knhv::u64 kPrimaryActivateSecondary = 1ULL << 31;
constexpr knhv::u64 kV2GuestRip = 0x1200U;
constexpr knhv::u64 kV2GuestRsp = 0x2800U;
constexpr knhv::u64 kV2GuestRflags = 0x202U;
constexpr knhv::u64 kSoftwareEntryEventInfo = (4ULL << 8U) | 0x80ULL;
using knhv::probe::MakeInstruction;

struct ProbeState {
    unsigned passed = 0;
    unsigned failed = 0;
};

struct VmcsFieldValue {
    const char* name;
    knhv::u32 encoding;
    knhv::u64 value;
};

void Check(ProbeState* state, const char* name, bool condition) {
    if (state == nullptr) return;
    if (condition) {
        ++state->passed;
        std::printf("PASS  %s\n", name);
        return;
    }
    ++state->failed;
    std::printf("FAIL  %s\n", name);
}

void PrintWin32Failure(const char* operation) {
    std::printf("FAIL  %s: Win32 error=%lu\n", operation,
                static_cast<unsigned long>(GetLastError()));
}

bool QueryCaps(HANDLE device, knhv::u64 request_id,
               knhv::HvQueryCapsOut* response) {
    if (response == nullptr) return false;
    knhv::HvQueryCapsIn request = {};
    request.version = knhv::kAbiVersion;
    request.size = static_cast<knhv::u32>(sizeof(request));
    request.request_id = request_id;
    DWORD returned = 0;
    if (DeviceIoControl(device, IOCTL_KNHV_QUERY_CAPS, &request,
                        static_cast<DWORD>(sizeof(request)), response,
                        static_cast<DWORD>(sizeof(*response)), &returned,
                        nullptr) == FALSE) {
        PrintWin32Failure("IOCTL_KNHV_QUERY_CAPS");
        return false;
    }
    return returned == sizeof(*response) &&
           response->version == knhv::kAbiVersion &&
           response->size == sizeof(*response) &&
           response->request_id == request_id;
}

bool QueryCapsV2(HANDLE device, knhv::u64 request_id,
                 knhv::HvQueryCapsV2Out* response) {
    if (response == nullptr) return false;
    knhv::HvQueryCapsV2In request = {};
    request.size = static_cast<knhv::u32>(sizeof(request));
    request.version = knhv::kAbiV2Version;
    request.request_id = request_id;
    DWORD returned = 0;
    if (DeviceIoControl(device, IOCTL_KNHV_QUERY_CAPS_V2, &request,
                        static_cast<DWORD>(sizeof(request)), response,
                        static_cast<DWORD>(sizeof(*response)), &returned,
                        nullptr) == FALSE) {
        PrintWin32Failure("IOCTL_KNHV_QUERY_CAPS_V2");
        return false;
    }
    return returned == sizeof(*response) &&
           response->version == knhv::kAbiV2Version &&
           response->size == sizeof(*response) &&
           response->request_id == request_id;
}

bool QueryNestedRuntime(HANDLE device, knhv::u64 request_id,
                        knhv::HvQueryNestedRuntimeOut* response) {
    if (response == nullptr) return false;
    knhv::HvQueryNestedRuntimeIn request = {};
    request.version = knhv::kAbiVersion;
    request.size = static_cast<knhv::u32>(sizeof(request));
    request.request_id = request_id;
    DWORD returned = 0;
    if (DeviceIoControl(device, IOCTL_KNHV_QUERY_NESTED_RUNTIME, &request,
                        static_cast<DWORD>(sizeof(request)), response,
                        static_cast<DWORD>(sizeof(*response)), &returned,
                        nullptr) == FALSE) {
        PrintWin32Failure("IOCTL_KNHV_QUERY_NESTED_RUNTIME");
        return false;
    }
    return returned == sizeof(*response) &&
           response->version == knhv::kAbiVersion &&
           response->size == sizeof(*response) &&
           response->request_id == request_id && response->reserved == 0 &&
           response->profile.size == sizeof(response->profile) &&
           response->profile.version == knhv::kNestedRuntimeContractVersion &&
           response->profile.state <= static_cast<knhv::u32>(
               knhv::NestedRuntimeState::Blocked);
}

HANDLE OpenProbeDevice(const wchar_t* device_name) {
    const HANDLE device = CreateFileW(device_name, GENERIC_READ | GENERIC_WRITE, 0,
                                      nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL,
                                      nullptr);
    if (device == INVALID_HANDLE_VALUE) PrintWin32Failure("CreateFileW");
    return device;
}

bool RegisterClient(HANDLE device, knhv::u64 request_id,
                    knhv::HvRegisterClientOut* response) {
    if (response == nullptr) return false;
    knhv::HvRegisterClientIn request = {};
    request.version = knhv::kAbiVersion;
    request.size = static_cast<knhv::u32>(sizeof(request));
    request.request_id = request_id;
    request.registration.version = knhv::kAbiVersion;
    request.registration.size =
        static_cast<knhv::u32>(sizeof(request.registration));
    std::memcpy(request.registration.provider_guid, kTestProviderGuid,
                sizeof(kTestProviderGuid));
    request.registration.min_abi_version = knhv::kAbiVersion;
    request.registration.max_abi_version = knhv::kAbiVersion;
    request.registration.kind = knhv::HvProviderKind::CooperativeL1;
    request.registration.security_policy_version = kTestPolicyVersion;
    request.registration.advertised_features = kRequestedFeatures;
    request.registration.max_vcpus = 1U;
    request.registration.max_guest_pages = kSyntheticGuestPages;
    request.registration.policy_hash = kTestPolicyHash;
    DWORD returned = 0;
    if (DeviceIoControl(device, IOCTL_KNHV_REGISTER_CLIENT, &request,
                        static_cast<DWORD>(sizeof(request)), response,
                        static_cast<DWORD>(sizeof(*response)), &returned,
                        nullptr) == FALSE) {
        PrintWin32Failure("IOCTL_KNHV_REGISTER_CLIENT");
        return false;
    }
    return returned == sizeof(*response) &&
           response->version == knhv::kAbiVersion &&
           response->size == sizeof(*response) &&
           response->request_id == request_id;
}

bool QuerySession(HANDLE device, knhv::u64 request_id,
                  const knhv::HvSessionKey& session,
                  knhv::HvSessionStatusOut* response) {
    if (response == nullptr) return false;
    knhv::HvQuerySessionIn request = {};
    request.version = knhv::kAbiVersion;
    request.size = static_cast<knhv::u32>(sizeof(request));
    request.request_id = request_id;
    request.session = session;
    DWORD returned = 0;
    if (DeviceIoControl(device, IOCTL_KNHV_QUERY_SESSION, &request,
                        static_cast<DWORD>(sizeof(request)), response,
                        static_cast<DWORD>(sizeof(*response)), &returned,
                        nullptr) == FALSE) {
        PrintWin32Failure("IOCTL_KNHV_QUERY_SESSION");
        return false;
    }
    return returned == sizeof(*response) &&
           response->version == knhv::kAbiVersion &&
           response->size == sizeof(*response);
}

bool ReleaseSession(HANDLE device, knhv::u64 request_id,
                    const knhv::HvSessionKey& session) {
    knhv::HvQuerySessionIn request = {};
    request.version = knhv::kAbiVersion;
    request.size = static_cast<knhv::u32>(sizeof(request));
    request.request_id = request_id;
    request.session = session;
    DWORD returned = 0;
    if (DeviceIoControl(device, IOCTL_KNHV_RELEASE_SESSION, &request,
                        static_cast<DWORD>(sizeof(request)), nullptr, 0,
                        &returned, nullptr) == FALSE) {
        PrintWin32Failure("IOCTL_KNHV_RELEASE_SESSION");
        return false;
    }
    return returned == 0;
}

bool AcquireSyntheticLease(HANDLE device, knhv::u64 request_id,
                           const knhv::HvSessionKey& session,
                           knhv::HvAcquireLeaseV2Out* response,
                           bool unique_identity = false) {
    if (response == nullptr) return false;
    knhv::HvAcquireLeaseV2In request = {};
    request.size = static_cast<knhv::u32>(sizeof(request));
    request.version = knhv::kAbiV2Version;
    request.request.size = static_cast<knhv::u32>(sizeof(request.request));
    request.request.version = knhv::kAbiV2Version;
    request.request.request_id = request_id;
    request.request.session = session;
    request.request.required_provider_features = knhv::kCapNestedVmx;
    request.request.mode = static_cast<knhv::u32>(
        knhv::HvLeaseModeV2::SyntheticLab);
    request.request.flags = knhv::kRequestFlagReadOnly;
    if (unique_identity) request.request.flags |= knhv::kAcquireFlagUniqueSyntheticLease;
    DWORD returned = 0;
    if (DeviceIoControl(device, IOCTL_KNHV_ACQUIRE_LEASE_V2, &request,
                        static_cast<DWORD>(sizeof(request)), response,
                        static_cast<DWORD>(sizeof(*response)), &returned,
                        nullptr) == FALSE) {
        PrintWin32Failure("IOCTL_KNHV_ACQUIRE_LEASE_V2");
        return false;
    }
    return returned == sizeof(*response) &&
           response->version == knhv::kAbiV2Version &&
           response->size == sizeof(*response) &&
           response->response.version == knhv::kAbiV2Version &&
           response->response.size == sizeof(response->response) &&
           response->response.request_id == request_id;
}

bool ReleaseLeaseV2(HANDLE device, knhv::u64 request_id,
                    const knhv::HvSessionKey& session,
                    const knhv::HvOwnerLeaseV2& lease,
                    DWORD expected_error = ERROR_SUCCESS) {
    knhv::HvReleaseLeaseV2In request = {};
    request.size = static_cast<knhv::u32>(sizeof(request));
    request.version = knhv::kAbiV2Version;
    request.request_id = request_id;
    request.session = session;
    request.lease = lease;
    knhv::HvReleaseLeaseV2Out response = {};
    DWORD returned = 0;
    if (DeviceIoControl(device, IOCTL_KNHV_RELEASE_LEASE_V2, &request,
                        static_cast<DWORD>(sizeof(request)), &response,
                        static_cast<DWORD>(sizeof(response)), &returned,
                        nullptr) == FALSE) {
        if (expected_error != ERROR_SUCCESS && GetLastError() == expected_error && returned == 0) {
            return true;
        }
        PrintWin32Failure("IOCTL_KNHV_RELEASE_LEASE_V2");
        return false;
    }
    return expected_error == ERROR_SUCCESS && returned == sizeof(response) &&
           response.version == knhv::kAbiV2Version &&
           response.size == sizeof(response) &&
           response.request_id == request_id &&
           response.status == knhv::HvStatus::Success;
}

bool SendInstruction(HANDLE device, knhv::u64 request_id,
                     const knhv::HvSessionKey& session,
                     const knhv::VmxInstruction& instruction,
                     knhv::NestedResult* result) {
    if (result == nullptr) return false;
    knhv::HvNestedInstructionIn request = {};
    request.version = knhv::kAbiVersion;
    request.size = static_cast<knhv::u32>(sizeof(request));
    request.request_id = request_id;
    request.session = session;
    request.instruction = instruction;
    knhv::HvNestedInstructionOut response = {};
    DWORD returned = 0;
    if (DeviceIoControl(device, IOCTL_KNHV_NESTED_INSTRUCTION, &request,
                        static_cast<DWORD>(sizeof(request)), &response,
                        static_cast<DWORD>(sizeof(response)), &returned,
                        nullptr) == FALSE) {
        PrintWin32Failure("IOCTL_KNHV_NESTED_INSTRUCTION");
        return false;
    }
    if (returned != sizeof(response) || response.version != knhv::kAbiVersion ||
        response.size != sizeof(response) || response.request_id != request_id ||
        response.session.client_id != session.client_id ||
        response.session.generation != session.generation ||
        response.session.reserved != 0) {
        std::puts("FAIL  malformed nested instruction response");
        return false;
    }
    *result = response.result;
    return true;
}

bool ReflectExit(HANDLE device, knhv::u64 request_id,
                 const knhv::HvSessionKey& session,
                 const knhv::NestedExitRecord& exit_record,
                 knhv::NestedResult* result) {
    if (result == nullptr) return false;
    knhv::HvNestedExitIn request = {};
    request.version = knhv::kAbiVersion;
    request.size = static_cast<knhv::u32>(sizeof(request));
    request.request_id = request_id;
    request.session = session;
    request.exit_record = exit_record;
    knhv::HvNestedExitOut response = {};
    DWORD returned = 0;
    if (DeviceIoControl(device, IOCTL_KNHV_REFLECT_EXIT, &request,
                        static_cast<DWORD>(sizeof(request)), &response,
                        static_cast<DWORD>(sizeof(response)), &returned,
                        nullptr) == FALSE) {
        PrintWin32Failure("IOCTL_KNHV_REFLECT_EXIT");
        return false;
    }
    if (returned != sizeof(response) || response.version != knhv::kAbiVersion ||
        response.size != sizeof(response) || response.request_id != request_id ||
        response.session.client_id != session.client_id ||
        response.session.generation != session.generation ||
        response.session.reserved != 0) {
        std::puts("FAIL  malformed nested exit response");
        return false;
    }
    *result = response.result;
    return true;
}

bool SendSyntheticExitV2(HANDLE device, knhv::u64& request_id,
                         knhv::HvSyntheticExitV2In& request,
                         knhv::HvSyntheticExitV2Out& response) {
    request.version = knhv::kAbiV2Version;
    request.size = static_cast<knhv::u32>(sizeof(request));
    request.request_id = request_id++;
    response = {};
    DWORD returned = 0;
    if (DeviceIoControl(device, IOCTL_KNHV_SYNTHETIC_EXIT_V2, &request,
                        static_cast<DWORD>(sizeof(request)), &response,
                        static_cast<DWORD>(sizeof(response)), &returned,
                        nullptr) == FALSE) {
        PrintWin32Failure("IOCTL_KNHV_SYNTHETIC_EXIT_V2");
        return false;
    }
    if (returned != sizeof(response) || response.version != knhv::kAbiV2Version ||
        response.size != sizeof(response) ||
        response.request_id != request.request_id ||
        response.session.client_id != request.session.client_id ||
        response.session.generation != request.session.generation ||
        response.session.reserved != 0 || response.reserved != 0) {
        std::puts("FAIL  malformed synthetic V2 exit response");
        return false;
    }
    return true;
}

bool ExpectResult(ProbeState* state, const char* name,
                  const knhv::NestedResult& result,
                  knhv::HvStatus status, knhv::NestedAction action) {
    const bool matches = result.status == status && result.action == action;
    std::printf("%s  %s status=%u action=%u error=%u flags=0x%llX value=0x%llX\n",
                matches ? "PASS" : "FAIL", name,
                static_cast<unsigned>(result.status),
                static_cast<unsigned>(result.action), result.instruction_error,
                static_cast<unsigned long long>(result.rflags),
                static_cast<unsigned long long>(result.value));
    if (state != nullptr) {
        if (matches) {
            ++state->passed;
        } else {
            ++state->failed;
        }
    }
    return matches;
}

bool WriteVmcsField(HANDLE device, knhv::u64* request_id,
                    const knhv::HvSessionKey& session,
                    const VmcsFieldValue& write, ProbeState* state) {
    if (request_id == nullptr) return false;
    knhv::VmxInstruction instruction = MakeInstruction(knhv::VmxOpcode::Vmwrite);
    instruction.encoding = write.encoding;
    instruction.source = write.value;
    knhv::NestedResult result = {};
    if (!SendInstruction(device, (*request_id)++, session, instruction, &result)) {
        return false;
    }
    return ExpectResult(state, write.name, result, knhv::HvStatus::Success,
                        knhv::NestedAction::ResumeL1);
}

bool ExpectVmcsReadback(HANDLE device, knhv::u64& request_id,
                        const knhv::HvSessionKey& session,
                        const VmcsFieldValue& expected, ProbeState* state) {
    auto instruction = MakeInstruction(knhv::VmxOpcode::Vmread);
    instruction.flags = knhv::kInstructionOperandIsRegister;
    instruction.encoding = expected.encoding;
    knhv::NestedResult result = {};
    if (!SendInstruction(device, request_id++, session, instruction, &result)) {
        return false;
    }
    const bool matches = result.status == knhv::HvStatus::Success &&
                         result.action == knhv::NestedAction::ResumeL1 &&
                         result.value == expected.value;
    Check(state, expected.name, matches);
    if (!matches) {
        std::printf("      field=0x%X status=%u expected=0x%llX actual=0x%llX\n",
                    expected.encoding, static_cast<unsigned>(result.status),
                    static_cast<unsigned long long>(expected.value),
                    static_cast<unsigned long long>(result.value));
    }
    return matches;
}

bool CheckSyntheticEptReflection(HANDLE device, knhv::u64& request_id,
                                 const knhv::HvSessionKey& session,
                                 const knhv::NestedExitRecord& exit_record,
                                 ProbeState* state) {
    knhv::HvSyntheticExitV2In request = {};
    request.session = session;
    request.operation = knhv::SyntheticExitOperation::Query;
    knhv::HvSyntheticExitV2Out response = {};
    if (!SendSyntheticExitV2(device, request_id, request, response)) return false;
    const bool queried =
        response.status == knhv::NestedExecutionStatus::Success &&
        response.generation != 0 && response.last_sequence != ~0ULL;
    Check(state, "query synthetic V2 exit generation", queried);
    if (!queried) return false;

    const auto generation = response.generation;
    const auto sequence = response.last_sequence + 1U;
    request.operation = knhv::SyntheticExitOperation::Reflect;
    request.sequence = sequence;
    auto& packet = request.packet;
    packet.size = static_cast<knhv::u32>(sizeof(packet));
    packet.version = knhv::kNestedExitPacketVersion;
    packet.l1_generation = generation;
    packet.basic_reason = exit_record.reason;
    packet.instruction_length = exit_record.instruction_length;
    packet.qualification = exit_record.qualification;
    packet.guest_linear = exit_record.guest_linear;
    packet.guest_physical = exit_record.guest_physical;
    packet.guest_rip = kV2GuestRip;
    packet.guest_rsp = kV2GuestRsp;
    packet.guest_rflags = kV2GuestRflags;
    packet.interruptibility = (1U << 1U) | (1U << 3U);
    packet.pending_debug = (1U << 12U) | 1U;
    packet.flags = knhv::kNestedExitPacketFlagHasGuestLinear |
                   knhv::kNestedExitPacketFlagHasGuestPhysical |
                   knhv::kNestedExitPacketFlagHasIdtVectoring |
                   knhv::kNestedExitPacketFlagDebugPending |
                   knhv::kNestedExitPacketFlagHasGuestExecutionState |
                   knhv::kNestedExitPacketFlagHasGuestEventState;
    packet.idt_vectoring_info = (1U << 31U) | (1U << 11U) | (3U << 8U) | 13U;
    packet.idt_vectoring_error_code = 2U;
    if (!SendSyntheticExitV2(device, request_id, request, response)) return false;
    const bool reflected =
        response.status == knhv::NestedExecutionStatus::Success &&
        response.generation == generation + 1U &&
        response.last_sequence == sequence;
    Check(state, "V2 reflection commits EPT metadata", reflected);
    if (!reflected) return false;

    if (!SendSyntheticExitV2(device, request_id, request, response)) return false;
    const bool replay_rejected =
        response.status == knhv::NestedExecutionStatus::StateConflict &&
        response.generation == generation + 1U &&
        response.last_sequence == sequence;
    Check(state, "V2 reflection rejects a repeated sequence", replay_rejected);
    if (!replay_rejected) return false;

    return ExpectVmcsReadback(device, request_id, session,
                {"VMREAD V2 IDT vectoring information",
                 knhv::kVmcsFieldVmExitIdtVectoringInfo,
                 packet.idt_vectoring_info}, state) &&
           ExpectVmcsReadback(device, request_id, session,
                {"VMREAD V2 IDT vectoring error code",
                 knhv::kVmcsFieldVmExitIdtVectoringErrorCode,
                 packet.idt_vectoring_error_code}, state) &&
           ExpectVmcsReadback(device, request_id, session,
                {"VMREAD V2 guest RSP", knhv::kVmcsFieldGuestRsp,
                 kV2GuestRsp}, state) &&
           ExpectVmcsReadback(device, request_id, session,
                {"VMREAD V2 guest RFLAGS", knhv::kVmcsFieldGuestRflags,
                 kV2GuestRflags}, state) &&
           ExpectVmcsReadback(device, request_id, session,
                {"VMREAD V2 guest interruptibility",
                 knhv::kVmcsFieldGuestInterruptibilityInfo,
                 packet.interruptibility}, state) &&
           ExpectVmcsReadback(device, request_id, session,
                {"VMREAD V2 guest pending debug exceptions",
                 knhv::kVmcsFieldGuestPendingDebugExceptions,
                 packet.pending_debug}, state);
}

bool CheckRunningVmcsMutationsRejected(HANDLE device, knhv::u64& request_id,
                                       const knhv::HvSessionKey& session,
                                       ProbeState* state) {
    auto instruction = MakeInstruction(knhv::VmxOpcode::Vmptrld);
    instruction.linear_operand = kVmcsOperandLinear;
    knhv::NestedResult result = {};
    if (!SendInstruction(device, request_id++, session, instruction, &result) ||
        !ExpectResult(state, "VMPTRLD rejected while modeled L2 is running", result,
                      knhv::HvStatus::Busy, knhv::NestedAction::ResumeL1)) {
        return false;
    }
    instruction = MakeInstruction(knhv::VmxOpcode::Vmwrite);
    instruction.encoding = knhv::kVmcsFieldGuestRip;
    instruction.source = 0x9000U;
    return SendInstruction(device, request_id++, session, instruction, &result) &&
           ExpectResult(state, "VMWRITE rejected while modeled L2 is running", result,
                        knhv::HvStatus::Busy, knhv::NestedAction::ResumeL1);
}

bool CheckGuestOperandSequence(HANDLE device, knhv::u64& request_id,
                                const knhv::HvSessionKey& session,
                                ProbeState* state) {
    const auto send = [&](const knhv::VmxInstruction& instruction,
                          knhv::NestedResult& result) {
        return SendInstruction(device, request_id++, session, instruction, &result);
    };
    const auto checks = knhv::probe::CheckGuestOperands(
        send, kSyntheticGuestPages * knhv::kNestedPageSize, kSyntheticVmcsGpa);
    Check(state, "VMX page-end operand round trip", checks.page_end_roundtrip);
    Check(state, "VMX cross-boundary operand rejected", checks.split_rejected);
    Check(state, "VMX page-end unchanged after rejection", checks.page_end_preserved);
    return checks.page_end_roundtrip && checks.split_rejected &&
           checks.page_end_preserved;
}

bool PrepareSoftwareEntryEvent(HANDLE device, knhv::u64& request_id,
                               const knhv::HvSessionKey& session,
                               ProbeState* state) {
    constexpr knhv::u64 valid = 1ULL << 31U;
    const VmcsFieldValue fields[] = {
        {"VMWRITE software entry event", knhv::kVmcsFieldVmentryIntrInfo,
         valid | kSoftwareEntryEventInfo},
        {"VMWRITE invalid software event length",
         knhv::kVmcsFieldVmentryInstructionLength, 16U},
    };
    for (const auto& field : fields) {
        if (!WriteVmcsField(device, &request_id, session, field, state)) return false;
    }
    const auto instruction = MakeInstruction(knhv::VmxOpcode::Vmlaunch);
    knhv::NestedResult result = {};
    if (!SendInstruction(device, request_id++, session, instruction, &result)) {
        return false;
    }
    const bool rejected = result.status == knhv::HvStatus::VmfailValid &&
                          result.action == knhv::NestedAction::ResumeL1 &&
                          result.instruction_error == 7U;
    Check(state, "VMLAUNCH rejects software event length 16 with error 7", rejected);
    if (!rejected) {
        std::printf("      status=%u action=%u error=%u\n",
                    static_cast<unsigned>(result.status),
                    static_cast<unsigned>(result.action), result.instruction_error);
        return false;
    }
    return WriteVmcsField(device, &request_id, session,
        {"VMWRITE corrected software event length", knhv::kVmcsFieldVmentryInstructionLength, 2U},
        state);
}

bool QuarantineSyntheticSession(HANDLE device, knhv::u64& request_id,
                                const knhv::HvSessionKey& session, ProbeState* state) {
    knhv::NestedResult result{};
    const auto resume = MakeInstruction(knhv::VmxOpcode::Vmresume);
    if (!SendInstruction(device, request_id++, session, resume, &result) ||
        !ExpectResult(state, "VMRESUME for quarantine check", result, knhv::HvStatus::Success,
                      knhv::NestedAction::EnterL2)) return false;

    knhv::HvSyntheticExitV2In request{};
    knhv::HvSyntheticExitV2Out response{};
    request.session = session;
    request.operation = knhv::SyntheticExitOperation::Query;
    if (!SendSyntheticExitV2(device, request_id, request, response) ||
        response.status != knhv::NestedExecutionStatus::Success ||
        response.generation == 0 || response.last_sequence == ~0ULL) return false;

    const auto previous_sequence = response.last_sequence;
    request.operation = knhv::SyntheticExitOperation::Reflect;
    request.sequence = previous_sequence + 1U;
    auto& packet = request.packet;
    packet.size = static_cast<knhv::u32>(sizeof(packet));
    packet.version = knhv::kNestedExitPacketVersion;
    packet.l1_generation = response.generation;
    packet.basic_reason = static_cast<knhv::u32>(knhv::ExitReason::EptMisconfiguration);
    packet.flags = knhv::kNestedExitPacketFlagHasGuestPhysical;
    packet.guest_physical = 0x6123U;
    packet.guest_rip = kV2GuestRip;
    packet.guest_rsp = kV2GuestRsp;
    packet.guest_rflags = kV2GuestRflags;
    const bool quarantined = SendSyntheticExitV2(device, request_id, request, response) &&
        response.status == knhv::NestedExecutionStatus::QuarantineRequired &&
        response.generation == packet.l1_generation && response.last_sequence == previous_sequence;
    Check(state, "synthetic exit quarantines the session", quarantined);
    return quarantined;
}

bool RunNestedSequence(HANDLE device, knhv::u64* request_id,
                       const knhv::HvSessionKey& session, ProbeState* state,
                       bool exit_v2, bool end_in_quarantine = false) {
    if (request_id == nullptr) return false;
    knhv::NestedResult result = {};
    knhv::VmxInstruction instruction = MakeInstruction(knhv::VmxOpcode::Vmxon);
    instruction.linear_operand = kVmxonOperandLinear;
    if (!SendInstruction(device, (*request_id)++, session, instruction, &result) ||
        !ExpectResult(state, "VMXON", result, knhv::HvStatus::Success,
                      knhv::NestedAction::ResumeL1)) {
        return false;
    }

    instruction = MakeInstruction(knhv::VmxOpcode::Vmclear);
    instruction.linear_operand = kVmcsOperandLinear;
    if (!SendInstruction(device, (*request_id)++, session, instruction, &result) ||
        !ExpectResult(state, "VMCLEAR", result, knhv::HvStatus::Success,
                      knhv::NestedAction::ResumeL1)) {
        return false;
    }

    instruction = MakeInstruction(knhv::VmxOpcode::Vmptrld);
    instruction.linear_operand = kVmcsOperandLinear;
    if (!SendInstruction(device, (*request_id)++, session, instruction, &result) ||
        !ExpectResult(state, "VMPTRLD", result, knhv::HvStatus::Success,
                      knhv::NestedAction::ResumeL1)) {
        return false;
    }
    if (!CheckGuestOperandSequence(device, *request_id, session, state)) {
        return false;
    }

    const VmcsFieldValue entry_state[] = {
        {"VMWRITE pin controls", knhv::kVmcsFieldPinControls, 0U},
        {"VMWRITE primary controls", knhv::kVmcsFieldPrimaryControls,
         kPrimaryActivateSecondary},
        {"VMWRITE secondary controls", knhv::kVmcsFieldSecondaryControls,
         knhv::kNestedSecondaryEnableEpt},
        {"VMWRITE exit controls", knhv::kVmcsFieldExitControls, 0U},
        {"VMWRITE entry controls", knhv::kVmcsFieldEntryControls, 0U},
        {"VMWRITE guest CR0", knhv::kVmcsFieldGuestCr0, 0U},
        {"VMWRITE guest CR3", knhv::kVmcsFieldGuestCr3, 0U},
        {"VMWRITE guest CR4", knhv::kVmcsFieldGuestCr4, 0U},
        {"VMWRITE host CR0", knhv::kVmcsFieldHostCr0, 0U},
        {"VMWRITE host CR3", knhv::kVmcsFieldHostCr3, 0U},
        {"VMWRITE host CR4", knhv::kVmcsFieldHostCr4, 0U},
        {"VMWRITE guest RIP", knhv::kVmcsFieldGuestRip, 0x1000U},
        {"VMWRITE guest RSP", knhv::kVmcsFieldGuestRsp, 0x2000U},
        {"VMWRITE host RIP", knhv::kVmcsFieldHostRip, 0x3000U},
        {"VMWRITE host RSP", knhv::kVmcsFieldHostRsp, 0x4000U},
        {"VMWRITE guest RFLAGS", knhv::kVmcsFieldGuestRflags, 2U},
        {"VMWRITE EPTP", knhv::kVmcsFieldEptPointer,
         0x5000U | 6ULL | (3ULL << 3)},
    };
    for (const VmcsFieldValue& write : entry_state) {
        if (!WriteVmcsField(device, request_id, session, write, state)) {
            return false;
        }
    }
    if (!PrepareSoftwareEntryEvent(device, *request_id, session, state)) {
        return false;
    }

    instruction = MakeInstruction(knhv::VmxOpcode::Vmlaunch);
    if (!SendInstruction(device, (*request_id)++, session, instruction, &result) ||
        !ExpectResult(state, "VMLAUNCH", result, knhv::HvStatus::Success,
                      knhv::NestedAction::EnterL2)) {
        return false;
    }
    if (!CheckRunningVmcsMutationsRejected(device, *request_id, session, state)) {
        return false;
    }

    knhv::NestedExitRecord exit_record = {};
    exit_record.version = knhv::kNestedModelVersion;
    exit_record.size = static_cast<knhv::u32>(sizeof(exit_record));
    exit_record.reason = static_cast<knhv::u32>(knhv::ExitReason::EptViolation);
    exit_record.qualification = 1U | (1U << 7U) | (1U << 8U);
    exit_record.guest_linear = 0xA123U;
    exit_record.guest_physical = 0x6123U;
    if (exit_v2) {
        if (!CheckSyntheticEptReflection(device, *request_id, session,
                                         exit_record, state)) {
            return false;
        }
    } else if (!ReflectExit(device, (*request_id)++, session, exit_record, &result) ||
        !ExpectResult(state, "reflect modeled EPT violation", result,
                      knhv::HvStatus::Success,
                      knhv::NestedAction::ReflectVmexit)) {
        return false;
    }

    const VmcsFieldValue exit_fields[] = {
        {"VMREAD reflected exit reason", knhv::kVmcsFieldExitReason,
         exit_record.reason},
        {exit_v2 ? "VMREAD V2 guest RIP" : "VMREAD original guest RIP",
         knhv::kVmcsFieldGuestRip, exit_v2 ? kV2GuestRip : 0x1000U},
        {"VMREAD reflected exit qualification", knhv::kVmcsFieldExitQualification,
         exit_record.qualification},
        {"VMREAD reflected guest linear address", knhv::kVmcsFieldGuestLinearAddress,
         exit_record.guest_linear},
        {"VMREAD reflected guest physical address", knhv::kVmcsFieldGuestPhysicalAddress,
         exit_record.guest_physical},
        {"VMREAD consumed entry event", knhv::kVmcsFieldVmentryIntrInfo,
         kSoftwareEntryEventInfo},
    };
    for (const auto& field : exit_fields) {
        if (!ExpectVmcsReadback(device, *request_id, session, field, state)) return false;
    }

    instruction = MakeInstruction(knhv::VmxOpcode::Vmresume);
    if (!SendInstruction(device, (*request_id)++, session, instruction, &result) ||
        !ExpectResult(state, "VMRESUME", result, knhv::HvStatus::Success,
                      knhv::NestedAction::EnterL2)) {
        return false;
    }

    exit_record.reason = static_cast<knhv::u32>(knhv::ExitReason::Hlt);
    exit_record.instruction_length = 1U;
    exit_record.qualification = 0;
    exit_record.guest_linear = 0;
    exit_record.guest_physical = 0;
    if (!ReflectExit(device, (*request_id)++, session, exit_record, &result) ||
        !ExpectResult(state, "reflect modeled HLT exit", result,
                      knhv::HvStatus::Success,
                      knhv::NestedAction::ReflectVmexit)) {
        return false;
    }
    if (!ExpectVmcsReadback(device, *request_id, session,
                            {"VMREAD cleared guest linear address",
                             knhv::kVmcsFieldGuestLinearAddress, 0}, state) ||
        !ExpectVmcsReadback(device, *request_id, session,
                            {"VMREAD cleared guest physical address",
                             knhv::kVmcsFieldGuestPhysicalAddress, 0}, state)) {
        return false;
    }
    if (exit_v2 &&
        (!ExpectVmcsReadback(device, *request_id, session,
                             {"VMREAD cleared V2 IDT vectoring information",
                              knhv::kVmcsFieldVmExitIdtVectoringInfo, 0}, state) ||
         !ExpectVmcsReadback(device, *request_id, session,
                             {"VMREAD cleared V2 IDT vectoring error code",
                              knhv::kVmcsFieldVmExitIdtVectoringErrorCode, 0}, state))) {
        return false;
    }

    if (end_in_quarantine) {
        return QuarantineSyntheticSession(device, *request_id, session, state);
    }
    instruction = MakeInstruction(knhv::VmxOpcode::Vmxoff);
    if (!SendInstruction(device, (*request_id)++, session, instruction, &result) ||
        !ExpectResult(state, "VMXOFF", result, knhv::HvStatus::Success,
                      knhv::NestedAction::ResumeL1)) {
        return false;
    }
    return true;
}

void PrintUsage() {
    std::puts("KNHV_NestedProbe [--caps-only] [--exit-v2 [--verify-quarantine]] "
              "[--device \\\\.\\KNHVNestedTest]");
}

bool CheckSlotOperands(HANDLE device, knhv::u64& request_id,
                       const knhv::HvSessionKey& session) {
    auto instruction = MakeInstruction(knhv::VmxOpcode::Vmxon);
    instruction.linear_operand = kVmxonOperandLinear;
    knhv::NestedResult result = {};
    if (!SendInstruction(device, request_id++, session, instruction, &result) ||
        result.status != knhv::HvStatus::Success ||
        result.action != knhv::NestedAction::ResumeL1) {
        return false;
    }
    instruction = MakeInstruction(knhv::VmxOpcode::Vmxoff);
    return SendInstruction(device, request_id++, session, instruction, &result) &&
           result.status == knhv::HvStatus::Success &&
           result.action == knhv::NestedAction::ResumeL1;
}

void PrintSessionForEvidence(const knhv::HvSessionKey& session, unsigned phase) {
    std::printf("probe session: client=%llu generation=%u phase=%u\n",
                static_cast<unsigned long long>(session.client_id), session.generation, phase);
}

bool AcquireUniqueSyntheticLease(HANDLE device, knhv::u64& request_id,
                                 const knhv::HvSessionKey& session, knhv::HvOwnerLeaseV2& lease) {
    knhv::HvAcquireLeaseV2Out lease_response{};
    if (!AcquireSyntheticLease(device, request_id++, session, &lease_response, true) ||
        lease_response.response.status != knhv::HvStatus::Success ||
        lease_response.response.provider != knhv::HvProviderKind::CooperativeL1) return false;
    lease = lease_response.response.lease;
    return lease.size == sizeof(lease) && lease.version == knhv::kAbiV2Version &&
           lease.mode == static_cast<knhv::u32>(knhv::HvLeaseModeV2::SyntheticLab) &&
           lease.owner_id != 0 && lease.owner_id != session.client_id && lease.generation != 0 &&
           lease.generation == lease_response.response.capabilities.generation &&
           (lease.flags & knhv::kLeaseFlagSynthetic) != 0;
}

bool CheckLeaseRenewal(HANDLE device, knhv::u64& request_id, const knhv::HvSessionKey& session,
                       knhv::HvOwnerLeaseV2& current, ProbeState* state) {
    knhv::HvOwnerLeaseV2 previous{};
    const bool renewed = AcquireUniqueSyntheticLease(device, request_id, session, previous) &&
        ReleaseLeaseV2(device, request_id++, session, previous) &&
        AcquireUniqueSyntheticLease(device, request_id, session, current) &&
        previous.owner_id != current.owner_id && previous.generation == current.generation;
    Check(state, "synthetic lease renewal preserves capability generation and changes identity", renewed);
    if (!renewed) return false;
    const bool refused = ReleaseLeaseV2(device, request_id++, session, previous, ERROR_INVALID_HANDLE);
    Check(state, "previous synthetic lease cannot release the current issuance", refused);
    return refused;
}

bool CheckQuarantinedSlot(HANDLE device, knhv::u64& request_id,
                          const knhv::HvSessionKey& session, ProbeState* state) {
    knhv::HvOwnerLeaseV2 lease{};
    if (!CheckLeaseRenewal(device, request_id, session, lease, state)) return false;

    const bool quarantined = RunNestedSequence(device, &request_id, session, state, true, true);
    knhv::HvSessionStatusOut status{};
    const bool queried = quarantined && QuerySession(device, request_id++, session, &status) &&
        status.status == knhv::HvStatus::Quarantined && status.client_id == session.client_id &&
        status.generation == session.generation && status.registration_ready != 0;
    Check(state, "session query reports quarantine", queried);
    const bool released = ReleaseLeaseV2(device, request_id++, session, lease);
    Check(state, "quarantined session releases its existing lease", released);
    if (!queried || !released) return false;

    const knhv::HvOwnerLeaseV2 empty{};
    knhv::HvAcquireLeaseV2Out lease_response{};
    const bool denied = AcquireSyntheticLease(device, request_id++, session, &lease_response, true) &&
        lease_response.response.status == knhv::HvStatus::Quarantined &&
        lease_response.response.provider == knhv::HvProviderKind::None &&
        std::memcmp(&lease_response.response.lease, &empty, sizeof(empty)) == 0;
    Check(state, "quarantined session cannot acquire another lease", denied);
    if (!denied) return false;
    std::printf("probe quarantine: client=%llu generation=%u\n",
                static_cast<unsigned long long>(session.client_id), session.generation);
    return true;
}

bool CheckReclaimedSessionSlots(const wchar_t* device_name, knhv::u64& request_id,
                                bool verify_quarantine, ProbeState* state) {
    constexpr unsigned expected_slots = 4U;
    knhv::u64 last_client = 0;
    for (unsigned round = 0; round < 2U; ++round) {
        const HANDLE device = OpenProbeDevice(device_name);
        if (device == INVALID_HANDLE_VALUE) return false;
        unsigned registered = 0;
        for (; registered < expected_slots; ++registered) {
            knhv::HvRegisterClientOut response = {};
            if (!RegisterClient(device, request_id++, &response) ||
                response.status != knhv::HvStatus::Success ||
                response.client_id <= last_client || response.generation == 0) break;
            last_client = response.client_id;
            const knhv::HvSessionKey key{response.client_id, response.generation, 0};
            PrintSessionForEvidence(key, round + 1U);
            const bool check_quarantine = verify_quarantine && round == 0 && registered == 0;
            const bool checked = check_quarantine
                ? CheckQuarantinedSlot(device, request_id, key, state)
                : CheckSlotOperands(device, request_id, key);
            if (!checked) break;
        }
        knhv::HvRegisterClientOut overflow = {};
        const bool bounded = registered == expected_slots &&
            RegisterClient(device, request_id++, &overflow) &&
            overflow.status == knhv::HvStatus::Busy && overflow.client_id == 0 &&
            overflow.generation == 0 && overflow.registration_ready == 0;
        // closing the file releases every session without a separate release request
        const bool closed = CloseHandle(device) != FALSE;
        if (!closed) PrintWin32Failure("CloseHandle");
        if (!closed || !bounded) return false;
    }
    return true;
}

}  // namespace

int wmain(int argc, wchar_t** argv) {
    const wchar_t* device_name = kDefaultDeviceName;
    bool caps_only = false;
    bool exit_v2 = false;
    bool verify_quarantine = false;
    for (int index = 1; index < argc; ++index) {
        if (std::wcscmp(argv[index], L"--help") == 0 ||
            std::wcscmp(argv[index], L"-h") == 0) {
            PrintUsage();
            return 0;
        }
        if (std::wcscmp(argv[index], L"--caps-only") == 0) {
            caps_only = true;
            continue;
        }
        if (std::wcscmp(argv[index], L"--exit-v2") == 0) {
            exit_v2 = true;
            continue;
        }
        if (std::wcscmp(argv[index], L"--verify-quarantine") == 0) {
            verify_quarantine = true;
            continue;
        }
        if (std::wcscmp(argv[index], L"--device") == 0 && index + 1 < argc) {
            device_name = argv[++index];
            continue;
        }
        PrintUsage();
        return 2;
    }
    if (verify_quarantine && (caps_only || !exit_v2)) {
        PrintUsage();
        return 2;
    }

    std::printf("KNHV nested software-contract probe: %ls\n", device_name);
    const HANDLE device = OpenProbeDevice(device_name);
    if (device == INVALID_HANDLE_VALUE) {
        std::puts("Hint: start KNHV-NestedTest and run this program as administrator.");
        return 2;
    }

    ProbeState state = {};
    knhv::u64 request_id = 1U;
    knhv::HvSessionKey session = {};
    bool session_registered = false;
    bool lease_acquired = false;
    knhv::HvOwnerLeaseV2 lease = {};
    bool sequence_completed = false;

    do {
        knhv::HvQueryCapsOut caps = {};
        if (!QueryCaps(device, request_id++, &caps)) {
            Check(&state, "query nested capabilities", false);
            break;
        }
        Check(&state, "query nested capabilities",
              caps.status == knhv::HvStatus::Success);
        const bool nested_capability =
            (caps.snapshot.feature_bits & knhv::kCapNestedVmx) != 0 &&
            (caps.snapshot.status_flags & knhv::kFlagNestedVmx) != 0;
        Check(&state, "nested VMX capability is advertised", nested_capability);
        Check(&state, "synthetic model is explicitly labeled",
              (caps.snapshot.status_flags & knhv::kFlagSyntheticSnapshot) != 0);
        knhv::HvQueryCapsV2Out caps_v2 = {};
        if (!QueryCapsV2(device, request_id++, &caps_v2)) {
            Check(&state, "query v2 nested capabilities", false);
            break;
        }
        Check(&state, "query v2 nested capabilities",
              caps_v2.status == knhv::HvStatus::Success &&
                  caps_v2.capabilities.owner_kind == static_cast<knhv::u32>(
                      knhv::HvOwnerKindV2::SyntheticLab) &&
                  caps_v2.capabilities.state == static_cast<knhv::u32>(
                      knhv::HvProviderStateV2::Available));
        knhv::HvQueryNestedRuntimeOut runtime = {};
        if (!QueryNestedRuntime(device, request_id++, &runtime)) {
            Check(&state, "query nested runtime profile", false);
            break;
        }
        Check(&state, "synthetic driver reports nested runtime unavailable",
              runtime.status == knhv::HvStatus::NestedUnavailable &&
                  runtime.profile.state == static_cast<knhv::u32>(
                      knhv::NestedRuntimeState::NotCollected));
        std::printf("caps: features=0x%llX flags=0x%X evmcs=%u\n",
                    static_cast<unsigned long long>(caps.snapshot.feature_bits),
                    caps.snapshot.status_flags, caps.snapshot.e_vmcs_version);
        if (caps.status != knhv::HvStatus::Success || !nested_capability ||
            (caps.snapshot.status_flags &
             knhv::kFlagSyntheticSnapshot) == 0) {
            break;
        }
        if (caps_only) {
            sequence_completed = state.failed == 0;
            break;
        }

        knhv::HvRegisterClientOut registration = {};
        if (!RegisterClient(device, request_id++, &registration)) {
            Check(&state, "register known nested test provider", false);
            break;
        }
        const bool registration_ready =
            registration.status == knhv::HvStatus::Success &&
            registration.provider == knhv::HvProviderKind::CooperativeL1 &&
            registration.load_success != 0 &&
            registration.registration_ready != 0 && registration.client_id != 0 &&
            registration.generation != 0;
        Check(&state, "register known nested test provider", registration_ready);
        Check(&state, "synthetic session stays virtualization-ready false",
              registration.virtualization_ready == 0);
        if (!registration_ready) break;
        session.client_id = registration.client_id;
        session.generation = registration.generation;
        session_registered = true;
        PrintSessionForEvidence(session, 0);

        knhv::HvSessionStatusOut session_status = {};
        if (!QuerySession(device, request_id++, session, &session_status)) {
            Check(&state, "query registered session", false);
            break;
        }
        Check(&state, "query registered session",
              session_status.status == knhv::HvStatus::Success &&
                  session_status.provider == knhv::HvProviderKind::CooperativeL1 &&
                  session_status.load_success != 0 &&
                  session_status.registration_ready != 0 &&
                  session_status.virtualization_ready == 0);

        knhv::HvAcquireLeaseV2Out lease_response = {};
        if (!AcquireSyntheticLease(device, request_id++, session,
                                   &lease_response)) {
            Check(&state, "acquire synthetic v2 lease", false);
            break;
        }
        Check(&state, "acquire synthetic v2 lease",
              lease_response.response.status == knhv::HvStatus::Success &&
                  lease_response.response.provider ==
                      knhv::HvProviderKind::CooperativeL1 &&
                  lease_response.response.lease.owner_id == session.client_id &&
                  (lease_response.response.lease.flags &
                   knhv::kLeaseFlagSynthetic) != 0);
        if (lease_response.response.status != knhv::HvStatus::Success) break;
        lease = lease_response.response.lease;
        lease_acquired = true;

        sequence_completed =
            RunNestedSequence(device, &request_id, session, &state, exit_v2);
    } while (false);

    if (lease_acquired) {
        Check(&state, "release synthetic v2 lease",
              ReleaseLeaseV2(device, request_id++, session, lease));
    }
    if (session_registered) {
        Check(&state, "release nested session",
              ReleaseSession(device, request_id++, session));
    }
    CloseHandle(device);
    if (sequence_completed && state.failed == 0 && !caps_only) {
        Check(&state, "closing a file returns all session slots",
              CheckReclaimedSessionSlots(device_name, request_id, verify_quarantine, &state));
    }

    std::printf("\nSummary: %u passed, %u failed\n", state.passed, state.failed);
    if (sequence_completed && state.failed == 0) {
        std::puts("VERDICT: nested software contract passed.");
        return 0;
    }
    std::puts("VERDICT: nested software contract did not pass.");
    return 1;
}
