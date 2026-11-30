#pragma once

#include "vmm_internal.h"
#include "knhv_nested.h"
#include "knhv_vmx_decode.h"
#include "knhv_nested_entry.h"
#include "knhv_native_guest_memory.h"
#include "knhv_native_vmcs02.h"
#include "knhv_native_entry_start.h"
#include "knhv_native_tsc_aux.h"
#include "knhv_native_host12.h"
#include "knhv_native_vmx_msrs.h"
#include "knhv_native_vmx_profile.h"
#include "knhv_native_nested_runtime.h"
#include "knhv_native_msr_transfer.h"
#include "knhv_native_msr_live.h"
#include "knhv_native_msr_host_runtime.h"
#include "knhv_native_msr_entry_shadow.h"
#include "knhv_native_msr_entry_binding.h"
#include "knhv_native_msr_entry_failure.h"
#include "knhv_native_msr_exit_binding.h"
#include "knhv_native_vmx_abort.h"
#include "knhv_native_vmexit.h"
#include "knhv_native_reflection_commit.h"
#include "knhv_native_l2_continue_commit.h"
#include "../nested/nested_internal.h"

namespace knhv_native {

struct HostWindow;

struct OperandState {
    HostWindow* window = nullptr;
    GuestContext* owner_context = nullptr;
    knhv::NativeGuestSnapshot snapshot{};
    knhv::NativeGuestIo io{};
    knhv::NativeGuestResult result{};
    knhv::nested_internal::NativeOperandContext callbacks{};
    knhv::NativeInvalidationResult invalidation{};
    knhv::GuestOperandSegment segment = knhv::GuestOperandSegment::Data;
    knhv::VmxOpcode opcode{};
    u64 linear = 0;
    u32 length = 0;
    bool memory_operand = false;
    bool active = false;
};

struct MsrCandidateIdentity {
    u64 capability_generation = 0;
    u64 epoch = 0;
    u64 sequence = 0;
    u64 region_gpa = 0;
    u32 cpu = ~u32{0};
    u32 model_generation = 0;
};

enum class HardwarePrepareStage : u32 {
    NotAttempted, FirstExitGate, OwnerGate, Resources, EngineBinding, HardwareAdmission, Ready
};

struct HardwarePrepareDiagnostic {
    HardwarePrepareStage stage = HardwarePrepareStage::NotAttempted;
    u32 resources = 0;
    u32 buffers_missing = 0;
    u64 context = 0;
    knhv::NativeVmcs02Status root_status = knhv::NativeVmcs02Status::InvalidInput;
    u32 root_failure_field = ~u32{0};
    u32 root_capture_stage = 0;
    u32 admission_state = 0;
    u32 admission_reason = 0;
    u32 admission_flags = 0;
};

struct EntryState {
    static void* operator new(std::size_t, void* storage) noexcept { return storage; }
    static void operator delete(void*, void*) noexcept {}

    knhv::NestedEntryCoordinator coordinator{};
    knhv::NestedEntryTicket ticket{};
    OperandState memory{};
    knhv::native_vmcs_state_detail::StateImage source_capture{};
    knhv::NativeVmcsImage source01{};
    knhv::NativeVmcs02Plan plan02{};
    knhv::NativeVmcsImage runtime02{};
    knhv::NativeVmcs02ProgrammingResult programming{};
    knhv::NativeEntryStartResult entry_start{};
    knhv::NativePhysicalEntryFailure physical_failure{};
    knhv::NativeTscAuxCommit tsc_aux_commit{};
    knhv::NativeHost12Snapshot host_capabilities{};
    knhv::NativeVmxMsrBank vmx_msrs{};
    knhv::NativeVmxMsrBank virtual_vmx_msrs{};
    knhv::NativeNestedEngineBinding hardware_binding{};
    HardwarePrepareDiagnostic hardware_prepare{};
    u64 hardware_grant_generation = 0;
    u64 hardware_grant_sequence = 0;
    knhv::NativeMsrListPreflight msr_preflight{};
    knhv::NativeExitMsrHardwareCheck exit_msr_hardware{};
    MsrCandidateIdentity msr_identity{};
    knhv::NativeEntryMsrShadowState entry_msr_shadow{};
    knhv::NativeEntryMsrBinding entry_msr_binding{};
    knhv::NativeEntryMsrFailure entry_msr_failure{};
    knhv::NativeVmxAbortState vmx_abort{};
    knhv::NativeMsrListEntry* entry_msr_shadow_buffer = nullptr;
    u64 entry_msr_shadow_frame = 0;
    knhv::NativeMsrLiveSnapshot live01{};
    knhv::NativeMsrLiveSnapshot live02{};
    knhv::NativeMsrTransferState exit_store{};
    knhv::NativeMsrLiveIdentity exit_store_source{};
    knhv::NativeMsrExitAssembly exit_assembly{};
    knhv::NativeMsrHostRuntime host_runtime01{};
    knhv::NativeMsrTransferState exit_load{};
    knhv::NativeMsrLiveIdentity exit_load_source{};
    u64 exit_load_target = 0;
    u64 live01_serial = 0;
    u64 live02_serial = 0;
    bool track_live01 = false;
    knhv::NativeHost12Result host_validation{};
    knhv::NativeVmexitCapture exit_capture{};
    knhv::NativeVmexitCapture nmi_capture{};
    knhv::NativeVmcsImage exit_update12{};
    knhv::NativeVmexitStatus exit_update_status = knhv::NativeVmexitStatus::InvalidInput;
    knhv::NativeReflectionPlan reflection{};
    knhv::NativeReflectionCommitState reflection_commit{};
    knhv::NativeContinuePlan continuation{};
    knhv::NativeContinueCommitState continuation_commit{};
    knhv::NativeVmcs02Status plan_status = knhv::NativeVmcs02Status::InvalidInput;
    u8 msr_bitmap12[knhv::kNestedPageSize]{};
    void* merged_msr_bitmap = nullptr;
    u64 merged_msr_bitmap_frame = 0;
    GuestContext* saved_l1 = nullptr;
    u32 instruction_length = 0;
    bool continuation_valid = false;
    bool physical_launched = false;
    bool vmcs02_active = false;
    bool perf_entry_active = false;
};

struct DecodedInstruction {
    knhv::VmxInstruction model;
    u8 destination_register;
    u8 writes_register;
    u16 reserved;
    knhv::VmxExitOperandDetails operand;
    bool metadata_read_failed;
};

bool DecodeInstruction(const GuestContext* context, u32 exit_length,
                       u32 exit_reason, DecodedInstruction* decoded);
bool BeginNativeOperand(VcpuContext& vcpu, GuestContext& context,
                        const DecodedInstruction& decoded, u64 virtual_cr4);
void EndNativeOperand(EntryState& entry);
knhv::NativeInvalidationDisposition InvalidateNativeTranslations(void* context, const knhv::NativeInvalidationRequest& request);
void ApplyNativeOperandFailure(VcpuContext& vcpu, GuestContext& context);
knhv::NativeVmcs02Status StageNativeNestedVmcs02(VcpuContext& vcpu, GuestContext& context, u32 length);
bool CommitStagedNativeEntry02(VcpuContext& vcpu, GuestContext& context);
bool ConfigureNativeNmiKick02(VcpuContext& vcpu);
bool ReadNativeExceptionPolicy(const VcpuContext& vcpu, knhv::NativeExceptionPolicy& policy);
knhv::NativeNmiStepView NativeNmiStepSource02(const VcpuContext& vcpu);
knhv::NativeNmiInjectionView NativeNmiInjectionSource02(const VcpuContext& vcpu);
bool PrepareNativeNmiInjection02(VcpuContext& vcpu, GuestContext& context);
bool MarkNativeNmiInjectionArmed02(VcpuContext& vcpu, GuestContext& context);
bool MarkNativeNmiInjectionTransferred02(VcpuContext& vcpu, GuestContext& context);
bool ObserveNativeNmiInjection02(VcpuContext& vcpu, GuestContext& context);
bool CompleteNativeNmiStep02(VcpuContext& vcpu, GuestContext& context);
bool ObserveNativeNmiKick02(VcpuContext& vcpu, GuestContext& context);
bool SelectNativeReflectionCapture(const VcpuContext& vcpu, const knhv::NativeVmexitCapture*& capture);
bool MarkNativeNmiKickReflected02(VcpuContext& vcpu, GuestContext& context);
void SyncNativeContextShadows(VcpuContext& vcpu, const GuestContext& context);
bool RestoreNativeNestedVmcs01(VcpuContext& vcpu);
bool ReadVmcs12Image(void* context, u32 field, u64& value);
bool ReadNativeRoot01Current(VcpuContext& vcpu, u64& frame);
bool CheckNativeNestedRootProfile(VcpuContext& vcpu);
const knhv::NativeVmxMsrBank* NativeVirtualVmxMsrData(const VcpuContext& vcpu);
bool CaptureNativeMsrLive02(VcpuContext& vcpu, const GuestContext& context, bool prefix_valid);
bool ApplyCapturedNativeKgs02(VcpuContext& vcpu, GuestContext& context);
bool ExecuteNativeExitStore02(VcpuContext& vcpu, const GuestContext& context);
bool PrepareNativeExitLoad01(VcpuContext& vcpu);
bool ApplyCapturedNativeHostMsrs01(VcpuContext& vcpu, GuestContext& context);
bool ApplyNativeCetUserContext(const VcpuContext& vcpu, GuestContext& context,
    const knhv::NativeMsrHostRuntime& runtime, const knhv::NativeMsrLiveIdentity& expected);
knhv::NativeVmcs02Status PreflightNativeMsrListCandidate(VcpuContext& vcpu, const knhv::NestedVmcs12& candidate);
knhv::NativeVmcs02Status PrepareNativeEntryMsrShadowCandidate(VcpuContext& vcpu, const knhv::NestedVmcs12& candidate);
bool DescribeNativeEntryMsrs01(VcpuContext& vcpu, knhv::NativeMsrEntryArea& area);
bool SealPreparedNativeEntryMsrs01(VcpuContext& vcpu);
bool ArmPreparedNativeEntryMsrs02(VcpuContext& vcpu);
bool VerifyArmedNativeEntryMsrs02(VcpuContext& vcpu);
bool ObserveNativeEntryMsrs02(VcpuContext& vcpu);
bool CaptureNativeEntryMsrFailure02(VcpuContext& vcpu);
bool GetNativeEntryMsrFailureView02(VcpuContext& vcpu, knhv::NativeEntryMsrFailureView& view);
bool DescribeNativeExitMsrs01(VcpuContext& vcpu, knhv::NativeMsrExitArea& area);
bool VerifyNativeExitMsrLists02(VcpuContext& vcpu, knhv::NativeExitMsrScope scope);
bool IsNativeExitMsrCaptureVerified(const VcpuContext& vcpu);
bool CommitNativeVmxAbort02(VcpuContext& vcpu, knhv::NativeMsrListKind kind);
bool ReadNativeEntryInterruptibility(void* context, u64& value);
bool CompleteNativeVmxInstruction(VcpuContext& vcpu, GuestContext& context, u32 length, u64 status_flags);
bool CompleteNativeMsrInstruction(VcpuContext& vcpu, GuestContext& context, u32 length);
knhv::NativePrivateStopView NativePrivateStopSource02(VcpuContext& vcpu, const GuestContext& context);
knhv::nested_internal::NativeEntryDecision ValidateNativeEntryCandidate(void* context,
    const knhv::NestedVcpu& model, const knhv::NestedVmcs12& candidate);

}  // namespace knhv_native
