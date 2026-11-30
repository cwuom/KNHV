#pragma once

#include "knhv_nested.h"
#include "knhv_native_invalidation.h"

namespace knhv {
struct NestedEntryCoordinator;
struct NestedEntryTicket;
namespace nested_internal {

enum class NativeEntryDecision : u32 { Ready, InvalidControl, InvalidHost, Unsupported, Failure };

struct NativeOperandContext {
    // one fresh context keeps operand faults separate from the synthetic completion ABI
    void* context = nullptr;
    bool (*read_linear)(void*, u64, void*, u32) = nullptr;
    bool (*write_linear_u64)(void*, u64, u64) = nullptr;
    bool (*read_region)(void*, u64, u32*) = nullptr;
    bool failed = false;
    NativeEntryDecision (*validate_entry)(void*, const NestedVcpu&, const NestedVmcs12&) = nullptr;
    bool (*read_entry_interruptibility)(void*, u64&) = nullptr;
    NativeInvalidationDisposition (*invalidate)(void*, const NativeInvalidationRequest&) = nullptr;
};

NestedResult DispatchNestedPreparedWithOperands(NestedEntryCoordinator& owner,
    const VmxInstruction* instruction, NestedEntryTicket& ticket, NativeOperandContext* operands);

struct FieldRule {
    u32 encoding;
    u8 width;
    u8 writable;
    u8 control_kind;
    u8 clean_group;
    u64 reserved_zero_mask;
    u64 reserved_one_mask;
};

enum FieldControlKind : u8 {
    FieldControlNone = 0,
    FieldControlPin = 1,
    FieldControlPrimary = 2,
    FieldControlSecondary = 3,
    FieldControlExit = 4,
    FieldControlEntry = 5,
};

const FieldRule* FindFieldRule(u32 encoding);
u32 FieldIndex(const FieldRule* rule);
bool IsCanonicalAddress(u64 value, u32 address_bits);
bool IsLinearRangeCanonical(const NestedVcpu* vcpu, u64 linear, u32 length);
bool IsPhysicalAddress(u64 value, u32 address_bits);
bool IsAlignedPage(u64 value);
bool ReadLinear(const NestedMemory& memory, u64 linear, void* buffer,
                u32 length, u32 access);
bool WriteLinearU64(const NestedMemory& memory, u64 linear, u64 value);
bool ReadOperandLinear(const NestedVcpu& vcpu, u64 linear, void* buffer,
                       u32 length, NativeOperandContext* operands);
bool WriteOperandU64(const NestedVcpu& vcpu, u64 linear, u64 value, NativeOperandContext* operands);
bool ReadOperandRegion(NativeOperandContext& operands, u64 physical, u32* revision);
bool TranslateLinear(const NestedMemory& memory, u64 linear, u32 access,
                     u64* guest_physical);

NestedResult MakeResult(HvStatus status, NestedAction action,
                        u32 instruction_error, u32 instruction_length,
                        u64 rflags, u64 value);
NestedResult MakeSuccess(NestedAction action, u32 instruction_length,
                         u64 value = 0);
NestedResult MakeVmfail(NestedVcpu* vcpu, HvStatus status,
                        u32 instruction_error, u32 instruction_length);
NestedResult MakeVmfailByCurrentVmcs(NestedVcpu* vcpu,
                                     u32 instruction_error,
                                     u32 instruction_length);
bool AdvanceNestedGeneration(NestedVcpu* vcpu);
NestedResult DispatchNestedInstructionWithoutEntryCommit(
    NestedVcpu* vcpu, const VmxInstruction* instruction, NativeOperandContext* operands = nullptr);
NestedResult GenerationExhausted(NestedVcpu* vcpu, u32 instruction_length);

enum class VmxRegionStatus : u32 {
    Valid,
    InvalidAddress,
    InvalidRevision,
    VmxonPointer,
    OperandFault,
};

enum class EntryValidationStatus : u32 {
    Valid,
    InvalidControls,
    InvalidHost,
    InvalidGuest,
};

VmxRegionStatus CheckVmxRegion(NestedVcpu* vcpu, u64 operand_linear,
                               u64* region_gpa, bool check_revision, NativeOperandContext* operands = nullptr);

NestedVmcs12* FindVmcs(NestedVcpu* vcpu, u64 region_gpa);
const NestedVmcs12* FindVmcs(const NestedVcpu* vcpu, u64 region_gpa);
NestedVmcs12* CurrentVmcs(NestedVcpu* vcpu);
const NestedVmcs12* CurrentVmcs(const NestedVcpu* vcpu);
NestedVmcs12* CurrentSyntheticReflectionTarget(NestedVcpu& vcpu);

bool ValidateVmxRegion(NestedVcpu* vcpu, u64 operand_linear,
                       u64* region_gpa);
bool ValidateControlValue(const NestedVcpu* vcpu, const FieldRule& rule,
                          u64 value);
bool IsAdmissionFeatureGranted(const NestedVcpu* vcpu, u64 required_features,
                               u64 required_ept_vpid_caps);
EntryValidationStatus ValidateEntryState(const NestedVcpu* vcpu,
                                          const NestedVmcs12& vmcs);
EntryValidationStatus EvaluateEntryState(const NestedVcpu* vcpu,
                                          const NestedVmcs12& vmcs);
void SetVmcsReadOnly(NestedVmcs12* vmcs, u32 encoding, u64 value);

struct Vmcs12ExitFields {
    u32 reason;
    u32 instruction_length;
    u64 qualification;
    u64 guest_linear;
    u64 guest_physical;
    u32 instruction_info;
    u32 interruption_info;
    u32 interruption_error_code;
    u32 idt_vectoring_info;
    u32 idt_vectoring_error_code;
};

void StoreVmcs12ExitFields(NestedVmcs12& vmcs, const Vmcs12ExitFields& fields);

struct Vmcs12GuestEventFields {
    u64 interruptibility;
    u64 pending_debug;
};

bool StoreVmcs12GuestExecutionState(NestedVmcs12& vmcs, u64 rip, u64 rsp, u64 rflags,
                                    const Vmcs12GuestEventFields* events);
bool WriteNestedVmcsFieldRaw(NestedVcpu* vcpu, u32 encoding, u64 value);

}  // namespace nested_internal
}  // namespace knhv
