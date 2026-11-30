#pragma once

#include "knhv_abi.h"
#include "knhv_nested_admission.h"

namespace knhv {

constexpr u32 kNestedModelVersion = 1U;
constexpr u32 kNestedVmcsSlots = 16U;
// Keep the software VMCS12 store large enough for the complete architectural
// field encoding space used by current Intel VMX guests.  The store is
// internal state; the versioned IOCTLs expose individual fields instead of
// this array, so extending it does not change the wire ABI.
constexpr u32 kNestedVmcsFields = 192U;
constexpr u32 kNestedPageSize = 4096U;
constexpr u32 kNestedVmxRevisionMask = 0x7FFFFFFFU;
// the reserved internal byte seals native preparation without changing the wire ABI
constexpr u8 kNestedNativeEntryPending = 1U;

constexpr u64 kRflagsCarry = 1ULL;
constexpr u64 kRflagsZero = 1ULL << 6;
constexpr u64 kVmxStatusFlags = 0x8D5ULL;

constexpr bool IsVmcsGuestRflagsEncodingValid(u64 rflags) {
    // the guest RFLAGS field requires bit 1 and clears the reserved bits
    constexpr u64 defined_bits = 0x3F7FD7ULL;
    constexpr u64 required_one = 1ULL << 1U;
    return (rflags & ~defined_bits) == 0 && (rflags & required_one) != 0;
}

constexpr u64 MergeVmxStatusFlags(u64 previous, u64 completion) {
    return (previous & ~kVmxStatusFlags) |
           (completion & (kRflagsCarry | kRflagsZero));
}
// bit zero selects a register destination or source where the instruction
// permits it; bit two selects the VMWRITE memory source form
constexpr u32 kInstructionOperandIsRegister = 1U << 0;
constexpr u32 kDescriptorIsInline = 1U << 1;
constexpr u32 kInstructionSourceIsMemory = 1U << 2;
constexpr u32 kNestedSecondaryEnableEpt = 1U << 1;
constexpr u32 kNestedSecondaryEnableVpid = 1U << 5;
constexpr u32 kNestedSecondaryEnableVmfunc = 1U << 13;
constexpr u32 kNestedInveptSingleContext = 1U;
constexpr u32 kNestedInveptAllContexts = 2U;
constexpr u32 kNestedInvvpidIndividualAddress = 0U;
constexpr u32 kNestedInvvpidSingleContext = 1U;
constexpr u32 kNestedInvvpidAllContexts = 2U;
constexpr u32 kNestedInvvpidSingleContextRetainGlobals = 3U;

enum class VmxOpcode : u32 {
    Vmxon = 1,
    Vmxoff = 2,
    Vmclear = 3,
    Vmptrld = 4,
    Vmptrst = 5,
    Vmread = 6,
    Vmwrite = 7,
    Vmlaunch = 8,
    Vmresume = 9,
    Invept = 10,
    Invvpid = 11,
    Vmfunc = 12,
    Vmcall = 13,
};

enum class NestedAction : u32 {
    ResumeL1 = 0,
    EnterL2 = 1,
    ReflectVmexit = 2,
    InjectUndefinedInstruction = 3,
    VirtualUnsupported = 4,
    QuarantineSession = 5,
};

enum class NestedMemoryAccess : u32 {
    Read = 1,
    Write = 2,
};

using NestedTranslateFn = bool (*)(void* context, u64 linear,
                                   u64* guest_physical,
                                   u32 access);
using NestedReadFn = bool (*)(void* context, u64 guest_physical,
                              void* destination, u32 length);
using NestedWriteFn = bool (*)(void* context, u64 guest_physical,
                               const void* source, u32 length);

struct NestedMemory {
    void* context;
    NestedTranslateFn translate;
    NestedReadFn read;
    NestedWriteFn write;
};

struct NestedCapabilities {
    u32 version;
    u32 size;
    u64 feature_bits;
    u32 vmx_revision;
    u32 max_physical_address_bits;
    u32 linear_address_bits;
    u32 eptp_list_entries;
    u32 vpid_count;
    u32 pin_allowed0;
    u32 pin_allowed1;
    u32 primary_allowed0;
    u32 primary_allowed1;
    u32 secondary_allowed0;
    u32 secondary_allowed1;
    u32 exit_allowed0;
    u32 exit_allowed1;
    u32 entry_allowed0;
    u32 entry_allowed1;
    u64 cr0_fixed0;
    u64 cr0_fixed1;
    u64 cr4_fixed0;
    u64 cr4_fixed1;
};

struct VmxInstruction {
    u32 version;
    u32 size;
    VmxOpcode opcode;
    u32 instruction_length;
    u32 flags;
    u32 descriptor_type;
    u32 reserved;
    u32 encoding;
    u32 reserved2;
    // for memory forms this is the guest linear operand
    u64 linear_operand;
    u64 destination;
    u64 source;
    u64 descriptor;
};

struct NestedResult {
    HvStatus status;
    NestedAction action;
    u32 instruction_error;
    u32 instruction_length;
    u32 reserved;
    u64 rflags;
    u64 value;
};

enum class Vmcs12State : u32 {
    Clear = 0,
    Active = 1,
    Launched = 2,
};

struct NestedVmcs12 {
    u64 region_gpa;
    u32 revision;
    Vmcs12State state;
    u8 allocated;
    u8 active;
    u8 reserved[2];
    u64 fields[kNestedVmcsFields];
    u64 dirty_groups;
};

struct NestedVcpu {
    u32 version;
    u32 size;
    NestedCapabilities capabilities;
    NestedMemory memory;
    u8 vmxon_active;
    u8 l2_running;
    u8 vmxe_enabled;
    u8 reserved;
    u64 vmxon_gpa;
    u64 current_vmcs_gpa;
    u32 instruction_error;
    u32 generation;
    u32 vmcs_count;
    u32 eptp_index;
    NestedVmcs12 vmcs[kNestedVmcsSlots];
    NestedAdmissionDecision admission;
};

struct NestedExitRecord {
    u32 version;
    u32 size;
    u32 reason;
    u32 instruction_length;
    u64 qualification;
    u64 guest_linear;
    u64 guest_physical;
};

struct HvNestedInstructionIn {
    u32 version;
    u32 size;
    u64 request_id;
    HvSessionKey session;
    VmxInstruction instruction;
};

struct HvNestedInstructionOut {
    u32 version;
    u32 size;
    u64 request_id;
    HvSessionKey session;
    NestedResult result;
};

struct HvNestedExitIn {
    u32 version;
    u32 size;
    u64 request_id;
    HvSessionKey session;
    NestedExitRecord exit_record;
};

struct HvNestedExitOut {
    u32 version;
    u32 size;
    u64 request_id;
    HvSessionKey session;
    NestedResult result;
};

// the field encodings are architectural values from Intel SDM volume 3C
constexpr u32 kVmcsFieldVpid = 0x0000U;
constexpr u32 kVmcsFieldEptpIndex = 0x0004U;
constexpr u32 kVmcsFieldIoBitmapA = 0x2000U;
constexpr u32 kVmcsFieldIoBitmapB = 0x2002U;
constexpr u32 kVmcsFieldMsrBitmap = 0x2004U;
constexpr u32 kVmcsFieldEptPointer = 0x201AU;
constexpr u32 kVmcsFieldVpidAddress = 0x201CU;
constexpr u32 kVmcsFieldPinControls = 0x4000U;
constexpr u32 kVmcsFieldPrimaryControls = 0x4002U;
constexpr u32 kVmcsFieldExceptionBitmap = 0x4004U;
constexpr u32 kVmcsFieldExitControls = 0x400CU;
constexpr u32 kVmcsFieldEntryControls = 0x4012U;
constexpr u32 kVmcsFieldSecondaryControls = 0x401EU;
constexpr u32 kVmcsFieldInstructionError = 0x4400U;
constexpr u32 kVmcsFieldExitReason = 0x4402U;
constexpr u32 kVmcsFieldExitQualification = 0x6400U;
constexpr u32 kVmcsFieldGuestCr0 = 0x6800U;
constexpr u32 kVmcsFieldGuestCr3 = 0x6802U;
constexpr u32 kVmcsFieldGuestCr4 = 0x6804U;
constexpr u32 kVmcsFieldGuestRsp = 0x681CU;
constexpr u32 kVmcsFieldGuestRip = 0x681EU;
constexpr u32 kVmcsFieldGuestRflags = 0x6820U;
constexpr u32 kVmcsFieldHostCr0 = 0x6C00U;
constexpr u32 kVmcsFieldHostCr3 = 0x6C02U;
constexpr u32 kVmcsFieldHostCr4 = 0x6C04U;
constexpr u32 kVmcsFieldHostRsp = 0x6C14U;
constexpr u32 kVmcsFieldHostRip = 0x6C16U;

// 16-bit guest and host state
constexpr u32 kVmcsFieldGuestEsSelector = 0x0800U;
constexpr u32 kVmcsFieldGuestCsSelector = 0x0802U;
constexpr u32 kVmcsFieldGuestSsSelector = 0x0804U;
constexpr u32 kVmcsFieldGuestDsSelector = 0x0806U;
constexpr u32 kVmcsFieldGuestFsSelector = 0x0808U;
constexpr u32 kVmcsFieldGuestGsSelector = 0x080AU;
constexpr u32 kVmcsFieldGuestLdtrSelector = 0x080CU;
constexpr u32 kVmcsFieldGuestTrSelector = 0x080EU;
constexpr u32 kVmcsFieldHostEsSelector = 0x0C00U;
constexpr u32 kVmcsFieldHostCsSelector = 0x0C02U;
constexpr u32 kVmcsFieldHostSsSelector = 0x0C04U;
constexpr u32 kVmcsFieldHostDsSelector = 0x0C06U;
constexpr u32 kVmcsFieldHostFsSelector = 0x0C08U;
constexpr u32 kVmcsFieldHostGsSelector = 0x0C0AU;
constexpr u32 kVmcsFieldHostTrSelector = 0x0C0CU;

// 64-bit control, guest, and host state
constexpr u32 kVmcsFieldVmexitMsrStoreAddress = 0x2006U;
constexpr u32 kVmcsFieldVmexitMsrLoadAddress = 0x2008U;
constexpr u32 kVmcsFieldVmentryMsrLoadAddress = 0x200AU;
constexpr u32 kVmcsFieldExecutiveVmcsPointer = 0x200CU;
constexpr u32 kVmcsFieldTscOffset = 0x2010U;
constexpr u32 kVmcsFieldVirtualApicAddress = 0x2012U;
constexpr u32 kVmcsFieldApicAccessAddress = 0x2014U;
constexpr u32 kVmcsFieldEptpListAddress = 0x2024U;
constexpr u32 kVmcsFieldVmreadBitmapAddress = 0x2026U;
constexpr u32 kVmcsFieldVmwriteBitmapAddress = 0x2028U;
constexpr u32 kVmcsFieldXssExitingBitmap = 0x202CU;
constexpr u32 kVmcsFieldTscMultiplier = 0x2032U;
constexpr u32 kVmcsFieldTertiaryControls = 0x2034U;
constexpr u32 kVmcsFieldGuestPhysicalAddress = 0x2400U;
constexpr u32 kVmcsFieldGuestVmcsLinkPointer = 0x2800U;
constexpr u32 kVmcsFieldGuestDebugctl = 0x2802U;
constexpr u32 kVmcsFieldGuestPat = 0x2804U;
constexpr u32 kVmcsFieldGuestEfer = 0x2806U;
constexpr u32 kVmcsFieldGuestPerfGlobalCtrl = 0x2808U;
constexpr u32 kVmcsFieldGuestPdptr0 = 0x280AU;
constexpr u32 kVmcsFieldGuestPdptr1 = 0x280CU;
constexpr u32 kVmcsFieldGuestPdptr2 = 0x280EU;
constexpr u32 kVmcsFieldGuestPdptr3 = 0x2810U;
constexpr u32 kVmcsFieldHostPat = 0x2C00U;
constexpr u32 kVmcsFieldHostEfer = 0x2C02U;
constexpr u32 kVmcsFieldHostPerfGlobalCtrl = 0x2C04U;

// 32-bit control, read-only, guest, and host state
constexpr u32 kVmcsFieldPageFaultErrorCodeMask = 0x4006U;
constexpr u32 kVmcsFieldPageFaultErrorCodeMatch = 0x4008U;
constexpr u32 kVmcsFieldCr3TargetCount = 0x400AU;
constexpr u32 kVmcsFieldExitMsrStoreCount = 0x400EU;
constexpr u32 kVmcsFieldExitMsrLoadCount = 0x4010U;
constexpr u32 kVmcsFieldVmentryMsrLoadCount = 0x4014U;
constexpr u32 kVmcsFieldVmentryIntrInfo = 0x4016U;
constexpr u32 kVmcsFieldVmentryExceptionErrorCode = 0x4018U;
constexpr u32 kVmcsFieldVmentryInstructionLength = 0x401AU;
constexpr u32 kVmcsFieldTprThreshold = 0x401CU;
constexpr u32 kVmcsFieldVmExitIntrInfo = 0x4404U;
constexpr u32 kVmcsFieldVmExitIntrErrorCode = 0x4406U;
constexpr u32 kVmcsFieldVmExitIdtVectoringInfo = 0x4408U;
constexpr u32 kVmcsFieldVmExitIdtVectoringErrorCode = 0x440AU;
constexpr u32 kVmcsFieldVmExitInstructionLength = 0x440CU;
constexpr u32 kVmcsFieldVmExitInstructionInfo = 0x440EU;
constexpr u32 kVmcsFieldGuestEsLimit = 0x4800U;
constexpr u32 kVmcsFieldGuestCsLimit = 0x4802U;
constexpr u32 kVmcsFieldGuestSsLimit = 0x4804U;
constexpr u32 kVmcsFieldGuestDsLimit = 0x4806U;
constexpr u32 kVmcsFieldGuestFsLimit = 0x4808U;
constexpr u32 kVmcsFieldGuestGsLimit = 0x480AU;
constexpr u32 kVmcsFieldGuestLdtrLimit = 0x480CU;
constexpr u32 kVmcsFieldGuestTrLimit = 0x480EU;
constexpr u32 kVmcsFieldGuestGdtrLimit = 0x4810U;
constexpr u32 kVmcsFieldGuestIdtrLimit = 0x4812U;
constexpr u32 kVmcsFieldGuestEsArBytes = 0x4814U;
constexpr u32 kVmcsFieldGuestCsArBytes = 0x4816U;
constexpr u32 kVmcsFieldGuestSsArBytes = 0x4818U;
constexpr u32 kVmcsFieldGuestDsArBytes = 0x481AU;
constexpr u32 kVmcsFieldGuestFsArBytes = 0x481CU;
constexpr u32 kVmcsFieldGuestGsArBytes = 0x481EU;
constexpr u32 kVmcsFieldGuestLdtrArBytes = 0x4820U;
constexpr u32 kVmcsFieldGuestTrArBytes = 0x4822U;
constexpr u32 kVmcsFieldGuestInterruptibilityInfo = 0x4824U;
constexpr u32 kVmcsFieldGuestActivityState = 0x4826U;
constexpr u32 kVmcsFieldGuestSmBase = 0x4828U;
constexpr u32 kVmcsFieldGuestSysenterCs = 0x482AU;
constexpr u32 kVmcsFieldHostSysenterCs = 0x4C00U;

// Natural-width control and exit information
constexpr u32 kVmcsFieldCr0GuestHostMask = 0x6000U;
constexpr u32 kVmcsFieldCr4GuestHostMask = 0x6002U;
constexpr u32 kVmcsFieldCr0ReadShadow = 0x6004U;
constexpr u32 kVmcsFieldCr4ReadShadow = 0x6006U;
constexpr u32 kVmcsFieldCr3TargetValue0 = 0x6008U;
constexpr u32 kVmcsFieldCr3TargetValue1 = 0x600AU;
constexpr u32 kVmcsFieldCr3TargetValue2 = 0x600CU;
constexpr u32 kVmcsFieldCr3TargetValue3 = 0x600EU;
constexpr u32 kVmcsFieldIoRcx = 0x6402U;
constexpr u32 kVmcsFieldIoRsi = 0x6404U;
constexpr u32 kVmcsFieldIoRdi = 0x6406U;
constexpr u32 kVmcsFieldIoRip = 0x6408U;
constexpr u32 kVmcsFieldGuestLinearAddress = 0x640AU;
constexpr u32 kVmcsFieldGuestEsBase = 0x6806U;
constexpr u32 kVmcsFieldGuestCsBase = 0x6808U;
constexpr u32 kVmcsFieldGuestSsBase = 0x680AU;
constexpr u32 kVmcsFieldGuestDsBase = 0x680CU;
constexpr u32 kVmcsFieldGuestFsBase = 0x680EU;
constexpr u32 kVmcsFieldGuestGsBase = 0x6810U;
constexpr u32 kVmcsFieldGuestLdtrBase = 0x6812U;
constexpr u32 kVmcsFieldGuestTrBase = 0x6814U;
constexpr u32 kVmcsFieldGuestGdtrBase = 0x6816U;
constexpr u32 kVmcsFieldGuestIdtrBase = 0x6818U;
constexpr u32 kVmcsFieldGuestDr7 = 0x681AU;
constexpr u32 kVmcsFieldGuestPendingDebugExceptions = 0x6822U;
constexpr u32 kVmcsFieldGuestSysenterEsp = 0x6824U;
constexpr u32 kVmcsFieldGuestSysenterEip = 0x6826U;
constexpr u32 kVmcsFieldGuestSCet = 0x6828U;
constexpr u32 kVmcsFieldGuestSsp = 0x682AU;
constexpr u32 kVmcsFieldGuestInterruptSspTable = 0x682CU;
constexpr u32 kVmcsFieldHostFsBase = 0x6C06U;
constexpr u32 kVmcsFieldHostGsBase = 0x6C08U;
constexpr u32 kVmcsFieldHostTrBase = 0x6C0AU;
constexpr u32 kVmcsFieldHostGdtrBase = 0x6C0CU;
constexpr u32 kVmcsFieldHostIdtrBase = 0x6C0EU;
constexpr u32 kVmcsFieldHostSysenterEsp = 0x6C10U;
constexpr u32 kVmcsFieldHostSysenterEip = 0x6C12U;
constexpr u32 kVmcsFieldHostSCet = 0x6C18U;
constexpr u32 kVmcsFieldHostSsp = 0x6C1AU;
constexpr u32 kVmcsFieldHostInterruptSspTable = 0x6C1CU;

void InitializeNestedCapabilities(NestedCapabilities* capabilities);
// initialize fresh storage, or rebuild only after the owning entry coordinator is quiescent
void InitializeNestedVcpu(NestedVcpu* vcpu,
                          const NestedCapabilities* capabilities,
                          const NestedMemory* memory);

bool BindNestedAdmission(NestedVcpu* vcpu,
                         const NestedAdmissionDecision* decision);
void ResetNestedAdmission(NestedVcpu* vcpu);
bool IsNestedAdmissionActive(const NestedVcpu* vcpu);

NestedResult DispatchNestedInstruction(NestedVcpu* vcpu,
                                        const VmxInstruction* instruction);
bool IsVmxInstructionShapeValid(const VmxInstruction* instruction);
NestedResult ReflectNestedExit(NestedVcpu* vcpu,
                               const NestedExitRecord* exit_record);

bool ReadNestedVmcsField(const NestedVcpu* vcpu, u32 encoding, u64* value);
bool WriteNestedVmcsField(NestedVcpu* vcpu, u32 encoding, u64 value);

}  // namespace knhv

#ifdef __cplusplus
static_assert(sizeof(knhv::VmxInstruction) == 72,
              "nested instruction ABI changed");
static_assert(sizeof(knhv::NestedResult) == 40,
              "nested result ABI changed");
static_assert(sizeof(knhv::NestedCapabilities) == 112,
              "nested capabilities ABI changed");
static_assert(sizeof(knhv::NestedExitRecord) == 40,
              "nested exit ABI changed");
static_assert(sizeof(knhv::HvNestedInstructionIn) == 104,
              "nested instruction input ABI changed");
static_assert(sizeof(knhv::HvNestedInstructionOut) == 72,
              "nested instruction output ABI changed");
static_assert(sizeof(knhv::HvNestedExitIn) == 72,
              "nested exit input ABI changed");
static_assert(sizeof(knhv::HvNestedExitOut) == 72,
              "nested exit output ABI changed");
#endif
