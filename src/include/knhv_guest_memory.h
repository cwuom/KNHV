#pragma once

#include "knhv_nested.h"

namespace knhv {

enum class GuestMemoryOutcome : u32 {
    Success,
    ArchitecturalFault,
    L0Failure,
    Unsupported,
};

enum class GuestAccess : u32 { Read, Write, Execute };
enum class GuestOperandSegment : u32 { Data, Stack };

// neither profile updates paging A/D bits or provides CPU-equivalent access
// callers must supply a stable address-space snapshot and owned GPA backing
// data accesses represent explicit operands, not implicit descriptor accesses
// with CET enabled, InspectOnly supports ordinary explicit reads only
enum class GuestAccessPolicy : u32 {
    InspectOnly,
    SoftwareTransferWithoutAd,
};

struct GuestAddressSpace {
    // linear inputs are already formed for 64-bit mode, without segment bases
    // callers handle compatibility-mode truncation and instruction priorities
    u64 cr0;
    u64 cr3;
    u64 cr4;
    u64 efer;
    u64 rflags;
    u32 cpl;
    u32 max_physical_address_bits;
    GuestAccessPolicy policy;
    bool supports_1gb_pages;
    bool supports_la57;
};

struct GuestPhysicalMemory {
    // callbacks complete the entire chunk or fail without partial side effects
    // a missing guest mapping is diagnosed by the walker, not these callbacks
    void* context;
    NestedReadFn read;
    NestedWriteFn write;
};

struct GuestFault {
    u32 vector;
    u32 error_code;
    u64 linear;
    bool has_error_code;
    bool updates_cr2;
};

struct GuestMemoryResult {
    GuestMemoryOutcome outcome;
    u32 transferred_bytes;
    GuestFault fault;
};

struct GuestLinearTranslation {
    u64 guest_physical;
    u64 page_size;
};

// a failed walk clears the output when one was supplied
GuestMemoryResult WalkGuestLinear(
    const GuestAddressSpace& space, const GuestPhysicalMemory& memory,
    u64 linear, GuestAccess access, GuestOperandSegment segment,
    GuestLinearTranslation* translation);

GuestMemoryResult ReadGuestMemory(
    const GuestAddressSpace& space, const GuestPhysicalMemory& memory,
    u64 linear, void* buffer, u32 length,
    GuestAccess access = GuestAccess::Read,
    GuestOperandSegment segment = GuestOperandSegment::Data);

// InspectOnly refuses writes; software transfers may partially modify backing
// no profile makes VMX fault priority, A/D or concurrent page tables transparent
GuestMemoryResult WriteGuestMemory(
    const GuestAddressSpace& space, const GuestPhysicalMemory& memory,
    u64 linear, const void* buffer, u32 length,
    GuestOperandSegment segment = GuestOperandSegment::Data);

}  // namespace knhv
