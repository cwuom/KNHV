#include "test_support.h"
#include "knhv_ept12_walk.h"

#include <array>
#include <cstring>

namespace knhv_tests {
namespace {

using Kind = knhv::Ept12WalkKind;
constexpr knhv::u64 kLeaf = 0x8000 | 7ULL | (6ULL << 3);

struct Memory {
    std::array<knhv::u8, 0x10000> bytes{};
    knhv::u64 deny = ~0ULL;
    knhv::u32 reads = 0;
};

void Put(Memory& memory, knhv::u64 gpa, knhv::u64 value) {
    std::memcpy(memory.bytes.data() + gpa, &value, sizeof(value));
}

knhv::u64 Get(const Memory& memory, knhv::u64 gpa) {
    knhv::u64 value = 0;
    std::memcpy(&value, memory.bytes.data() + gpa, sizeof(value));
    return value;
}

bool Read(void* context, knhv::u64 gpa, void* output, knhv::u32 length) {
    auto* memory = static_cast<Memory*>(context);
    if (memory == nullptr || output == nullptr || length == 0) return false;
    ++memory->reads;
    if (gpa >= memory->bytes.size() || length > memory->bytes.size() - gpa ||
        (gpa <= memory->deny && memory->deny - gpa < length)) return false;
    std::memcpy(output, memory->bytes.data() + gpa, length);
    return true;
}

void Tables(Memory& memory) {
    Put(memory, 0x1000, 0x2007);
    Put(memory, 0x2000, 0x3007);
    Put(memory, 0x3000, 0x4007);
    Put(memory, 0x4000, kLeaf);
    Put(memory, 0x4008, 0xB037);
}

knhv::Ept12WalkRequest Request() {
    knhv::Ept12WalkRequest request{};
    request.eptp = 0x1000 | 6ULL | (3ULL << 3);
    request.l2_gpa = 0x123;
    request.ept_vpid_cap = knhv::kVmxEptVpidCapBasicEpt |
        knhv::kVmxEptVpidCapEptFiveLevel |
        knhv::kVmxEptVpidCapEptUncacheable |
        knhv::kVmxEptVpidCapEptTwoMegabyte |
        knhv::kVmxEptVpidCapEptOneGigabyte |
        knhv::kVmxEptVpidCapEptExecuteOnly |
        knhv::kVmxEptVpidCapEptAccessDirty;
    request.max_physical_address_bits = 48;
    request.requested_access = knhv::kEptPermissionRead;
    return request;
}

bool Unmapped(const knhv::Ept12WalkResult& result, Kind kind) {
    return result.kind == kind && result.l1_gpa == 0 &&
           result.page_size == 0 && result.memory_type == 0 &&
           !result.ignore_pat && !result.ad_updates_required;
}

void CheckMappings(TestState& state) {
    Memory memory;
    Tables(memory);
    auto request = Request();
    const knhv::Ept12Memory backing{&memory, Read};
    auto result = knhv::WalkEpt12(&request, &backing);
    Check(state, "EPT12 walks actual tables to a 4KB mapping",
          result.kind == Kind::Mapping && result.l1_gpa == 0x8123 &&
          result.l2_gpa == 0x123 && result.page_size == 0x1000 &&
          result.effective_permissions == 7 && result.memory_type == 6 &&
          result.fault_level == 0 && result.fault_entry_gpa == 0);
    Check(state, "EPT12 captures observed entry addresses and values",
          result.path_count == 4 && result.path[0].entry_gpa == 0x1000 &&
          result.path[0].value == 0x2007 && result.path[0].level == 4 &&
          !result.path[0].leaf && result.path[3].entry_gpa == 0x4000 &&
          result.path[3].value == kLeaf && result.path[3].level == 1 &&
          result.path[3].leaf);
    Check(state, "EPT12 records dependency pages for the whole walk",
          result.dependency_count == 4 &&
          result.dependency_pages[0] == 0x1000 &&
          result.dependency_pages[3] == 0x4000);
    request.l2_gpa = 0x1000;
    result = knhv::WalkEpt12(&request, &backing);
    Check(state, "EPT12 honors a discontinuous next-page mapping",
          result.kind == Kind::Mapping && result.l1_gpa == 0xB000);
    request.l2_gpa = 0xFFF;
    result = knhv::WalkEpt12(&request, &backing);
    Check(state, "EPT12 preserves the last byte of a leaf",
          result.kind == Kind::Mapping && result.l1_gpa == 0x8FFF);
    request = Request();
    Put(memory, 0x5000, 0x1007);
    request.eptp = 0x5000 | 6ULL | (4ULL << 3);
    result = knhv::WalkEpt12(&request, &backing);
    Check(state, "EPT12 supports capability-enabled five-level walks",
          result.kind == Kind::Mapping && result.path_count == 5 &&
          result.path[0].level == 5 && result.l1_gpa == 0x8123);
    request.max_physical_address_bits = 52;
    request.l2_gpa = 1ULL << 48;
    Put(memory, 0x5008, 0x1007);
    result = knhv::WalkEpt12(&request, &backing);
    Check(state, "EPT12 uses fifth-level guest physical address bits",
          result.kind == Kind::Mapping && result.l1_gpa == 0x8000 &&
          result.path[0].entry_gpa == 0x5008);
    request = Request();
    request.max_physical_address_bits = 52;
    request.l2_gpa = 1ULL << 48;
    const auto reads = memory.reads;
    result = knhv::WalkEpt12(&request, &backing);
    Check(state, "EPT12 four-level GPA overflow is a violation before walk",
          Unmapped(result, Kind::Violation) && result.path_count == 0 &&
          result.effective_permissions == 0 && memory.reads == reads);
    request = Request();
    Put(memory, 0x1000, 0x1007);
    result = knhv::WalkEpt12(&request, &backing);
    Check(state, "EPT12 deduplicates self-referential dependency pages",
          result.kind == Kind::Mapping && result.path_count == 4 &&
          result.dependency_count == 1 && result.l1_gpa == 0x1123);
}

void CheckFaultPriority(TestState& state) {
    Memory memory;
    auto request = Request();
    const knhv::Ept12Memory backing{&memory, Read};
    for (knhv::u32 level = 1; level <= 4; ++level) {
        Tables(memory);
        const knhv::u64 address = 0x5000ULL - level * 0x1000ULL;
        Put(memory, address, ~7ULL);
        auto result = knhv::WalkEpt12(&request, &backing);
        Check(state, "EPT12 nonpresent wins over reserved bits at each level",
              Unmapped(result, Kind::Violation) &&
              result.fault_level == level &&
              result.fault_entry_gpa == address &&
              result.path_count == 5U - level &&
              result.effective_permissions == 0);
    }
    Tables(memory);
    Put(memory, 0x1000, 0x2004);
    Put(memory, 0x4000, kLeaf | (1ULL << 48));
    auto result = knhv::WalkEpt12(&request, &backing);
    Check(state, "EPT12 deep misconfiguration precedes ancestor deny",
          Unmapped(result, Kind::Misconfiguration) &&
          result.fault_level == 1 && result.path_count == 4);
    Put(memory, 0x4000, kLeaf);
    result = knhv::WalkEpt12(&request, &backing);
    Check(state, "EPT12 evaluates cumulative permissions after the leaf",
          Unmapped(result, Kind::Violation) &&
          result.effective_permissions == 4 && result.fault_level == 1);
    request.requested_access = knhv::kEptPermissionExecute;
    result = knhv::WalkEpt12(&request, &backing);
    Check(state, "EPT12 execute-only ancestors can map executable leaves",
          result.kind == Kind::Mapping && result.effective_permissions == 4);
    request.ept_vpid_cap &= ~knhv::kVmxEptVpidCapEptExecuteOnly;
    result = knhv::WalkEpt12(&request, &backing);
    Check(state, "EPT12 requires execute-only capability at every level",
          Unmapped(result, Kind::Misconfiguration) && result.fault_level == 4);
    request = Request();
    Tables(memory);
    Put(memory, 0x2000, 0x3002);
    result = knhv::WalkEpt12(&request, &backing);
    Check(state, "EPT12 rejects W-only before permission intersection",
          Unmapped(result, Kind::Misconfiguration) && result.fault_level == 3);
    Tables(memory);
    Put(memory, 0x2000, 0x3001);
    request.requested_access = 3;
    result = knhv::WalkEpt12(&request, &backing);
    Check(state, "EPT12 requires all requested read-write permissions",
          Unmapped(result, Kind::Violation) &&
          result.effective_permissions == 1);
    Tables(memory);
    memory.deny = 0x3000;
    result = knhv::WalkEpt12(&request, &backing);
    Check(state, "EPT12 backing failure never becomes an L1 violation",
          Unmapped(result, Kind::BackingFailure) &&
          result.fault_level == 2 && result.fault_entry_gpa == 0x3000 &&
          result.path_count == 2 && result.dependency_count == 3);
}

void CheckEntries(TestState& state) {
    Memory memory;
    Tables(memory);
    auto request = Request();
    const knhv::Ept12Memory backing{&memory, Read};
    for (const auto type : {0U, 1U, 4U, 5U, 6U}) {
        Put(memory, 0x4000, 0x8007 | (static_cast<knhv::u64>(type) << 3) | 64);
        const auto result = knhv::WalkEpt12(&request, &backing);
        Check(state, "EPT12 preserves each valid leaf memory type and PAT",
              result.kind == Kind::Mapping && result.memory_type == type &&
              result.ignore_pat);
    }
    for (const auto type : {2U, 3U, 7U}) {
        Put(memory, 0x4000, 0x8007 | (static_cast<knhv::u64>(type) << 3));
        Check(state, "EPT12 rejects each reserved leaf memory type",
              Unmapped(knhv::WalkEpt12(&request, &backing),
                       Kind::Misconfiguration));
    }
    for (const auto bit : {3U, 4U, 5U, 6U, 7U}) {
        Tables(memory);
        Put(memory, 0x1000, 0x2007 | (1ULL << bit));
        Check(state, "EPT12 rejects PML4 low reserved bits",
              Unmapped(knhv::WalkEpt12(&request, &backing),
                       Kind::Misconfiguration));
    }
    Tables(memory);
    Put(memory, 0x4000, kLeaf | (0xFFFULL << 52) | 0xF80);
    Put(memory, 0x1000, 0x2007 | (0xFFFULL << 52) | 0xF00);
    auto result = knhv::WalkEpt12(&request, &backing);
    Check(state, "EPT12 ignores disabled optional and software entry bits",
          result.kind == Kind::Mapping && result.l1_gpa == 0x8123 &&
          !result.ad_enabled && !result.ad_updates_required);
    Tables(memory);
    Put(memory, 0x3000, 0x2000B7);
    result = knhv::WalkEpt12(&request, &backing);
    Check(state, "EPT12 maps a 2MB leaf without reading a PT",
          result.kind == Kind::Mapping && result.l1_gpa == 0x200123 &&
          result.page_size == 0x200000 && result.path_count == 3);
    Put(memory, 0x3000, 0x2010B7);
    Check(state, "EPT12 large-page bit12 is reserved rather than PAT",
          Unmapped(knhv::WalkEpt12(&request, &backing),
                   Kind::Misconfiguration));
    Put(memory, 0x3000, 0x2000B7);
    request.ept_vpid_cap &= ~knhv::kVmxEptVpidCapEptTwoMegabyte;
    Check(state, "EPT12 gates 2MB PS by actual capability",
          Unmapped(knhv::WalkEpt12(&request, &backing),
                   Kind::Misconfiguration));
    request = Request();
    Put(memory, 0x2000, 0x400000B7);
    result = knhv::WalkEpt12(&request, &backing);
    Check(state, "EPT12 maps a 1GB leaf",
          result.kind == Kind::Mapping && result.l1_gpa == 0x40000123 &&
          result.page_size == 0x40000000 && result.path_count == 2);
    Put(memory, 0x2000, 0x400010B7);
    Check(state, "EPT12 rejects misaligned 1GB leaves",
          Unmapped(knhv::WalkEpt12(&request, &backing),
                   Kind::Misconfiguration));
    Put(memory, 0x2000, 0x400000B7);
    request.ept_vpid_cap &= ~knhv::kVmxEptVpidCapEptOneGigabyte;
    Check(state, "EPT12 gates 1GB PS by actual capability",
          Unmapped(knhv::WalkEpt12(&request, &backing),
                   Kind::Misconfiguration));
}

void CheckConfigurationAndAd(TestState& state) {
    Memory memory;
    Tables(memory);
    auto request = Request();
    const knhv::Ept12Memory backing{&memory, Read};
    const knhv::u64 invalid_eptps[] = {
        0x1019, 0x101A, 0x101B, 0x101C, 0x101D, 0x101F,
        0x1006, 0x1016, 0x102E, 0x111E, 1ULL << 48, 1ULL << 63};
    for (const auto eptp : invalid_eptps) {
        request.eptp = eptp;
        Check(state, "EPT12 rejects invalid EPTP before backing reads",
              Unmapped(knhv::WalkEpt12(&request, &backing),
                       Kind::InvalidEptp) && memory.reads == 0);
    }
    request = Request();
    request.ept_vpid_cap = 0;
    Check(state, "EPT12 rejects EPTP controls missing capability support",
          Unmapped(knhv::WalkEpt12(&request, &backing), Kind::InvalidEptp));
    request = Request();
    request.eptp |= 1ULL << 7;
    request.ept_vpid_cap |= 1ULL << 23;
    Check(state, "EPT12 refuses supervisor shadow-stack EPTP profile",
          Unmapped(knhv::WalkEpt12(&request, &backing), Kind::Unsupported));
    for (knhv::u32 bit = 0; bit <= 8; ++bit) {
        request = Request();
        request.enabled_features = 1U << bit;
        Check(state, "EPT12 gates enabled advanced features before walking",
              Unmapped(knhv::WalkEpt12(&request, &backing),
                       Kind::Unsupported) && memory.reads == 0);
    }
    request = Request();
    request.ept_vpid_cap |= 1ULL << 63;
    auto result = knhv::WalkEpt12(&request, &backing);
    Check(state, "EPT12 does not confuse capability support with enablement",
          result.kind == Kind::Mapping);
    request = Request();
    request.eptp |= 64;
    request.requested_access = knhv::kEptPermissionWrite;
    result = knhv::WalkEpt12(&request, &backing);
    Check(state, "EPT12 reports pending AD needs without applying them",
          result.kind == Kind::Mapping && result.ad_enabled &&
          result.ad_updates_required && result.path[0].ad_set_mask == 0x100 &&
          result.path[3].ad_set_mask == 0x300 &&
          Get(memory, 0x1000) == 0x2007 && Get(memory, 0x4000) == kLeaf);
    for (const auto gpa : {0x1000ULL, 0x2000ULL, 0x3000ULL, 0x4000ULL}) {
        Put(memory, gpa, Get(memory, gpa) | 0x300);
    }
    result = knhv::WalkEpt12(&request, &backing);
    Check(state, "EPT12 does not request already-set AD bits",
          result.kind == Kind::Mapping && !result.ad_updates_required &&
          result.path[3].ad_set_mask == 0);
    request.ept_vpid_cap &= ~knhv::kVmxEptVpidCapEptAccessDirty;
    Check(state, "EPT12 rejects AD EPTP without AD capability",
          Unmapped(knhv::WalkEpt12(&request, &backing), Kind::InvalidEptp));
}

void CheckInvalidInputs(TestState& state) {
    Memory memory;
    Tables(memory);
    auto request = Request();
    const knhv::Ept12Memory backing{&memory, Read};
    Check(state, "EPT12 rejects null request and backing",
          Unmapped(knhv::WalkEpt12(nullptr, nullptr), Kind::InvalidInput));
    Check(state, "EPT12 rejects null backing",
          Unmapped(knhv::WalkEpt12(&request, nullptr), Kind::InvalidInput));
    const knhv::Ept12Memory missing{nullptr, nullptr};
    Check(state, "EPT12 rejects absent read callback",
          Unmapped(knhv::WalkEpt12(&request, &missing), Kind::InvalidInput));
    for (const auto access : {0U, 8U, 0xFFFFFFFFU}) {
        request.requested_access = access;
        Check(state, "EPT12 rejects invalid access masks",
              Unmapped(knhv::WalkEpt12(&request, &backing), Kind::InvalidInput));
    }
    request = Request();
    request.max_physical_address_bits = 64;
    Check(state, "EPT12 rejects invalid physical widths",
          Unmapped(knhv::WalkEpt12(&request, &backing), Kind::InvalidInput));
    request = Request();
    request.l2_gpa = 1ULL << 48;
    Check(state, "EPT12 rejects GPA outside the baseline physical width",
          Unmapped(knhv::WalkEpt12(&request, &backing), Kind::InvalidInput));
    request = Request();
    const knhv::Ept12Memory unavailable{nullptr, Read};
    Check(state, "EPT12 callback resource failure stays a backing failure",
          Unmapped(knhv::WalkEpt12(&request, &unavailable),
                   Kind::BackingFailure));
}

void CheckCapabilityAndLimits(TestState& state) {
    Memory memory;
    Tables(memory);
    auto request = Request();
    const knhv::Ept12Memory backing{&memory, Read};
    request.eptp = 0x1018;
    auto result = knhv::WalkEpt12(&request, &backing);
    Check(state, "EPT12 separates UC table walks from WB leaf attributes",
          result.kind == Kind::Mapping && result.memory_type == 6);
    request.ept_vpid_cap &= ~knhv::kVmxEptVpidCapEptUncacheable;
    Check(state, "EPT12 gates the UC EPTP memory type",
          Unmapped(knhv::WalkEpt12(&request, &backing), Kind::InvalidEptp));
    request = Request();
    request.ept_vpid_cap &= ~knhv::kVmxEptVpidCapEptWriteBack;
    Check(state, "EPT12 gates the WB EPTP memory type",
          Unmapped(knhv::WalkEpt12(&request, &backing), Kind::InvalidEptp));
    request = Request();
    request.eptp = 0x1026;
    request.ept_vpid_cap &= ~knhv::kVmxEptVpidCapEptFiveLevel;
    Check(state, "EPT12 rejects five levels without the five-level capability",
          Unmapped(knhv::WalkEpt12(&request, &backing), Kind::InvalidEptp));
    request = Request();
    request.eptp |= 1ULL << 7;
    Check(state, "EPT12 rejects shadow-stack EPTP without hardware support",
          Unmapped(knhv::WalkEpt12(&request, &backing), Kind::InvalidEptp));
    request = Request();
    for (const auto bit : {8U, 9U, 10U, 11U}) {
        request.eptp = 0x101E | (1ULL << bit);
        Check(state, "EPT12 rejects each reserved EPTP low bit",
              Unmapped(knhv::WalkEpt12(&request, &backing), Kind::InvalidEptp));
    }
    request = Request();
    request.enabled_features = 1U << 31;
    Check(state, "EPT12 rejects unknown enabled feature profiles",
          Unmapped(knhv::WalkEpt12(&request, &backing), Kind::Unsupported));
    request = Request();
    for (const auto address : {0x2000ULL, 0x3000ULL}) {
        for (const auto bit : {3U, 4U, 5U, 6U}) {
            Tables(memory);
            Put(memory, address, Get(memory, address) | (1ULL << bit));
            Check(state, "EPT12 rejects nonleaf PDPTE and PDE reserved bits",
                  Unmapped(knhv::WalkEpt12(&request, &backing),
                           Kind::Misconfiguration));
        }
    }
    Tables(memory);
    Put(memory, 0x5000, 0x1087);
    request.eptp = 0x5026;
    result = knhv::WalkEpt12(&request, &backing);
    Check(state, "EPT12 rejects PS in PML5 before following its address",
          Unmapped(result, Kind::Misconfiguration) && result.fault_level == 5 &&
          result.path_count == 1);
    request = Request();
    Tables(memory);
    request.max_physical_address_bits = 32;
    Put(memory, 0x4000, kLeaf | (1ULL << 32));
    Check(state, "EPT12 rejects address bits beyond a narrow MAXPHYADDR",
          Unmapped(knhv::WalkEpt12(&request, &backing),
                   Kind::Misconfiguration));
    request.max_physical_address_bits = 52;
    Put(memory, 0x4000, 0xFFFFFFFFFF037ULL);
    request.l2_gpa = 0xFFF;
    result = knhv::WalkEpt12(&request, &backing);
    Check(state, "EPT12 maps the highest allowed L1 physical byte",
          result.kind == Kind::Mapping && result.l1_gpa == 0xFFFFFFFFFFFFFULL);
    request = Request();
    Tables(memory);
    request.eptp |= 64;
    result = knhv::WalkEpt12(&request, &backing);
    Check(state, "EPT12 read AD candidates never request leaf dirty",
          result.kind == Kind::Mapping && result.path[3].ad_set_mask == 0x100);
    Put(memory, 0x2000, 0x3001);
    request.requested_access = knhv::kEptPermissionWrite;
    result = knhv::WalkEpt12(&request, &backing);
    Check(state, "EPT12 does not promise AD updates for faulting walks",
          Unmapped(result, Kind::Violation) && result.ad_enabled &&
          result.path[0].ad_set_mask == 0 && result.path[3].ad_set_mask == 0);
    Check(state, "EPT12 rejects a null request with valid backing",
          Unmapped(knhv::WalkEpt12(nullptr, &backing), Kind::InvalidInput));
}

}  // namespace

void RunEpt12WalkContract(TestState& state) {
    CheckMappings(state);
    CheckFaultPriority(state);
    CheckEntries(state);
    CheckConfigurationAndAd(state);
    CheckInvalidInputs(state);
    CheckCapabilityAndLimits(state);
}

}  // namespace knhv_tests
