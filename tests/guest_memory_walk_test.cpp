#include "test_support.h"
#include "knhv_guest_memory.h"

#include <array>
#include <cstring>

namespace knhv_tests {
namespace {

constexpr knhv::u64 kNx = 1ULL << 63;
constexpr knhv::u64 kWp = 1ULL << 16;
constexpr knhv::u64 kSmep = 1ULL << 20;
constexpr knhv::u64 kSmap = 1ULL << 21;
constexpr knhv::u64 kCet = 1ULL << 23;
constexpr knhv::u64 kAc = 1ULL << 18;
using Outcome = knhv::GuestMemoryOutcome;
using Access = knhv::GuestAccess;
using Segment = knhv::GuestOperandSegment;

struct Memory {
    std::array<knhv::u8, 0x20000> bytes{};
    knhv::u64 denied_read = ~0ULL;
    knhv::u64 denied_write = ~0ULL;
    knhv::u32 reads = 0;
};

bool Read(void* context, knhv::u64 physical, void* buffer,
          knhv::u32 length) {
    auto* memory = static_cast<Memory*>(context);
    if (memory != nullptr) ++memory->reads;
    if (memory == nullptr || buffer == nullptr || length == 0 ||
        physical >= memory->bytes.size() ||
        length > memory->bytes.size() - physical ||
        (physical <= memory->denied_read &&
         memory->denied_read - physical < length)) return false;
    std::memcpy(buffer, memory->bytes.data() + physical, length);
    return true;
}

bool Write(void* context, knhv::u64 physical, const void* buffer,
           knhv::u32 length) {
    auto* memory = static_cast<Memory*>(context);
    if (memory == nullptr || buffer == nullptr || length == 0 ||
        physical >= memory->bytes.size() ||
        length > memory->bytes.size() - physical ||
        (physical <= memory->denied_write &&
         memory->denied_write - physical < length)) return false;
    std::memcpy(memory->bytes.data() + physical, buffer, length);
    return true;
}

void Put(Memory& memory, knhv::u64 physical, knhv::u64 value) {
    std::memcpy(memory.bytes.data() + physical, &value, sizeof(value));
}

knhv::GuestAddressSpace Space() {
    knhv::GuestAddressSpace space = {};
    space.cr0 = (1ULL << 31) | 1ULL | kWp;
    space.cr3 = 0x1000;
    space.cr4 = 1ULL << 5;
    space.efer = (1ULL << 8) | (1ULL << 10) | (1ULL << 11);
    space.max_physical_address_bits = 48;
    space.supports_1gb_pages = true;
    space.supports_la57 = true;
    return space;
}

void Tables(Memory& memory) {
    Put(memory, 0x1000, 0x2007);
    Put(memory, 0x2000, 0x3007);
    Put(memory, 0x3000, 0x4007);
    Put(memory, 0x4000, 0x8007);
    Put(memory, 0x4008, 0xB007);
}

knhv::GuestPhysicalMemory Backing(Memory& memory) {
    return {&memory, Read, Write};
}

bool Fault(const knhv::GuestMemoryResult& result, knhv::u32 vector,
           knhv::u32 error, knhv::u64 linear,
           knhv::u32 transferred = 0) {
    return result.outcome == Outcome::ArchitecturalFault &&
           result.transferred_bytes == transferred &&
           result.fault.vector == vector &&
           result.fault.has_error_code &&
           result.fault.error_code == error &&
           result.fault.linear == linear &&
           result.fault.updates_cr2 == (vector == 14);
}

void CheckAddressSpaces(TestState& state) {
    Memory memory;
    Tables(memory);
    auto space = Space();
    auto backing = Backing(memory);
    memory.bytes[0x8123] = 0xA1;
    memory.bytes[0xA123] = 0xB2;
    Put(memory, 0x5000, 0x6007);
    Put(memory, 0x6000, 0x7007);
    Put(memory, 0x7000, 0x9007);
    Put(memory, 0x9000, 0xA007);
    knhv::u8 value = 0;
    auto result = knhv::ReadGuestMemory(space, backing, 0x123, &value, 1);
    Check(state, "guest memory reads the selected CR3 mapping",
          result.outcome == Outcome::Success && value == 0xA1 &&
              result.transferred_bytes == 1);
    space.cr3 = 0x5000;
    result = knhv::ReadGuestMemory(space, backing, 0x123, &value, 1);
    Check(state, "guest memory isolates equal GVAs in different CR3s",
          result.outcome == Outcome::Success && value == 0xB2);
    space = Space();
    space.cr3 |= 0xFE7;
    result = knhv::ReadGuestMemory(space, backing, 0x123, &value, 1);
    Check(state, "guest memory ignores architecturally ignored CR3 low bits",
          result.outcome == Outcome::Success && value == 0xA1);
    space.cr4 |= 1ULL << 17;
    result = knhv::ReadGuestMemory(space, backing, 0x123, &value, 1);
    Check(state, "guest memory strips a PCID from the paging root",
          result.outcome == Outcome::Success && value == 0xA1);
    space = Space();
    Put(memory, 0x5000, 0x1007);
    space.cr3 = 0x5000;
    space.cr4 |= 1ULL << 12;
    result = knhv::ReadGuestMemory(space, backing, 0x123, &value, 1);
    Check(state, "guest memory walks a five-level address space",
          result.outcome == Outcome::Success && value == 0xA1);
    Put(memory, 0x1000, 0x2087);
    result = knhv::ReadGuestMemory(space, backing, 0x123, &value, 1);
    Check(state, "guest memory rejects PS in PML4 entries",
          Fault(result, 14, 9, 0x123));
    Put(memory, 0x5000, 0x1087);
    result = knhv::ReadGuestMemory(space, backing, 0x123, &value, 1);
    Check(state, "guest memory rejects PS in PML5 entries",
          Fault(result, 14, 9, 0x123));
}

void CheckTransfers(TestState& state) {
    Memory memory;
    Tables(memory);
    auto space = Space();
    auto backing = Backing(memory);
    const std::array<knhv::u8, 8> expected{{1, 2, 3, 4, 5, 6, 7, 8}};
    std::memcpy(memory.bytes.data() + 0x8FFC, expected.data(), 4);
    std::memcpy(memory.bytes.data() + 0xB000, expected.data() + 4, 4);
    std::array<knhv::u8, 8> buffer{};
    auto result = knhv::ReadGuestMemory(space, backing, 0xFFC,
                                        buffer.data(), 8);
    Check(state, "guest memory reads noncontiguous physical pages",
          result.outcome == Outcome::Success &&
              result.transferred_bytes == 8 && buffer == expected);
    Put(memory, 0x4008, kNx | (1ULL << 50));
    buffer = {};
    result = knhv::ReadGuestMemory(space, backing, 0xFFC, buffer.data(), 8);
    Check(state, "guest memory reports the missing second page and progress",
          Fault(result, 14, 0, 0x1000, 4) && buffer[0] == 1 &&
              buffer[3] == 4 && buffer[4] == 0);
    result = knhv::WriteGuestMemory(space, backing, 0xFFC,
                                    expected.data(), 8);
    Check(state, "guest memory inspection never writes backing",
          result.outcome == Outcome::Unsupported &&
              result.transferred_bytes == 0 &&
              memory.bytes[0x8FFC] == 1);
    space.policy = knhv::GuestAccessPolicy::SoftwareTransferWithoutAd;
    const std::array<knhv::u8, 8> source{{9, 10, 11, 12, 13, 14, 15, 16}};
    result = knhv::WriteGuestMemory(space, backing, 0xFFC, source.data(), 8);
    Check(state, "guest memory software write reports partial modification",
          Fault(result, 14, 2, 0x1000, 4) &&
              memory.bytes[0x8FFC] == 9 && memory.bytes[0x8FFF] == 12 &&
              memory.bytes[0xB000] == 5);
    Put(memory, 0x4008, 0xB007);
    result = knhv::WriteGuestMemory(space, backing, 0xFFC, source.data(), 8);
    Check(state, "guest memory software write crosses noncontiguous pages",
          result.outcome == Outcome::Success &&
              result.transferred_bytes == 8 &&
              memory.bytes[0xB000] == 13 && memory.bytes[0xB003] == 16);
    Put(memory, 0x4008, 0xB005);
    result = knhv::WriteGuestMemory(space, backing, 0xFFC, source.data(), 8);
    Check(state, "guest memory partial write retains second-page PF rights",
          Fault(result, 14, 3, 0x1000, 4));
    Put(memory, 0x4008, 0xB007);
    knhv::u64 entry = 0;
    Read(&memory, 0x4000, &entry, 8);
    Check(state, "guest memory profiles leave page table A/D unchanged",
          entry == 0x8007);
    memory.denied_write = 0xB000;
    result = knhv::WriteGuestMemory(space, backing, 0xFFC, expected.data(), 8);
    Check(state, "guest memory backing write failure stays an L0 failure",
          result.outcome == Outcome::L0Failure &&
              result.transferred_bytes == 4 && !result.fault.updates_cr2 &&
              std::memcmp(memory.bytes.data() + 0x8FFC, expected.data(), 4) == 0 &&
              std::memcmp(memory.bytes.data() + 0xB000, source.data() + 4, 4) == 0);
    const std::array<knhv::u8, 8> prefix_only{{1, 2, 3, 4, 0xCC, 0xCC, 0xCC, 0xCC}};
    for (const knhv::u64 denied : {0xB000ULL, 0x4008ULL}) {
        memory.denied_read = denied;
        buffer.fill(0xCC);
        result = knhv::ReadGuestMemory(space, backing, 0xFFC, buffer.data(), 8);
        Check(state, "second-page backing failure preserves only the read prefix",
              result.outcome == Outcome::L0Failure &&
                  result.transferred_bytes == 4 && buffer == prefix_only &&
                  result.fault.vector == 0 && result.fault.error_code == 0 &&
                  result.fault.linear == 0 && !result.fault.has_error_code &&
                  !result.fault.updates_cr2);
    }
    memory.denied_read = 0x1000;
    result = knhv::ReadGuestMemory(space, backing, 0x123, buffer.data(), 1);
    Check(state, "guest memory page table backing failure is not guest PF",
          result.outcome == Outcome::L0Failure &&
              result.transferred_bytes == 0 && !result.fault.updates_cr2);
}

void CheckPermissions(TestState& state) {
    Memory memory;
    Tables(memory);
    auto space = Space();
    auto backing = Backing(memory);
    knhv::GuestLinearTranslation translation{};
    const auto walk = [&](Access access) {
        return knhv::WalkGuestLinear(space, backing, 0x123, access,
                                     Segment::Data, &translation);
    };
    Put(memory, 0x2000, 0x3005);
    Check(state, "guest memory accumulates parent write restrictions",
          Fault(walk(Access::Write), 14, 3, 0x123));
    space.cr0 &= ~kWp;
    Check(state, "guest memory honors supervisor CR0.WP override",
          walk(Access::Write).outcome == Outcome::Success);
    space.cpl = 3;
    Check(state, "guest memory never grants user writes via CR0.WP override",
          Fault(walk(Access::Write), 14, 7, 0x123));
    Put(memory, 0x2000, 0x3003);
    Check(state, "guest memory accumulates parent supervisor restrictions",
          Fault(walk(Access::Read), 14, 5, 0x123));
    Check(state, "guest memory sets user and write PF bits",
          Fault(walk(Access::Write), 14, 7, 0x123));
    Put(memory, 0x2000, 0x3007 | kNx);
    Check(state, "guest memory accumulates parent NX restrictions",
          Fault(walk(Access::Execute), 14, 21, 0x123));
    space.cpl = 0;
    Put(memory, 0x2000, 0x3007);
    space.cr4 |= kSmep;
    Check(state, "guest memory enforces SMEP on supervisor fetch",
          Fault(walk(Access::Execute), 14, 17, 0x123));
    space.cr4 &= ~kSmep;
    space.cr4 |= kSmap;
    Check(state, "guest memory enforces SMAP on explicit data reads",
          Fault(walk(Access::Read), 14, 1, 0x123));
    Check(state, "guest memory enforces SMAP on explicit data writes",
          Fault(walk(Access::Write), 14, 3, 0x123));
    space.rflags |= kAc;
    Check(state, "guest memory honors SMAP AC bypass",
          walk(Access::Read).outcome == Outcome::Success);
    space.rflags = 0;
    Check(state, "guest memory does not apply SMAP to instruction fetch",
          walk(Access::Execute).outcome == Outcome::Success);
    space = Space();
    space.efer &= ~(1ULL << 11);
    Put(memory, 0x4000, 0x8007 | kNx);
    Check(state, "guest memory reports NX as reserved when NXE is disabled",
          Fault(walk(Access::Read), 14, 9, 0x123));
    Put(memory, 0x4000, 0x8007);
    Put(memory, 0x4008, 0);
    auto result = knhv::WalkGuestLinear(space, backing, 0x1000,
        Access::Execute, Segment::Data, &translation);
    Check(state, "guest memory omits PF fetch bit without NXE or SMEP",
          Fault(result, 14, 0, 0x1000));
    space.cr4 |= kSmep;
    result = knhv::WalkGuestLinear(space, backing, 0x1000,
        Access::Execute, Segment::Data, &translation);
    Check(state, "guest memory sets PF fetch bit when SMEP alone is enabled",
          Fault(result, 14, 16, 0x1000));
}

void CheckLargePagesAndReserved(TestState& state) {
    Memory memory;
    Tables(memory);
    auto space = Space();
    auto backing = Backing(memory);
    knhv::GuestLinearTranslation translation{};
    const auto walk = [&] {
        return knhv::WalkGuestLinear(space, backing, 0x123,
            Access::Read, Segment::Data, &translation);
    };
    Put(memory, 0x3000, 0x200087);
    auto result = walk();
    Check(state, "guest memory resolves 2MB leaves",
          result.outcome == Outcome::Success &&
              translation.guest_physical == 0x200123 &&
              translation.page_size == 0x200000);
    Put(memory, 0x3000, 0x202087);
    Check(state, "guest memory rejects misaligned 2MB leaves",
          Fault(walk(), 14, 9, 0x123));
    Put(memory, 0x2000, 0x40001087);
    result = walk();
    Check(state, "guest memory accepts large-page PAT outside the address",
          result.outcome == Outcome::Success &&
              translation.guest_physical == 0x40000123 &&
              translation.page_size == 0x40000000);
    Put(memory, 0x2000, 0x40002087);
    Check(state, "guest memory rejects misaligned 1GB leaves",
          Fault(walk(), 14, 9, 0x123));
    Put(memory, 0x2000, 0x40000087);
    space.supports_1gb_pages = false;
    Check(state, "guest memory rejects unsupported 1GB PS encoding",
          Fault(walk(), 14, 9, 0x123));
    space = Space();
    Tables(memory);
    Put(memory, 0x4000, 0x8007 | (1ULL << 48));
    Check(state, "guest memory checks MAXPHYADDR reserved entry bits",
          Fault(walk(), 14, 9, 0x123));
    Put(memory, 0x4000, 0x8007 | (0x7FFULL << 52));
    Check(state, "guest memory accepts ignored high entry bits without PKEY",
          walk().outcome == Outcome::Success);
    Put(memory, 0x1000, 0x2007 | (0x7FFULL << 52));
    Check(state, "guest memory ignores high nonleaf software bits",
          walk().outcome == Outcome::Success);
    Put(memory, 0x4000, 0x8087);
    Check(state, "guest memory treats PTE bit7 as PAT rather than PS",
          walk().outcome == Outcome::Success &&
              translation.page_size == 0x1000);
    space.cr3 = 1ULL << 48;
    Check(state, "guest memory rejects invalid CR3 before backing access",
          walk().outcome == Outcome::L0Failure);
}

void CheckCanonicalAndInvalid(TestState& state) {
    Memory memory;
    Tables(memory);
    auto space = Space();
    auto backing = Backing(memory);
    knhv::u8 value = 0;
    auto result = knhv::ReadGuestMemory(space, backing,
        0x0000800000000000ULL, &value, 1);
    Check(state, "guest memory uses active LA57 rather than maximum capability",
          Fault(result, 13, 0, 0x0000800000000000ULL));
    result = knhv::ReadGuestMemory(space, backing,
        0x0000800000000000ULL, &value, 1, Access::Read, Segment::Stack);
    Check(state, "guest memory preserves SS noncanonical fault identity",
          Fault(result, 12, 0, 0x0000800000000000ULL));
    space.cr4 |= 1ULL << 12;
    Put(memory, 0x5000, 0x1007);
    Put(memory, 0x5008, 0x1007);
    space.cr3 = 0x5000;
    Put(memory, 0x1800, 0x2007);
    result = knhv::ReadGuestMemory(space, backing,
        0x0000800000000123ULL, &value, 1);
    Check(state, "guest memory accepts canonical 57-bit addresses",
          result.outcome == Outcome::Success);
    space = Space();
    const knhv::u64 unsupported_cr4[] = {
        1ULL << 22, 1ULL << 24, 1ULL << 27, 1ULL << 28};
    for (const auto bit : unsupported_cr4) {
        const auto reads = memory.reads;
        space.cr4 = (1ULL << 5) | bit;
        result = knhv::ReadGuestMemory(space, backing, 0x123, &value, 1);
        Check(state, "guest memory refuses PKU PKS LASS LAM before walk",
              result.outcome == Outcome::Unsupported && memory.reads == reads);
    }
    space = Space();
    space.cr3 |= 1ULL << 61;
    result = knhv::ReadGuestMemory(space, backing, 0x123, &value, 1);
    Check(state, "guest memory refuses unimplemented LAM",
          result.outcome == Outcome::Unsupported);
    space = Space();
    space.cr0 &= ~(1ULL << 31);
    result = knhv::ReadGuestMemory(space, backing, 0x123, &value, 1);
    Check(state, "guest memory refuses unimplemented paging modes",
          result.outcome == Outcome::Unsupported);
    space = Space();
    space.max_physical_address_bits = 64;
    result = knhv::ReadGuestMemory(space, backing, 0x123, &value, 1);
    Check(state, "guest memory rejects invalid physical widths",
          result.outcome == Outcome::L0Failure);
    space = Space();
    auto empty = knhv::GuestPhysicalMemory{};
    result = knhv::ReadGuestMemory(space, empty, 0x123, &value, 1);
    Check(state, "guest memory rejects missing physical callbacks",
          result.outcome == Outcome::L0Failure);
    result = knhv::ReadGuestMemory(space, backing, 0x123, nullptr, 1);
    Check(state, "guest memory rejects null buffers",
          result.outcome == Outcome::L0Failure);
    result = knhv::ReadGuestMemory(space, backing, 0x123, &value, 0);
    Check(state, "guest memory rejects empty ranges",
          result.outcome == Outcome::L0Failure);
    std::array<knhv::u8, 2> sentinel{{0xA5, 0x5A}};
    std::array<knhv::u8, 2> buffer = sentinel;
    memory.reads = 0;
    result = knhv::ReadGuestMemory(space, backing, ~0ULL, buffer.data(), 2);
    Check(state, "guest memory rejects linear range wrap without transfer",
          Fault(result, 13, 0, ~0ULL) && memory.reads == 0 && buffer == sentinel);
    knhv::GuestLinearTranslation translation{0x8123, 0x1000};
    result = knhv::WalkGuestLinear(space, backing, 0x123,
        static_cast<Access>(99), Segment::Data, &translation);
    Check(state, "guest memory rejects invalid access kinds",
          result.outcome == Outcome::L0Failure);
    Check(state, "guest memory invalid walks invalidate earlier translations",
          translation.guest_physical == 0 && translation.page_size == 0 &&
              memory.reads == 0);
    result = knhv::WalkGuestLinear(space, backing, 0x123,
        Access::Read, Segment::Data, nullptr);
    Check(state, "guest memory rejects null translation outputs",
          result.outcome == Outcome::L0Failure);
}

void CheckCetInspection(TestState& state) {
    Memory memory;
    Tables(memory);
    auto space = Space();
    space.cr4 = 0xB52EF8;
    const auto backing = Backing(memory);
    knhv::u8 value = 0;
    const auto read = [&] {
        return knhv::ReadGuestMemory(space, backing, 0x123, &value, 1);
    };
    memory.bytes[0x8123] = 0xA1;
    Put(memory, 0x4000, 0x8003);
    Check(state, "CET inspection reads ordinary supervisor data",
          (space.cr4 & kCet) != 0 && read().outcome == Outcome::Success &&
              value == 0xA1);
    Put(memory, 0x4000, 0x8041);
    value = 0;
    Check(state, "CET inspection reads shadow-stack pages as ordinary data",
          read().outcome == Outcome::Success && value == 0xA1);
    Put(memory, 0x4000, 0x8045);
    Check(state, "CET inspection still enforces SMAP",
          Fault(read(), 14, 1, 0x123));
    space.rflags |= kAc;
    Check(state, "CET inspection honors AC for explicit reads under SMAP",
          read().outcome == Outcome::Success);

    const auto reads = memory.reads;
    Check(state, "CET instruction fetch stays outside inspection",
          knhv::ReadGuestMemory(space, backing, 0x123, &value, 1,
                                Access::Execute).outcome == Outcome::Unsupported);
    space.policy = knhv::GuestAccessPolicy::SoftwareTransferWithoutAd;
    Check(state, "CET software transfer cannot read or write",
          read().outcome == Outcome::Unsupported &&
              knhv::WriteGuestMemory(space, backing, 0x123, &value, 1).outcome ==
                  Outcome::Unsupported);
    space.policy = knhv::GuestAccessPolicy::InspectOnly;
    space.cr4 |= 1ULL << 22;
    Check(state, "CET inspection still refuses PKU",
          read().outcome == Outcome::Unsupported);
    space.cr4 &= ~(1ULL << 22);
    space.cr0 &= ~kWp;
    Check(state, "CET inspection rejects snapshots without WP",
          read().outcome == Outcome::Unsupported && memory.reads == reads);
}

void CheckProfileBoundaries(TestState& state) {
    Memory memory;
    Tables(memory);
    auto space = Space();
    auto backing = Backing(memory);
    knhv::u8 value = 0;
    const auto read = [&] {
        return knhv::ReadGuestMemory(space, backing, 0x123, &value, 1);
    };
    space.cr3 |= 1ULL << 62;
    Check(state, "guest memory rejects LAM_U48 without touching backing",
          read().outcome == Outcome::Unsupported && memory.reads == 0);
    space = Space();
    space.cr3 |= 1ULL << 63;
    Check(state, "guest memory rejects CR3 no-flush as persistent state",
          read().outcome == Outcome::L0Failure && memory.reads == 0);
    space = Space();
    space.cr4 |= 1ULL << 12;
    space.supports_la57 = false;
    Check(state, "guest memory rejects unimplemented five-level profile",
          read().outcome == Outcome::Unsupported && memory.reads == 0);
    space = Space();
    space.cr4 = 0;
    Check(state, "guest memory refuses a non-PAE address space",
          read().outcome == Outcome::Unsupported);
    space = Space();
    space.efer = 0;
    Check(state, "guest memory refuses a non-IA32e address space",
          read().outcome == Outcome::Unsupported);
    space = Space();
    space.cpl = 4;
    Check(state, "guest memory rejects invalid CPL snapshots",
          read().outcome == Outcome::L0Failure);
    space = Space();
    space.policy = static_cast<knhv::GuestAccessPolicy>(99);
    Check(state, "guest memory rejects invalid access policies",
          read().outcome == Outcome::L0Failure);
    space = {};
    Check(state, "guest memory rejects an empty address-space snapshot",
          read().outcome == Outcome::L0Failure);
    space = Space();
    const std::array<knhv::u8, 2> sentinel{{0xA5, 0x5A}};
    auto buffer = sentinel;
    Put(memory, 0x17F8, 0x2007);
    Put(memory, 0x2FF8, 0x3007);
    Put(memory, 0x3FF8, 0x4007);
    Put(memory, 0x4FF8, 0x8007);
    memory.reads = 0;
    auto result = knhv::ReadGuestMemory(space, backing,
        0x00007FFFFFFFFFFFULL, buffer.data(), 2);
    Check(state, "guest memory checks canonical end before copying",
          Fault(result, 13, 0, 0x0000800000000000ULL) &&
              memory.reads == 0 && buffer == sentinel);
    result = knhv::ReadGuestMemory(space, backing, 0x123, &value, 1,
        Access::Read, static_cast<Segment>(99));
    Check(state, "guest memory rejects invalid segment classifications",
          result.outcome == Outcome::L0Failure);
    result = knhv::ReadGuestMemory(space, backing, 0x123, &value, 1,
                                   Access::Execute, Segment::Stack);
    Check(state, "guest memory rejects instruction fetch classified as stack",
          result.outcome == Outcome::L0Failure);
    result = knhv::ReadGuestMemory(space, backing, 0x123, &value, 1,
                                   Access::Write);
    Check(state, "guest memory read API cannot masquerade as a write",
          result.outcome == Outcome::L0Failure);
    space.policy = knhv::GuestAccessPolicy::SoftwareTransferWithoutAd;
    auto missing_write = backing;
    missing_write.write = nullptr;
    result = knhv::WriteGuestMemory(space, missing_write, 0x123, &value, 1);
    Check(state, "guest memory rejects missing physical write callbacks",
          result.outcome == Outcome::L0Failure);
    result = knhv::WriteGuestMemory(space, backing, 0x123, nullptr, 1);
    Check(state, "guest memory rejects null software-write sources",
          result.outcome == Outcome::L0Failure);
    Put(memory, 0x1FF8, 0x2007);
    Put(memory, 0x2FF8, 0x3007);
    Put(memory, 0x3FF8, 0x4007);
    Put(memory, 0x4FF8, 0x8007);
    memory.bytes[0x8123] = 0xF1;
    result = knhv::ReadGuestMemory(space, backing, 0xFFFFFFFFFFFFF123ULL,
                                   &value, 1);
    Check(state, "guest memory walks the negative canonical half",
          result.outcome == Outcome::Success && value == 0xF1);
}

}  // namespace

void RunGuestMemoryWalkContract(TestState& state) {
    CheckAddressSpaces(state);
    CheckTransfers(state);
    CheckPermissions(state);
    CheckLargePagesAndReserved(state);
    CheckCanonicalAndInvalid(state);
    CheckCetInspection(state);
    CheckProfileBoundaries(state);
}

}  // namespace knhv_tests
