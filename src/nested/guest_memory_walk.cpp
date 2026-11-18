#include "knhv_guest_memory.h"

namespace knhv {
namespace {

constexpr u64 kCr0Pe = 1ULL;
constexpr u64 kCr0Wp = 1ULL << 16;
constexpr u64 kCr0Pg = 1ULL << 31;
constexpr u64 kCr4Pae = 1ULL << 5;
constexpr u64 kCr4La57 = 1ULL << 12;
constexpr u64 kCr4Smep = 1ULL << 20;
constexpr u64 kCr4Smap = 1ULL << 21;
constexpr u64 kCr4Cet = 1ULL << 23;
constexpr u64 kUnsupportedCr4 = (1ULL << 22) | (1ULL << 24) |
    (1ULL << 27) | (1ULL << 28);
constexpr u64 kCr3Lam = (1ULL << 61) | (1ULL << 62);
constexpr u64 kEferLme = 1ULL << 8;
constexpr u64 kEferLma = 1ULL << 10;
constexpr u64 kEferNxe = 1ULL << 11;
constexpr u64 kRflagsAc = 1ULL << 18;
constexpr u64 kPresent = 1ULL;
constexpr u64 kWritable = 1ULL << 1;
constexpr u64 kUser = 1ULL << 2;
constexpr u64 kPageSizeBit = 1ULL << 7;
constexpr u64 kNx = 1ULL << 63;
constexpr u64 kEntryAddress = 0x000FFFFFFFFFF000ULL;
constexpr u32 kPageBytes = 4096U;

GuestMemoryResult Result(GuestMemoryOutcome outcome) {
    return {outcome, 0, {}};
}

GuestMemoryResult AddressFault(u64 linear, GuestOperandSegment segment) {
    const u32 vector = segment == GuestOperandSegment::Stack ? 12U : 13U;
    return {GuestMemoryOutcome::ArchitecturalFault, 0,
            {vector, 0, linear, true, false}};
}

GuestMemoryResult PageFault(const GuestAddressSpace& space, u64 linear,
                            GuestAccess access, bool present,
                            bool reserved = false) {
    u32 error = present ? 1U : 0U;
    if (access == GuestAccess::Write) error |= 2U;
    if (space.cpl == 3U) error |= 4U;
    if (reserved) error |= 8U;
    if (access == GuestAccess::Execute &&
        ((space.efer & kEferNxe) != 0 || (space.cr4 & kCr4Smep) != 0)) {
        error |= 16U;
    }
    return {GuestMemoryOutcome::ArchitecturalFault, 0,
            {14U, error, linear, true, true}};
}

u64 PhysicalMask(const GuestAddressSpace& space) {
    return (1ULL << space.max_physical_address_bits) - 1ULL;
}

bool PhysicalRange(const GuestAddressSpace& space, u64 physical, u32 length) {
    const u64 mask = PhysicalMask(space);
    return length != 0 && physical <= mask &&
           static_cast<u64>(length - 1U) <= mask - physical;
}

bool IsCanonical(const GuestAddressSpace& space, u64 linear) {
    const u32 bits = (space.cr4 & kCr4La57) != 0 ? 57U : 48U;
    const u64 upper = ~((1ULL << bits) - 1ULL);
    return (linear & (1ULL << (bits - 1U))) == 0
               ? (linear & upper) == 0 : (linear & upper) == upper;
}

GuestMemoryResult Validate(const GuestAddressSpace& space,
                           const GuestPhysicalMemory& memory,
                           GuestAccess access, GuestOperandSegment segment) {
    if (memory.read == nullptr || space.cpl > 3U ||
        space.max_physical_address_bits < 32U ||
        space.max_physical_address_bits > 52U ||
        (access != GuestAccess::Read && access != GuestAccess::Write &&
         access != GuestAccess::Execute) ||
        (segment != GuestOperandSegment::Data &&
         segment != GuestOperandSegment::Stack) ||
        (access == GuestAccess::Execute &&
         segment == GuestOperandSegment::Stack) ||
        (space.policy != GuestAccessPolicy::InspectOnly &&
         space.policy != GuestAccessPolicy::SoftwareTransferWithoutAd)) {
        return Result(GuestMemoryOutcome::L0Failure);
    }
    // ordinary read inspection uses the existing paging checks even with CET
    // shadow-stack access and CET-aware software transfers need a separate model
    const bool unsupported_cet = (space.cr4 & kCr4Cet) != 0 &&
        (space.policy != GuestAccessPolicy::InspectOnly ||
         access != GuestAccess::Read || (space.cr0 & kCr0Wp) == 0);
    if ((space.cr0 & (kCr0Pe | kCr0Pg)) != (kCr0Pe | kCr0Pg) ||
        (space.cr4 & kCr4Pae) == 0 ||
        (space.efer & (kEferLme | kEferLma)) != (kEferLme | kEferLma) ||
        unsupported_cet ||
        (space.cr4 & kUnsupportedCr4) != 0 ||
        (space.cr3 & kCr3Lam) != 0 ||
        ((space.cr4 & kCr4La57) != 0 && !space.supports_la57)) {
        return Result(GuestMemoryOutcome::Unsupported);
    }
    if ((space.cr3 & ~(PhysicalMask(space) | 0xFFFULL)) != 0) {
        return Result(GuestMemoryOutcome::L0Failure);
    }
    return Result(GuestMemoryOutcome::Success);
}

bool EntryReserved(const GuestAddressSpace& space, u64 entry, u32 level) {
    if ((entry & kEntryAddress & ~PhysicalMask(space)) != 0 ||
        ((space.efer & kEferNxe) == 0 && (entry & kNx) != 0)) return true;
    if ((entry & kPageSizeBit) == 0 || level == 1U) return false;
    if (level >= 4U || (level == 3U && !space.supports_1gb_pages)) return true;
    const u32 shift = 12U + 9U * (level - 1U);
    const u64 reserved = ((1ULL << shift) - 1ULL) & ~0x1FFFULL;
    return (entry & reserved) != 0;
}

bool PermissionDenied(const GuestAddressSpace& space, GuestAccess access,
                      bool writable, bool user, bool nx) {
    const bool supervisor = space.cpl != 3U;
    if (!supervisor && !user) return true;
    if (access == GuestAccess::Write && !writable &&
        (!supervisor || (space.cr0 & kCr0Wp) != 0)) return true;
    if (access == GuestAccess::Execute) {
        return nx || (supervisor && user && (space.cr4 & kCr4Smep) != 0);
    }
    return supervisor && user && (space.cr4 & kCr4Smap) != 0 &&
           (space.rflags & kRflagsAc) == 0;
}

GuestMemoryResult Transfer(const GuestAddressSpace& space,
                           const GuestPhysicalMemory& memory, u64 linear,
                           u8* output, const u8* input, u32 length,
                           GuestAccess access, GuestOperandSegment segment) {
    auto result = Validate(space, memory, access, segment);
    if (result.outcome != GuestMemoryOutcome::Success) return result;
    const bool writing = access == GuestAccess::Write;
    if (length == 0 || (writing ? input == nullptr : output == nullptr) ||
        (writing && memory.write == nullptr)) {
        return Result(GuestMemoryOutcome::L0Failure);
    }
    if (writing && space.policy == GuestAccessPolicy::InspectOnly) {
        return Result(GuestMemoryOutcome::Unsupported);
    }
    const u64 last = static_cast<u64>(length - 1U);
    if (linear > ~0ULL - last || !IsCanonical(space, linear)) {
        return AddressFault(linear, segment);
    }
    if (!IsCanonical(space, linear + last)) {
        return AddressFault(linear + last, segment);
    }
    u32 completed = 0;
    while (completed < length) {
        GuestLinearTranslation translation{};
        result = WalkGuestLinear(space, memory, linear + completed, access,
                                  segment, &translation);
        result.transferred_bytes = completed;
        if (result.outcome != GuestMemoryOutcome::Success) return result;
        const u32 available = kPageBytes - static_cast<u32>(
            translation.guest_physical & (kPageBytes - 1U));
        const u32 remaining = length - completed;
        const u32 chunk = remaining < available ? remaining : available;
        bool copied = false;
        if (PhysicalRange(space, translation.guest_physical, chunk)) {
            copied = writing
                ? memory.write(memory.context, translation.guest_physical,
                               input + completed, chunk)
                : memory.read(memory.context, translation.guest_physical,
                              output + completed, chunk);
        }
        if (!copied) {
            result.outcome = GuestMemoryOutcome::L0Failure;
            return result;
        }
        completed += chunk;
    }
    result.transferred_bytes = completed;
    return result;
}

}  // namespace

GuestMemoryResult WalkGuestLinear(
    const GuestAddressSpace& space, const GuestPhysicalMemory& memory,
    u64 linear, GuestAccess access, GuestOperandSegment segment,
    GuestLinearTranslation* translation) {
    if (translation != nullptr) *translation = {};
    auto result = Validate(space, memory, access, segment);
    if (result.outcome != GuestMemoryOutcome::Success) return result;
    if (translation == nullptr) return Result(GuestMemoryOutcome::L0Failure);
    if (!IsCanonical(space, linear)) return AddressFault(linear, segment);
    u64 table = space.cr3 & kEntryAddress;
    bool writable = true;
    bool user = true;
    bool nx = false;
    const u32 levels = (space.cr4 & kCr4La57) != 0 ? 5U : 4U;
    for (u32 level = levels; level != 0; --level) {
        const u32 shift = 12U + 9U * (level - 1U);
        const u64 index = (linear >> shift) & 0x1FFULL;
        const u64 physical = table + index * sizeof(u64);
        u64 entry = 0;
        if (!PhysicalRange(space, physical, sizeof(entry)) ||
            !memory.read(memory.context, physical, &entry, sizeof(entry))) {
            return Result(GuestMemoryOutcome::L0Failure);
        }
        if ((entry & kPresent) == 0) {
            return PageFault(space, linear, access, false);
        }
        if (EntryReserved(space, entry, level)) {
            return PageFault(space, linear, access, true, true);
        }
        writable = writable && (entry & kWritable) != 0;
        user = user && (entry & kUser) != 0;
        nx = nx || (entry & kNx) != 0;
        if (level == 1U || (level <= 3U && (entry & kPageSizeBit) != 0)) {
            if (PermissionDenied(space, access, writable, user, nx)) {
                return PageFault(space, linear, access, true);
            }
            const u64 size = 1ULL << shift;
            const u64 base = entry & kEntryAddress & ~(size - 1ULL);
            translation->guest_physical = base | (linear & (size - 1ULL));
            translation->page_size = size;
            return result;
        }
        table = entry & kEntryAddress;
    }
    return Result(GuestMemoryOutcome::L0Failure);
}

GuestMemoryResult ReadGuestMemory(
    const GuestAddressSpace& space, const GuestPhysicalMemory& memory,
    u64 linear, void* buffer, u32 length, GuestAccess access,
    GuestOperandSegment segment) {
    if (access == GuestAccess::Write) return Result(GuestMemoryOutcome::L0Failure);
    return Transfer(space, memory, linear, static_cast<u8*>(buffer), nullptr,
                    length, access, segment);
}

GuestMemoryResult WriteGuestMemory(
    const GuestAddressSpace& space, const GuestPhysicalMemory& memory,
    u64 linear, const void* buffer, u32 length, GuestOperandSegment segment) {
    return Transfer(space, memory, linear, nullptr,
                    static_cast<const u8*>(buffer), length, GuestAccess::Write,
                    segment);
}

}  // namespace knhv
