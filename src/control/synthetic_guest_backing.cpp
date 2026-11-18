#include "synthetic_guest_backing.h"

#include <string.h>

namespace knhv {
namespace {

constexpr u64 kTableStart = kSyntheticGuestDataBytes;
constexpr u32 kDataPages = kSyntheticGuestDataBytes / kNestedPageSize;
constexpr u64 kPresentWritable = 3U;
constexpr u64 kNoExecute = 1ULL << 63;
constexpr u64 kCr0PagingWriteProtect = (1ULL << 31) | (1ULL << 16) | 1U;
constexpr u64 kCr4Pae = 1ULL << 5;
constexpr u64 kEferLongModeNx = (1ULL << 8) | (1ULL << 10) | (1ULL << 11);
constexpr u64 kVmxonRegion = kNestedPageSize;
constexpr u64 kVmcsRegion = 2ULL * kNestedPageSize;
static_assert(kDataPages <= kSyntheticEntriesPerTable);

bool IsDataRange(u64 physical, u32 length) {
    return length != 0 && physical < kSyntheticGuestDataBytes &&
           length <= kSyntheticGuestDataBytes - physical;
}

GuestMemoryResult BackingFailure(GuestLinearTranslation* translation) {
    if (translation != nullptr) *translation = {};
    return {GuestMemoryOutcome::L0Failure, 0, {}};
}

bool ReadTableEntry(void* context, u64 physical, void* destination, u32 length) {
    const auto& backing = *static_cast<SyntheticGuestBacking*>(context);
    if (destination == nullptr || physical < kTableStart ||
        (physical % sizeof(u64)) != 0 || length != sizeof(u64)) {
        return false;
    }
    const u64 offset = physical - kTableStart;
    if (offset >= sizeof(backing.tables)) return false;
    const u64 table = offset / kNestedPageSize;
    const u64 index = (offset % kNestedPageSize) / sizeof(u64);
    memcpy(destination, &backing.tables[table][index], length);
    return true;
}

bool ReadData(void* context, u64 physical, void* destination, u32 length) {
    const auto* backing = static_cast<SyntheticGuestBacking*>(context);
    if (backing == nullptr || !backing->initialized || destination == nullptr ||
        !IsDataRange(physical, length)) {
        return false;
    }
    memcpy(destination, backing->data + physical, length);
    return true;
}

bool WriteData(void* context, u64 physical, const void* source, u32 length) {
    auto* backing = static_cast<SyntheticGuestBacking*>(context);
    if (backing == nullptr || !backing->initialized || source == nullptr ||
        !IsDataRange(physical, length)) {
        return false;
    }
    memcpy(backing->data + physical, source, length);
    return true;
}

bool TranslateOperand(void* context, u64 linear, u64* physical, u32 access) {
    if (context == nullptr || physical == nullptr) return false;
    GuestAccess guest_access = GuestAccess::Read;
    switch (static_cast<NestedMemoryAccess>(access)) {
        case NestedMemoryAccess::Read:
            break;
        case NestedMemoryAccess::Write:
            guest_access = GuestAccess::Write;
            break;
        default:
            return false;
    }
    GuestLinearTranslation translation = {};
    auto& backing = *static_cast<SyntheticGuestBacking*>(context);
    if (WalkSyntheticGuestOperand(backing, linear, guest_access, &translation)
            .outcome != GuestMemoryOutcome::Success) {
        return false;
    }
    *physical = translation.guest_physical;
    return true;
}

}  // namespace

void InitializeSyntheticGuestBacking(SyntheticGuestBacking& backing,
                                     u32 revision) {
    backing.initialized = false;
    memset(backing.data, 0, sizeof(backing.data));
    memset(backing.tables, 0, sizeof(backing.tables));
    for (u32 level = 1; level < kSyntheticPagingLevels; ++level) {
        const u64 table_address = kTableStart + level * kNestedPageSize;
        backing.tables[level - 1U][0] = table_address | kPresentWritable;
    }
    for (u32 page = 0; page < kDataPages; ++page) {
        backing.tables[kSyntheticPagingLevels - 1U][page] =
            (static_cast<u64>(page) * kNestedPageSize) |
            kPresentWritable | kNoExecute;
    }
    // the laboratory IOCTL probe uses the existing operand and region layout
    memcpy(backing.data, &kVmxonRegion, sizeof(kVmxonRegion));
    memcpy(backing.data + sizeof(kVmxonRegion), &kVmcsRegion,
           sizeof(kVmcsRegion));
    memcpy(backing.data + kVmxonRegion, &revision, sizeof(revision));
    memcpy(backing.data + kVmcsRegion, &revision, sizeof(revision));
    backing.initialized = true;
}

NestedMemory BindSyntheticGuestBacking(SyntheticGuestBacking& backing) {
    if (!backing.initialized) return {};
    return {&backing, TranslateOperand, ReadData, WriteData};
}

GuestMemoryResult WalkSyntheticGuestOperand(
    SyntheticGuestBacking& backing, u64 linear, GuestAccess access,
    GuestLinearTranslation* translation) {
    if (!backing.initialized) return BackingFailure(translation);
    GuestAddressSpace space = {};
    space.cr0 = kCr0PagingWriteProtect;
    space.cr3 = kTableStart;
    space.cr4 = kCr4Pae;
    space.efer = kEferLongModeNx;
    space.max_physical_address_bits = 48U;
    space.policy = GuestAccessPolicy::SoftwareTransferWithoutAd;
    const GuestPhysicalMemory tables = {&backing, ReadTableEntry, nullptr};
    const auto result = WalkGuestLinear(space, tables, linear, access,
                                        GuestOperandSegment::Data, translation);
    if (result.outcome == GuestMemoryOutcome::Success &&
        !IsDataRange(translation->guest_physical, 1U)) {
        return BackingFailure(translation);
    }
    return result;
}

}  // namespace knhv
