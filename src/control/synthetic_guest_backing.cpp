#include "synthetic_guest_backing.h"

#include <string.h>

namespace knhv {
namespace {

constexpr u64 kTableBytes = kSyntheticPagingLevels * kNestedPageSize;
constexpr u32 kDataPages = kSyntheticGuestDataBytes / kNestedPageSize;
constexpr u64 kPresentWritable = 3U;
constexpr u64 kNoExecute = 1ULL << 63;
constexpr u64 kCr0PagingWriteProtect = (1ULL << 31) | (1ULL << 16) | 1U;
constexpr u64 kCr4Pae = 1ULL << 5;
constexpr u64 kEferLongModeNx = (1ULL << 8) | (1ULL << 10) | (1ULL << 11);
constexpr u64 kVmxonRegion = kNestedPageSize;
constexpr u64 kVmcsRegion = 2ULL * kNestedPageSize;
constexpr GuestMemoryResult kBackingFailure{GuestMemoryOutcome::L0Failure, 0, {}};
static_assert(kDataPages <= kSyntheticEntriesPerTable);

constexpr u64 TableBaseForSlot(u32 slot) {
    return kSyntheticGuestDataBytes + slot * kTableBytes;
}

bool IsDataRange(u64 physical, u32 length) {
    return length != 0 && physical < kSyntheticGuestDataBytes &&
           length <= kSyntheticGuestDataBytes - physical;
}

GuestMemoryResult BackingFailure(GuestLinearTranslation* translation) {
    if (translation != nullptr) *translation = {};
    return kBackingFailure;
}

void RecordOperandFailure(SyntheticGuestBacking& backing,
                          SyntheticFailureStage stage,
                          NestedMemoryAccess access, u64 address,
                          const GuestMemoryResult& result) {
    auto& failure = backing.last_instruction_failure;
    if (!backing.observing_instruction || failure.stage != SyntheticFailureStage::None) {
        return;
    }
    failure.address = address;
    failure.memory = result;
    failure.stage = stage;
    failure.access = access;
}

bool ReadTableEntry(void* context, u64 physical, void* destination, u32 length) {
    const auto* backing = static_cast<const SyntheticGuestBacking*>(context);
    if (backing == nullptr || backing->pages == nullptr ||
        destination == nullptr ||
        (physical % sizeof(u64)) != 0 || length != sizeof(u64)) {
        return false;
    }
    const u64 table_base = TableBaseForSlot(backing->slot);
    if (physical < table_base || physical - table_base >= kTableBytes) return false;
    const u64 offset = physical - table_base;
    const u64 table = offset / kNestedPageSize;
    const u64 index = (offset % kNestedPageSize) / sizeof(u64);
    memcpy(destination, &backing->pages->tables[table][index], length);
    return true;
}

bool ReadData(void* context, u64 physical, void* destination, u32 length) {
    auto* backing = static_cast<SyntheticGuestBacking*>(context);
    if (backing == nullptr) return false;
    if (backing->pages == nullptr || destination == nullptr ||
        !IsDataRange(physical, length)) {
        RecordOperandFailure(*backing, SyntheticFailureStage::PhysicalAccess,
                             NestedMemoryAccess::Read, physical, kBackingFailure);
        return false;
    }
    memcpy(destination, backing->pages->data + physical, length);
    return true;
}

bool WriteData(void* context, u64 physical, const void* source, u32 length) {
    auto* backing = static_cast<SyntheticGuestBacking*>(context);
    if (backing == nullptr) return false;
    if (backing->pages == nullptr || source == nullptr ||
        !IsDataRange(physical, length)) {
        RecordOperandFailure(*backing, SyntheticFailureStage::PhysicalAccess,
                             NestedMemoryAccess::Write, physical, kBackingFailure);
        return false;
    }
    memcpy(backing->pages->data + physical, source, length);
    return true;
}

bool TranslateOperand(void* context, u64 linear, u64* physical, u32 access) {
    if (context == nullptr || physical == nullptr) return false;
    GuestAccess guest_access = GuestAccess::Read;
    const auto memory_access = static_cast<NestedMemoryAccess>(access);
    switch (memory_access) {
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
    const auto result = WalkSyntheticGuestOperand(backing, linear, guest_access,
                                                  &translation);
    if (result.outcome != GuestMemoryOutcome::Success) {
        RecordOperandFailure(backing, SyntheticFailureStage::Translation,
                             memory_access, linear, result);
        return false;
    }
    *physical = translation.guest_physical;
    return true;
}

bool HasOperandBinding(const SyntheticGuestBacking& backing) {
    return backing.pages != nullptr && backing.slot < kSyntheticGuestSlots &&
           backing.operand_space.cr3 == TableBaseForSlot(backing.slot);
}

}  // namespace

bool InitializeSyntheticGuestBacking(SyntheticGuestBacking& backing,
                                     SyntheticGuestPages& pages,
                                     const HvSessionKey& owner, u32 slot, u32 revision) {
    if (backing.pages != nullptr || owner.client_id == 0 ||
        owner.generation == 0 || owner.reserved != 0 ||
        slot >= kSyntheticGuestSlots) return false;
    backing = {};
    memset(&pages, 0, sizeof(pages));
    const u64 table_base = TableBaseForSlot(slot);
    for (u32 level = 1; level < kSyntheticPagingLevels; ++level) {
        const u64 table_address = table_base + level * kNestedPageSize;
        pages.tables[level - 1U][0] = table_address | kPresentWritable;
    }
    for (u32 page = 0; page < kDataPages; ++page) {
        pages.tables[kSyntheticPagingLevels - 1U][page] =
            (static_cast<u64>(page) * kNestedPageSize) |
            kPresentWritable | kNoExecute;
    }
    // the laboratory IOCTL probe uses the existing operand and region layout
    memcpy(pages.data, &kVmxonRegion, sizeof(kVmxonRegion));
    memcpy(pages.data + sizeof(kVmxonRegion), &kVmcsRegion,
           sizeof(kVmcsRegion));
    memcpy(pages.data + kVmxonRegion, &revision, sizeof(revision));
    memcpy(pages.data + kVmcsRegion, &revision, sizeof(revision));
    backing.owner = owner;
    backing.slot = slot;
    // VMCS12 guest CR3 belongs to L2 and cannot select this operand space
    auto& space = backing.operand_space;
    space.cr0 = kCr0PagingWriteProtect;
    space.cr3 = table_base;
    space.cr4 = kCr4Pae;
    space.efer = kEferLongModeNx;
    space.max_physical_address_bits = 48U;
    space.policy = GuestAccessPolicy::SoftwareTransferWithoutAd;
    backing.pages = &pages;
    return true;
}

void ResetSyntheticGuestBacking(SyntheticGuestBacking& backing) {
    auto* pages = backing.pages;
    backing = {};
    if (pages != nullptr) memset(pages, 0, sizeof(*pages));
}

NestedMemory BindSyntheticGuestBacking(SyntheticGuestBacking& backing) {
    if (!HasOperandBinding(backing)) return {};
    return {&backing, TranslateOperand, ReadData, WriteData};
}

NestedResult DispatchSyntheticInstruction(SyntheticGuestBacking& backing,
                                          NestedVcpu& vcpu,
                                          const HvSessionKey& owner,
                                          const VmxInstruction& instruction,
                                          u64 request_id) {
    const auto binding = BindSyntheticGuestBacking(backing);
    const bool admission_mismatch =
        vcpu.admission.generation != owner.client_id ||
        (vcpu.admission.flags & kNestedAdmissionDecisionSynthetic) == 0;
    // blocked admissions still use the dispatcher's instruction validation order
    if (binding.context == nullptr || owner.reserved != 0 ||
        backing.owner.client_id != owner.client_id ||
        backing.owner.generation != owner.generation ||
        (admission_mismatch && IsNestedAdmissionActive(&vcpu)) ||
        vcpu.memory.context != binding.context ||
        vcpu.memory.translate != binding.translate ||
        vcpu.memory.read != binding.read || vcpu.memory.write != binding.write) {
        return {HvStatus::NestedUnavailable, NestedAction::VirtualUnsupported,
                0, 0, 0, 0, 0};
    }
    backing.last_instruction_failure = {};
    backing.last_instruction_failure.request_id = request_id;
    // keep the snapshot for KD without changing the legacy IOCTL result
    backing.observing_instruction = true;
    const auto result = DispatchNestedInstruction(&vcpu, &instruction);
    backing.observing_instruction = false;
    return result;
}

GuestMemoryResult WalkSyntheticGuestOperand(
    SyntheticGuestBacking& backing, u64 linear, GuestAccess access,
    GuestLinearTranslation* translation) {
    if (!HasOperandBinding(backing)) return BackingFailure(translation);
    const GuestPhysicalMemory tables = {&backing, ReadTableEntry, nullptr};
    const auto result = WalkGuestLinear(backing.operand_space, tables, linear, access,
                                        GuestOperandSegment::Data, translation);
    if (result.outcome == GuestMemoryOutcome::Success &&
        !IsDataRange(translation->guest_physical, 1U)) {
        return BackingFailure(translation);
    }
    return result;
}

}  // namespace knhv
