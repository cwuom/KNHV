#include "knhv_native_guest_memory.h"

namespace knhv {
namespace {

constexpr u64 kAddressMask = 0x000FFFFFFFFFF000ULL;
constexpr u64 kPresent = 1;
constexpr u64 kWritable = 2;
constexpr u64 kUser = 4;
constexpr u64 kAccessed = 0x20;
constexpr u64 kDirty = 0x40;
constexpr u64 kLarge = 0x80;
constexpr u64 kNx = 1ULL << 63;
constexpr u64 kWp = 1ULL << 16;
constexpr u64 kPcide = 1ULL << 17;
constexpr u64 kSmap = 1ULL << 21;
constexpr u64 kAc = 1ULL << 18;
constexpr u32 kRetries = 8;
constexpr u32 kMaxOperandBytes = 16;

struct GuestPage {
    NativePhysicalSpan span{};
    u64 leaf_address = 0;
    u64 leaf_entry = 0;
    u32 leaf_cache = 0;
};

struct OperandPlan {
    GuestPage pages[2]{};
    NativePhysicalSpan spans[2]{};
    u32 count = 0;
};

NativeGuestResult Result(NativeGuestOutcome outcome) {
    NativeGuestResult result{}; result.outcome = outcome; return result;
}

NativeGuestResult BackendFailure(NativeMemoryStatus status) {
    auto result = Result(status == NativeMemoryStatus::Reentrant ? NativeGuestOutcome::Retry :
        status == NativeMemoryStatus::UnsupportedCache ? NativeGuestOutcome::Unsupported : NativeGuestOutcome::HostFailure);
    result.backend = status;
    return result;
}

NativeGuestResult AddressFault(u64 linear, GuestOperandSegment segment) {
    auto result = Result(NativeGuestOutcome::Fault);
    result.fault = {segment == GuestOperandSegment::Stack ? 12U : 13U, 0, linear, true, false};
    return result;
}

NativeGuestResult PageFault(u64 linear, bool writing, bool present, bool reserved = false) {
    auto result = Result(NativeGuestOutcome::Fault);
    result.fault = {14, (present ? 1U : 0U) | (writing ? 2U : 0U) | (reserved ? 8U : 0U), linear, true, true};
    return result;
}

bool Canonical(u64 address) {
    return (address >> 48) == (((address >> 47) & 1U) != 0 ? 0xFFFFU : 0U);
}

u32 CacheType(const NativeGuestSnapshot& snapshot, u64 entry, bool leaf = false, bool large = false) {
    u32 index = static_cast<u32>((entry >> 3) & 3U);
    if (leaf) index |= static_cast<u32>(((entry >> (large ? 12 : 7)) & 1U) << 2);
    return static_cast<u32>((snapshot.pat >> (index * 8U)) & 0xFFU);
}

NativeGuestResult Validate(const NativeGuestSnapshot& snapshot, const NativeGuestIo& io,
                           bool writing, GuestOperandSegment segment) {
    const auto& space = snapshot.space;
    if (io.read == nullptr || io.check == nullptr || io.compare_exchange == nullptr ||
        (writing && io.write == nullptr) || space.max_physical_address_bits < 32 ||
        space.max_physical_address_bits > 52 ||
        (segment != GuestOperandSegment::Data && segment != GuestOperandSegment::Stack)) return {};
    constexpr u64 unsupported_cr4 = (1ULL << 12) | (1ULL << 22) |
        (1ULL << 24) | (1ULL << 27) | (1ULL << 28);
    const bool cet_invalid = (space.cr4 & (1ULL << 23)) != 0 &&
        (!snapshot.supports_cet || (space.cr0 & kWp) == 0);
    if (cet_invalid || space.cpl != 0 || (space.cr0 & 0x80000001ULL) != 0x80000001ULL ||
        (space.cr0 & ((1ULL << 29) | (1ULL << 30))) != 0 || (space.cr4 & (1ULL << 5)) == 0 ||
        (space.cr4 & unsupported_cr4) != 0 || (space.efer & 0x500U) != 0x500U ||
        (space.cr3 & ((1ULL << 61) | (1ULL << 62))) != 0) return Result(NativeGuestOutcome::Unsupported);
    const u64 mask = (1ULL << space.max_physical_address_bits) - 1;
    if ((space.cr3 & ~(mask | 0xFFFULL)) != 0) return {};
    for (u32 index = 0; index < 8; ++index) {
        const u32 type = static_cast<u32>((snapshot.pat >> (index * 8U)) & 0xFFU);
        if (type > 7 || type == 2 || type == 3) return {};
    }
    return Result(NativeGuestOutcome::Success);
}

bool Reserved(const NativeGuestSnapshot& snapshot, u64 entry, u32 level) {
    const auto& space = snapshot.space;
    const u64 physical_mask = (1ULL << space.max_physical_address_bits) - 1;
    if ((entry & kAddressMask & ~physical_mask) != 0 ||
        ((space.efer & (1ULL << 11)) == 0 && (entry & kNx) != 0)) return true;
    if ((entry & kLarge) == 0 || level == 1) return false;
    if (level == 4 || (level == 3 && !space.supports_1gb_pages)) return true;
    const u32 shift = 12 + (level - 1) * 9;
    return (entry & (((1ULL << shift) - 1) & ~0x1FFFULL)) != 0;
}

NativeGuestResult SetAccessed(const NativeGuestIo& io, const NativePhysicalSpan& span, u64& entry) {
    if ((entry & kAccessed) != 0) return Result(NativeGuestOutcome::Success);
    u64 observed = 0;
    const auto changed = io.compare_exchange(io.context, span, entry, entry | kAccessed, &observed);
    if (changed.status != NativeMemoryStatus::Success) return BackendFailure(changed.status);
    if (changed.transferred != sizeof(u64)) return {};
    if (observed == entry) { entry |= kAccessed; return Result(NativeGuestOutcome::Success); }
    if (((observed ^ entry) & ~(kAccessed | kDirty)) != 0 || (observed & kAccessed) == 0) {
        return Result(NativeGuestOutcome::Retry);
    }
    entry = observed;
    return Result(NativeGuestOutcome::Success);
}

NativeGuestResult Walk(const NativeGuestSnapshot& snapshot, const NativeGuestIo& io,
                       u64 linear, bool writing, GuestPage& page) {
    const auto& space = snapshot.space;
    u64 table = space.cr3 & kAddressMask;
    u32 cache = CacheType(snapshot, (space.cr4 & kPcide) != 0 ? 0 : space.cr3);
    bool writable = true, user = true;
    for (u32 level = 4; level != 0; --level) {
        const u32 shift = 12 + (level - 1) * 9;
        const NativePhysicalSpan span{table + ((linear >> shift) & 0x1FFU) * sizeof(u64), sizeof(u64), cache};
        u64 entry = 0;
        const auto read = io.read(io.context, &span, 1, &entry, sizeof(entry));
        if (read.status != NativeMemoryStatus::Success) return BackendFailure(read.status);
        if (read.transferred != sizeof(entry)) return {};
        if ((entry & kPresent) == 0) return PageFault(linear, writing, false);
        if (Reserved(snapshot, entry, level)) return PageFault(linear, writing, true, true);
        auto result = SetAccessed(io, span, entry);
        if (result.outcome != NativeGuestOutcome::Success) return result;
        writable = writable && (entry & kWritable) != 0;
        user = user && (entry & kUser) != 0;
        if (level == 1 || (entry & kLarge) != 0) {
            if ((writing && !writable && (space.cr0 & kWp) != 0) ||
                (user && (space.cr4 & kSmap) != 0 && (space.rflags & kAc) == 0)) return PageFault(linear, writing, true);
            const u64 mask = (1ULL << shift) - 1;
            page.span = {(entry & kAddressMask & ~mask) | (linear & mask), 0,
                CacheType(snapshot, entry, true, level != 1)};
            page.leaf_address = span.address;
            page.leaf_cache = cache;
            page.leaf_entry = entry;
            return Result(NativeGuestOutcome::Success);
        }
        table = entry & kAddressMask;
        cache = CacheType(snapshot, entry);
    }
    return {};
}

NativeGuestResult Plan(const NativeGuestSnapshot& snapshot, const NativeGuestIo& io,
                       u64 linear, u32 length, bool writing, OperandPlan& plan) {
    u32 completed = 0;
    while (completed < length && plan.count < 2) {
        auto& page = plan.pages[plan.count];
        const auto result = Walk(snapshot, io, linear + completed, writing, page);
        if (result.outcome != NativeGuestOutcome::Success) return result;
        const u32 available = 0x1000 - static_cast<u32>((linear + completed) & 0xFFFU);
        page.span.length = length - completed < available ? length - completed : available;
        plan.spans[plan.count++] = page.span;
        completed += page.span.length;
    }
    if (completed != length) return {};
    const auto access = writing ? NativeMemoryAccess::Write : NativeMemoryAccess::Read;
    const auto status = io.check(io.context, plan.spans, plan.count, access);
    return status == NativeMemoryStatus::Success ? Result(NativeGuestOutcome::Success) : BackendFailure(status);
}

NativeGuestResult CommitDirty(const NativeGuestSnapshot& snapshot, const NativeGuestIo& io, OperandPlan& plan) {
    // a later race may leave D set; undoing it could erase another CPU's valid write
    for (u32 index = 0; index < plan.count; ++index) {
        const auto& page = plan.pages[index];
        if ((page.leaf_entry & kDirty) != 0 || (snapshot.supports_cet && (page.leaf_entry & kWritable) == 0)) continue;
        const NativePhysicalSpan span{page.leaf_address, sizeof(u64), page.leaf_cache};
        u64 observed = 0;
        const auto changed = io.compare_exchange(io.context, span, page.leaf_entry, page.leaf_entry | kDirty, &observed);
        if (changed.status != NativeMemoryStatus::Success) return BackendFailure(changed.status);
        if (changed.transferred != sizeof(u64)) return {};
        if (observed != page.leaf_entry &&
            (((observed ^ page.leaf_entry) & ~(kAccessed | kDirty)) != 0 || (observed & kDirty) == 0)) {
            return Result(NativeGuestOutcome::Retry);
        }
    }
    return Result(NativeGuestOutcome::Success);
}

NativeGuestResult Transfer(const NativeGuestSnapshot& snapshot, const NativeGuestIo& io, u64 linear,
                           void* output, const void* input, u32 length, GuestOperandSegment segment) {
    const bool writing = input != nullptr;
    auto result = Validate(snapshot, io, writing, segment);
    if (result.outcome != NativeGuestOutcome::Success) return result;
    if (length == 0 || length > kMaxOperandBytes || (!writing && output == nullptr)) return {};
    if (!Canonical(linear)) return AddressFault(linear, segment);
    if (linear > ~u64{0} - (length - 1) || !Canonical(linear + length - 1)) return AddressFault(linear, segment);
    u8 staging[kMaxOperandBytes]{};
    if (writing) native_memory_detail::CopyBytes(staging, input, length);
    for (u32 attempt = 0; attempt < kRetries; ++attempt) {
        OperandPlan plan{};
        result = Plan(snapshot, io, linear, length, writing, plan);
        if (result.outcome == NativeGuestOutcome::Retry) {
            if (!ShouldRetryNativeGuest(result)) return result;
            continue;
        }
        if (result.outcome != NativeGuestOutcome::Success) return result;
        if (writing) {
            result = CommitDirty(snapshot, io, plan);
            if (result.outcome == NativeGuestOutcome::Retry) {
                if (!ShouldRetryNativeGuest(result)) return result;
                continue;
            }
            if (result.outcome != NativeGuestOutcome::Success) return result;
        }
        const auto copied = writing ? io.write(io.context, plan.spans, plan.count, staging, length) :
            io.read(io.context, plan.spans, plan.count, staging, length);
        if (copied.status != NativeMemoryStatus::Success) return BackendFailure(copied.status);
        if (copied.transferred != length) return {};
        if (!writing) native_memory_detail::CopyBytes(output, staging, length);
        result.transferred = length;
        return result;
    }
    return Result(NativeGuestOutcome::Retry);
}

}  // namespace

NativeGuestResult ReadNativeGuestMemory(const NativeGuestSnapshot& snapshot, const NativeGuestIo& io,
    u64 linear, void* destination, u32 length, GuestOperandSegment segment) {
    return Transfer(snapshot, io, linear, destination, nullptr, length, segment);
}

NativeGuestResult WriteNativeGuestMemory(const NativeGuestSnapshot& snapshot, const NativeGuestIo& io,
    u64 linear, const void* source, u32 length, GuestOperandSegment segment) {
    if (source == nullptr) return {};
    return Transfer(snapshot, io, linear, nullptr, source, length, segment);
}

}  // namespace knhv
