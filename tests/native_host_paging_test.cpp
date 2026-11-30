#include "test_support.h"
#include "knhv_native_host_paging.h"

#include <array>
#include <map>

namespace knhv_tests {
namespace {

using namespace knhv;
using Table = std::array<u64, kNativePagingEntries>;
constexpr u32 kSelf = 510;
constexpr u32 kKernel = 256;
constexpr NativePagingInput kInput{0x1000, 48, kSelf, true, true};

struct PagingFixture {
    std::map<u64, Table> source;
    std::map<u64, Table> target;
    u32 allocations = 0;
    u32 capacity = 16;
    bool budget = true;
    bool readable = true;
    u32 unreadable_level = 0;
    u32 unreadable_index = 0;
    bool reserve_scratch = false;
    u64 target_base = 0x10000;

    PagingFixture() {
        source[0x1000][kSelf] = 0x1003;
        source[0x1000][kKernel] = 0x2003;
        source[0x1000][1] = 0x2007;
        source[0x2000][0] = 0x3003;
        source[0x2000][1] = 0x40000083;
        source[0x3000][0] = 0x4003;
        source[0x3000][1] = 0x200083;
        source[0x4000][0] = 0x800163;
    }

    bool WithinBudget() const { return budget; }
    bool AllocateTable(u64& frame, u64*& entries) {
        if (allocations == capacity ||
            (reserve_scratch && !NativeHostCloneTableAvailable(allocations, capacity))) return false;
        frame = target_base + static_cast<u64>(allocations++) * 0x1000;
        auto& table = target[frame];
        table.fill(0);
        entries = table.data();
        return true;
    }
    bool ReadSourceEntry(u32 level, u32 path, u32 index, u64& value) const {
        if (!readable || (level == unreadable_level && index == unreadable_index)) return false;
        u64 frame = kInput.source_root;
        for (u32 current = 4; current > level; --current) {
            const u32 slot = (path >> ((current - level - 1U) * 9U)) & 0x1FFU;
            const auto found = source.find(frame);
            if (found == source.end()) return false;
            frame = found->second[slot] & kNativePagingAddressMask;
        }
        const auto found = source.find(frame);
        if (found == source.end() || index >= kNativePagingEntries) return false;
        value = found->second[index];
        return true;
    }
    bool ReadTargetEntry(u64 frame, u32 index, u64& value) const {
        const auto found = target.find(frame);
        if (found == target.end() || index >= kNativePagingEntries) return false;
        value = found->second[index];
        return true;
    }
};

bool FailureAt(const NativePagingResult& result, u32 level, u32 path, u32 index, u64 entry) {
    return result.failure_level == level && result.failure_path == path &&
        result.failure_index == index && result.failure_entry == entry;
}

void CheckClone(TestState& state) {
    PagingFixture fixture;
    const auto before = fixture.source;
    const auto result = CloneNativeHostPaging(fixture, kInput);
    Check(state, "native host paging deeply owns kernel tables without changing Windows tables",
          result.status == NativePagingStatus::Success && result.root != kInput.source_root &&
              result.root != 0 && result.tables == 4 && fixture.source == before &&
              fixture.target[result.root][1] == 0 &&
              (fixture.target[result.root][kSelf] & kNativePagingAddressMask) == result.root &&
              result.leaves_4k == 1 && result.leaves_2m == 1 && result.leaves_1g == 1 &&
              FailureAt(result, 0, 0, 0, 0));
    NativeHostTranslation translated;
    const bool translated_small = WalkNativeHostPaging(fixture, result.root, 48, 0xFFFF800000000123ULL, translated);
    Check(state, "owned host paging preserves the data frame and effective supervisor permissions",
          translated_small && translated.physical == 0x800123 && translated.writable && translated.executable &&
              translated.supervisor);
    const bool large = WalkNativeHostPaging(fixture, result.root, 48, 0xFFFF800040000321ULL, translated);
    Check(state, "owned host paging preserves 1GB leaves without treating them as tables",
          large && translated.physical == 0x40000321);
}

void CheckFailures(TestState& state) {
    PagingFixture exhausted;
    exhausted.capacity = 2;
    const auto partial = CloneNativeHostPaging(exhausted, kInput);
    Check(state, "an incomplete clone never publishes a candidate root",
          partial.status == NativePagingStatus::CapacityExceeded && partial.root == 0);
    PagingFixture timed_out;
    timed_out.budget = false;
    const auto deadline = CloneNativeHostPaging(timed_out, kInput);
    Check(state, "host paging clone obeys its preallocated execution budget",
          deadline.status == NativePagingStatus::Deadline && deadline.root == 0);
    PagingFixture invalid;
    invalid.source[0x2000][1] |= 1ULL << 20;
    const auto rejected = CloneNativeHostPaging(invalid, kInput);
    Check(state, "reserved large-page address bits reject the whole host clone",
          rejected.status == NativePagingStatus::InvalidSource && rejected.root == 0);
    Check(state, "a rejected host entry reports its source coordinates and raw bits",
          FailureAt(rejected, 3, kKernel, 1, invalid.source[0x2000][1]));
    PagingFixture unreadable;
    unreadable.readable = false;
    const auto missing = CloneNativeHostPaging(unreadable, kInput);
    Check(state, "unreadable source tables cannot become an owned host root",
          missing.status == NativePagingStatus::SourceReadFailed && missing.root == 0);
    Check(state, "an unreadable recursive root reports the failed self slot",
          FailureAt(missing, 4, 0, kSelf, 0));
    Check(state, "host table exhaustion reports the parent entry that needed storage",
          FailureAt(partial, 3, kKernel, 0, exhausted.source[0x2000][0]));
    PagingFixture deep_failure;
    deep_failure.unreadable_level = 1;
    const auto deep = CloneNativeHostPaging(deep_failure, kInput);
    Check(state, "host source read errors preserve the deepest failure through recursive callers",
          deep.status == NativePagingStatus::SourceReadFailed && deep.root == 0 &&
              FailureAt(deep, 1, kKernel << 18U, 0, 0));
    Check(state, "host clone deadline reports the root allocation without publishing it",
          FailureAt(deadline, 4, 0, kSelf, timed_out.source[0x1000][kSelf]));
}

void CheckRecursiveAlias(TestState& state) {
    u64 root_va = 0;
    u64 pt_va = 0;
    const bool root = NativeRecursiveTableVa(kSelf, 4, 0, root_va);
    const bool leaf = NativeRecursiveTableVa(kSelf, 1, kKernel << 18U, pt_va);
    Check(state, "recursive source aliases select the root and requested paging level",
          root && leaf && ((root_va >> 39) & 0x1FFU) == kSelf &&
              ((root_va >> 12) & 0x1FFU) == kSelf &&
              ((pt_va >> 39) & 0x1FFU) == kSelf && ((pt_va >> 30) & 0x1FFU) == kKernel &&
              (root_va >> 48) == 0xFFFF && (pt_va >> 48) == 0xFFFF &&
              !NativeRecursiveTableVa(kSelf, 2, 1U << 18, pt_va));
}

void CheckTableCache(TestState& state) {
    PagingFixture fixture;
    fixture.source[0x1000][kSelf] |= 0x18;
    fixture.source[0x1000][kKernel] |= 0x18;
    fixture.source[0x4000][0] |= 0x98;
    const auto cloned = CloneNativeHostPaging(fixture, kInput);
    NativeHostTranslation translated;
    const bool walked = WalkNativeHostPaging(fixture, cloned.root, 48, 0xFFFF800000000000ULL, translated);
    Check(state, "owned WB table frames do not inherit source table cache encodings",
          cloned.status == NativePagingStatus::Success &&
              (fixture.target[cloned.root][kSelf] & 0x18U) == 0 &&
              (fixture.target[cloned.root][kKernel] & 0x18U) == 0);
    Check(state, "host clone preserves the raw data leaf PAT encoding",
          walked && translated.physical == 0x800000 && translated.cache_index == 7);
}

void CheckCapacityGrowth(TestState& state) {
    Check(state, "only host table exhaustion permits a bounded capacity increase",
          NextNativeHostTableCapacity(8192, NativePagingStatus::CapacityExceeded) == 16384 &&
              NextNativeHostTableCapacity(16384, NativePagingStatus::CapacityExceeded) == 32768 &&
              NextNativeHostTableCapacity(32768, NativePagingStatus::CapacityExceeded) == 65536 &&
              NextNativeHostTableCapacity(65536, NativePagingStatus::CapacityExceeded) == 0);
    bool rejects_other_failures = true;
    for (const auto status : {NativePagingStatus::Success, NativePagingStatus::InvalidInput,
             NativePagingStatus::SourceReadFailed, NativePagingStatus::InvalidSource, NativePagingStatus::Deadline})
        rejects_other_failures &= NextNativeHostTableCapacity(8192, status) == 0;
    Check(state, "host capacity growth cannot retry invalid paging or a freeze deadline",
          rejects_other_failures && NextNativeHostTableCapacity(0, NativePagingStatus::CapacityExceeded) == 0 &&
              NextNativeHostTableCapacity(8193, NativePagingStatus::CapacityExceeded) == 0 &&
              NextNativeHostTableCapacity(~0U, NativePagingStatus::CapacityExceeded) == 0);
    PagingFixture tight;
    tight.capacity = 6;
    tight.reserve_scratch = true;
    const auto rejected = CloneNativeHostPaging(tight, kInput);
    Check(state, "host clone reserves all three scratch tables before publishing a root",
          rejected.status == NativePagingStatus::CapacityExceeded && rejected.root == 0 && tight.allocations == 3);
    PagingFixture exact;
    exact.capacity = 7;
    exact.reserve_scratch = true;
    const auto accepted = CloneNativeHostPaging(exact, kInput);
    Check(state, "an exact clone plus scratch allocation fits without unnecessary growth",
          accepted.status == NativePagingStatus::Success && exact.capacity - exact.allocations == 3 &&
              !NativeHostCloneTableAvailable(0, 3) && !NativeHostCloneTableAvailable(~0U, 7) &&
              !NativeHostCloneTableAvailable(0, 0) && !NativeHostCloneTableAvailable(0, 65537));

    PagingFixture large;
    large.source.clear();
    large.source[0x1000][kSelf] = 0x1003;
    large.source[0x1000][kKernel] = 0x2003;
    large.target_base = 0x100000000ULL;
    u64 frame = 0x1000000;
    u32 leaves = 0;
    for (u32 pdpt = 0; leaves < 8200; ++pdpt) {
        const u64 pd = frame;
        frame += 0x1000;
        large.source[0x2000][pdpt] = pd | 3;
        for (u32 index = 0; index < 512 && leaves < 8200; ++index, ++leaves) {
            large.source[pd][index] = frame | 3;
            large.source[frame][0] = 0x800163;
            frame += 0x1000;
        }
    }
    const auto before = large.source;
    large.capacity = 8192;
    large.reserve_scratch = true;
    const auto exhausted = CloneNativeHostPaging(large, kInput);
    const u32 grown = NextNativeHostTableCapacity(large.capacity, exhausted.status);
    bool recovered = false;
    if (grown != 0) {
        large.target.clear();
        large.allocations = 0;
        large.capacity = grown;
        const auto complete = CloneNativeHostPaging(large, kInput);
        NativeHostTranslation translated{};
        recovered = complete.status == NativePagingStatus::Success && complete.tables > 8192 &&
            complete.leaves_4k == 8200 && large.capacity - large.allocations >= 3 &&
            WalkNativeHostPaging(large, complete.root, 48, 0xFFFF800000000123ULL, translated) &&
            translated.physical == 0x800123 && large.source == before;
    }
    Check(state, "a kernel tree exceeding 8192 tables recovers with fresh bounded backing",
          exhausted.status == NativePagingStatus::CapacityExceeded && exhausted.root == 0 && recovered);
}

}  // namespace

void RunNativeHostPagingContract(TestState& state) {
    CheckClone(state);
    CheckFailures(state);
    CheckRecursiveAlias(state);
    CheckTableCache(state);
    CheckCapacityGrowth(state);
}

}  // namespace knhv_tests
