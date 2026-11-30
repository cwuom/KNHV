#include "test_support.h"
#include "knhv_native_source_paging.h"

#include <array>
#include <map>
#include <tuple>
#include <vector>

namespace knhv_tests {
namespace {
using namespace knhv;
using SourceStatus = NativeSourcePagingStatus;
using ReadKey = std::tuple<u32, u32, u64, u32>;
constexpr u64 kLinear = 0xFFFF800040201234ULL;
constexpr u64 kPat = 0x0007040600070406ULL;
constexpr NativeSourcePagingInput kInput{0x1000, 0x80010001, 0x20, 0xD00, kPat, 48, 510, true};
const std::array<ReadKey, 5> kReads{{
    {4, 0, 0x1000, 510}, {4, 0, 0x1000, 256}, {3, 256, 0x2000, 1},
    {2, 0x20001, 0x3000, 1}, {1, 0x4000201, 0x4000, 1}}};

struct SourceFixture {
    std::map<ReadKey, u64> memory;
    std::vector<ReadKey> reads;
    u32 identity_calls = 0, identity_failure = 0, read_failure = 0;
    SourceFixture() {
        constexpr std::array<u64, 5> values{0x1003, 0x2003, 0x3003, 0x4003, 0x9003};
        for (u32 i = 0; i < values.size(); ++i) memory[kReads[i]] = values[i];
    }
    bool Identity() { return ++identity_calls != identity_failure; }
    bool ReadEntry(u32 level, u32 path, u64 expected_frame, u32 index, u64& value) {
        const ReadKey key{level, path, expected_frame, index};
        reads.push_back(key);
        const auto found = memory.find(key);
        if (reads.size() == read_failure || found == memory.end()) { value = ~u64{0}; return false; }
        value = found->second;
        return true;
    }
};
bool Empty(const NativeSourceWalk& proof) {
    if (proof.count != 0 || proof.leaf_level != 0 || proof.self_entry != 0 ||
        proof.translation.physical != 0 || proof.translation.cache_index != 0 ||
        proof.translation.writable || proof.translation.executable || proof.translation.supervisor) return false;
    for (u32 i = 0; i < 4; ++i) if (proof.frames[i] != 0 || proof.entries[i] != 0) return false;
    return true;
}
NativeSourceWalk Poison() {
    NativeSourceWalk out;
    out.count = 4; out.leaf_level = 1; out.self_entry = ~u64{0};
    out.translation = {0x123, 7, true, true, true};
    for (u32 i = 0; i < 4; ++i) out.frames[i] = out.entries[i] = ~u64{0};
    return out;
}
void CheckFailure(TestState& state, SourceFixture& fixture, const NativeSourcePagingInput& input,
    u64 linear, SourceStatus expected, const char* label) {
    auto proof = Poison();
    Check(state, label, WalkNativeSourcePaging(fixture, input, linear, proof) == expected && Empty(proof));
}

void CheckTranslations(TestState& state) {
    SourceFixture fixture;
    NativeSourceWalk proof;
    Check(state, "source walk translates the expected four-level PFN chain",
        WalkNativeSourcePaging(fixture, kInput, kLinear, proof) == SourceStatus::Success &&
        proof.count == 4 && proof.leaf_level == 1 && proof.translation.physical == 0x9234 &&
        proof.translation.writable && proof.translation.executable && proof.translation.supervisor);
    Check(state, "the self reference is read first and every alias binds level path PFN and index",
        fixture.reads == std::vector<ReadKey>(kReads.begin(), kReads.end()) && proof.self_entry == 0x1003 &&
        proof.frames[0] == 0x1000 && proof.frames[1] == 0x2000 &&
        proof.frames[2] == 0x3000 && proof.frames[3] == 0x4000 && proof.entries[3] == 0x9003);
    for (const u32 level : {2U, 3U}) {
        SourceFixture large;
        large.memory[kReads[5 - level]] = level == 2 ? 0x200083 : 0x40000083;
        NativeSourceWalk leaf;
        Check(state, "large leaves stop at their level and preserve the correct byte offset",
            WalkNativeSourcePaging(large, kInput, kLinear, leaf) == SourceStatus::Success &&
            leaf.leaf_level == level && leaf.count == 5 - level && large.reads.size() == 6 - level &&
            leaf.translation.physical == (level == 2 ? 0x201234ULL : 0x40201234ULL));
    }
    auto cet = kInput; cet.cr4 |= 1ULL << 23;
    SourceFixture active;
    Check(state, "source CET does not substitute an access-policy rejection for a translation",
        WalkNativeSourcePaging(active, cet, kLinear, proof) == SourceStatus::Success);
    auto no_nx = kInput; no_nx.efer &= ~(1ULL << 11);
    SourceFixture executable;
    Check(state, "NXE disabled remains valid when all entries have NX clear",
        WalkNativeSourcePaging(executable, no_nx, kLinear, proof) == SourceStatus::Success && proof.translation.executable);
    SourceFixture zero_leaf; zero_leaf.memory[kReads[4]] = 3;
    Check(state, "a mapped physical leaf at PFN zero is distinct from an absent mapping",
        WalkNativeSourcePaging(zero_leaf, kInput, kLinear, proof) == SourceStatus::Success &&
        proof.translation.physical == 0x234);
    for (const u32 bits : {32U, 52U}) {
        auto input = kInput; input.physical_bits = bits;
        SourceFixture edge; edge.memory[kReads[4]] |= 1ULL << (bits - 1);
        Check(state, "the highest permitted PFN bit remains usable at both supported width limits",
            WalkNativeSourcePaging(edge, input, kLinear, proof) == SourceStatus::Success &&
            proof.translation.physical == ((1ULL << (bits - 1)) | 0x9234ULL));
    }
}

void CheckInputAndSelf(TestState& state) {
    for (u32 fault = 0; fault < 9; ++fault) {
        auto input = kInput; u64 linear = kLinear;
        if (fault == 0) input.root = 0;
        if (fault == 1) input.root++;
        if (fault == 2) input.root |= 1ULL << input.physical_bits;
        if (fault == 3) input.physical_bits = 31;
        if (fault == 4) input.physical_bits = 53;
        if (fault == 5) input.self_slot = 255;
        if (fault == 6) input.self_slot = 512;
        if (fault == 7) linear = 0x0000800000000000ULL;
        if (fault == 8) input.pat = (input.pat & ~0xFFULL) | 2;
        SourceFixture fixture;
        CheckFailure(state, fixture, input, linear, SourceStatus::InvalidInput,
            "bad root geometry canonicality and reserved PAT encodings fail without a proof");
        Check(state, "invalid input does not invoke the alias backend", fixture.reads.empty());
    }
    for (u32 fault = 0; fault < 6; ++fault) {
        auto input = kInput;
        if (fault == 0) input.cr0 &= ~(1ULL << 31);
        if (fault == 1) input.cr0 &= ~1ULL;
        if (fault == 2) input.cr4 &= ~(1ULL << 5);
        if (fault == 3) input.cr4 |= 1ULL << 12;
        if (fault == 4) input.efer &= ~(1ULL << 10);
        if (fault == 5) input.cr0 |= 1ULL << 30;
        SourceFixture fixture;
        CheckFailure(state, fixture, input, kLinear, SourceStatus::Unsupported,
            "unsupported native paging modes cannot produce a source proof");
    }
    for (const u64 entry : {0x2003ULL, 0x1001ULL, 0x1007ULL, 0x1083ULL, 0x1000000001003ULL}) {
        SourceFixture fixture; fixture.memory[kReads[0]] = entry;
        CheckFailure(state, fixture, kInput, kLinear, SourceStatus::Unsupported,
            "the self slot must identify a writable supervisor WB root-table reference");
    }
    SourceFixture absent; absent.memory[kReads[0]] = 0;
    CheckFailure(state, absent, kInput, kLinear, SourceStatus::Unmapped, "a missing source self mapping is not authenticated");
    SourceFixture wrong_slot; auto input = kInput; input.self_slot = 509;
    CheckFailure(state, wrong_slot, input, kLinear, SourceStatus::BackendFailure, "a wrong recursive slot cannot alias a valid root");
    SourceFixture self_nx; self_nx.memory[kReads[0]] |= kNativePagingNx;
    input = kInput; input.efer &= ~(1ULL << 11);
    CheckFailure(state, self_nx, input, kLinear, SourceStatus::Unsupported, "the recursive entry cannot set NX when NXE is disabled");
}

void CheckEntries(TestState& state) {
    for (u32 read = 1; read < kReads.size(); ++read) {
        SourceFixture absent; absent.memory[kReads[read]] = 0;
        CheckFailure(state, absent, kInput, kLinear, SourceStatus::Unmapped, "a missing entry at any paging level rejects the entire proof");
        SourceFixture width; width.memory[kReads[read]] |= 1ULL << 48;
        CheckFailure(state, width, kInput, kLinear, SourceStatus::Unsupported, "reserved PFN width bits reject at every paging level");
        SourceFixture nx; nx.memory[kReads[read]] |= kNativePagingNx;
        auto input = kInput; input.efer &= ~(1ULL << 11);
        CheckFailure(state, nx, input, kLinear, SourceStatus::Unsupported, "NX is reserved at every level when NXE is disabled");
    }
    for (u32 read = 1; read < 4; ++read) {
        SourceFixture changed; changed.memory[kReads[read]] += 0x10000;
        CheckFailure(state, changed, kInput, kLinear, SourceStatus::BackendFailure,
            "a changed parent PFN cannot reuse the cached alias of its old child");
    }
    SourceFixture pml4_ps; pml4_ps.memory[kReads[1]] |= 0x80;
    CheckFailure(state, pml4_ps, kInput, kLinear, SourceStatus::Unsupported, "PML4 PS is reserved");
    for (const u32 level : {2U, 3U}) {
        SourceFixture reserved; reserved.memory[kReads[5 - level]] = (level == 2 ? 0x200083ULL : 0x40000083ULL) | 0x2000;
        CheckFailure(state, reserved, kInput, kLinear, SourceStatus::Unsupported, "misaligned large-page PFNs cannot be treated as leaves");
    }
    SourceFixture unsupported; unsupported.memory[kReads[2]] = 0x40000083;
    auto input = kInput; input.supports_1gb = false;
    CheckFailure(state, unsupported, input, kLinear, SourceStatus::Unsupported, "1GB PS requires architectural support");
}

void CheckCacheAndRights(TestState& state) {
    for (u32 read = 0; read < 4; ++read) for (const u64 bit : {8ULL, 16ULL}) {
        SourceFixture fixture; fixture.memory[kReads[read]] |= bit;
        CheckFailure(state, fixture, kInput, kLinear, SourceStatus::Cache, "recursive and nonleaf tables require the supported WB attributes");
    }
    auto uncached = kInput; uncached.pat &= ~0xFFULL;
    SourceFixture fixture;
    CheckFailure(state, fixture, uncached, kLinear, SourceStatus::Cache, "PAT slot zero must describe WB paging tables");
    for (const u32 level : {1U, 2U, 3U}) {
        for (u32 index = 0; index < 8; ++index) {
            SourceFixture leaf;
            const u64 base = level == 1 ? 0x9003ULL : level == 2 ? 0x200083ULL : 0x40000083ULL;
            leaf.memory[kReads[5 - level]] = base | ((index & 3U) << 3) |
                (static_cast<u64>((index >> 2) & 1U) << (level == 1 ? 7 : 12));
            NativeSourceWalk proof;
            Check(state, "leaf PAT PWT PCD select the same cache index for 4KB 2MB and 1GB pages",
                WalkNativeSourcePaging(leaf, kInput, kLinear, proof) == SourceStatus::Success && proof.translation.cache_index == index);
        }
    }
    for (u32 read = 1; read < 5; ++read) {
        SourceFixture rights;
        for (u32 i = 1; i < 5; ++i) rights.memory[kReads[i]] |= 4;
        rights.memory[kReads[read]] &= ~6ULL;
        rights.memory[kReads[read]] |= kNativePagingNx;
        NativeSourceWalk proof;
        Check(state, "effective RW US and NX incorporate every ancestor instead of only the leaf",
            WalkNativeSourcePaging(rights, kInput, kLinear, proof) == SourceStatus::Success &&
            !proof.translation.writable && !proof.translation.executable && proof.translation.supervisor);
    }
    SourceFixture user;
    for (u32 i = 1; i < 5; ++i) user.memory[kReads[i]] |= 4;
    NativeSourceWalk proof;
    Check(state, "a fully user-accessible path is reported without imposing the consumer's supervisor policy",
        WalkNativeSourcePaging(user, kInput, kLinear, proof) == SourceStatus::Success && !proof.translation.supervisor);
}

void CheckIdentityAndComparison(TestState& state) {
    for (u32 point = 1; point <= 10; ++point) {
        SourceFixture fixture; fixture.identity_failure = point;
        CheckFailure(state, fixture, kInput, kLinear, SourceStatus::Identity, "identity changes around every alias read prevent publication");
    }
    for (u32 read = 1; read <= 5; ++read) {
        SourceFixture fixture; fixture.read_failure = read;
        CheckFailure(state, fixture, kInput, kLinear, SourceStatus::BackendFailure, "alias read failures never leak partial translation or PFNs");
    }
    SourceFixture lost; lost.identity_failure = 2; lost.read_failure = 1;
    CheckFailure(state, lost, kInput, kLinear, SourceStatus::Identity, "identity loss takes priority over a concurrent backend failure");
    SourceFixture fixture;
    NativeSourceWalk proof;
    Check(state, "a successful source proof is suitable for repeated-walk comparison",
        WalkNativeSourcePaging(fixture, kInput, kLinear, proof) == SourceStatus::Success && SameNativeSourceWalk(proof, proof));
    auto accessed = proof;
    accessed.self_entry ^= 0x60;
    for (u32 i = 0; i < accessed.count; ++i) accessed.entries[i] ^= 0x60;
    Check(state, "hardware A/D updates do not imply a remapped source", SameNativeSourceWalk(proof, accessed));
    for (u32 field = 0; field < 9; ++field) {
        auto changed = proof;
        if (field == 0) changed.frames[1] ^= 0x1000;
        if (field == 1) changed.entries[1] ^= 0x1000;
        if (field == 2) changed.entries[2] ^= 2;
        if (field == 3) changed.entries[2] ^= kNativePagingNx;
        if (field == 4) changed.self_entry ^= 0x1000;
        if (field == 5) changed.translation.physical++;
        if (field == 6) changed.translation.writable = !changed.translation.writable;
        if (field == 7) changed.translation.cache_index++;
        if (field == 8) changed.count = 5;
        Check(state, "PFNs permissions cache attributes and invalid geometry are not hidden by A/D normalization",
            !SameNativeSourceWalk(proof, changed));
    }
    Check(state, "two empty walks never constitute a valid stable source proof", !SameNativeSourceWalk({}, {}));
}
}
void RunNativeSourcePagingContract(TestState& state) {
    CheckTranslations(state);
    CheckInputAndSelf(state);
    CheckEntries(state);
    CheckCacheAndRights(state);
    CheckIdentityAndComparison(state);
}
}  // namespace knhv_tests
