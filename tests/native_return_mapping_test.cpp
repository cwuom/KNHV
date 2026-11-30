#include "test_support.h"
#include "knhv_native_return_mapping.h"

#include <array>
#include <map>

namespace knhv_tests {
namespace {
using namespace knhv;
using Status = NativeReturnMappingStatus;
using Table = std::array<u64, 512>;
constexpr u64 kBase = 0xFFFF800000000000ULL, kReturn = kBase + 0x123450;
constexpr u64 kCet = 1ULL << 23;

struct Fixture {
    std::map<u64, Table> tables;
    std::map<u64, u64> words;
    NativeReturnMappingInput input{};
    u32 reads = 0, physical_reads = 0, identities = 0;
    u32 fail_read = 0, fail_physical = 0, fail_identity = 0, mutate_read = 0, mutate_word = 0;
    bool change_ad = false;
    Fixture(bool shadow = true) {
        input.paging = {{0x80010033, 0x1000, 0x20, 0xD01, 0x0007040600070406ULL, true},
            {0x80010033, 0x5000, 0x20, 0xD01, 0x0007040600070406ULL, true}, 48};
        input.entry_rsp = kBase + 0x2008; input.live_ssp = kBase + 0x6008;
        input.shadow_stack = shadow;
        if (shadow) { input.paging.guest.cr4 |= kCet; input.paging.guest.s_cet = 1; }
        tables[0x1000][256] = 0x2003; tables[0x2000][0] = 0x3003; tables[0x3000][0] = 0x4003;
        tables[0x5000][256] = 0x6003; tables[0x6000][0] = 0x7003; tables[0x7000][0] = 0x8003;
        for (u32 page = 0; page < 512; ++page)
            tables[0x4000][page] = tables[0x8000][page] = 0x1000003ULL + page * 0x1000ULL;
        for (const u32 page : {5U, 6U}) {
            tables[0x8000][page] = 0x2000041ULL + page * 0x1000ULL;
            tables[0x4000][page] = 0;
        }
        words[0x1002008] = words[0x2006008] = kReturn;
    }
    bool Identity() { return ++identities != fail_identity; }
    bool ReadTable(bool owned, u64 frame, u32 index, u64& value) {
        if (++reads == fail_read || index >= 512 || (owned && frame >= 0x5000)) return false;
        if (reads == mutate_read) tables[0x8000][1] ^= change_ad ? 0x60ULL : 0x1000ULL;
        const auto found = tables.find(frame);
        if (found == tables.end()) return false;
        value = found->second[index];
        return true;
    }
    bool ReadPhysical(u64 physical, u64& value) {
        if (++physical_reads == fail_physical) return false;
        if (physical_reads == mutate_word) words[0x1002008] ^= 0x10ULL;
        const auto found = words.find(physical);
        if (found == words.end()) return false;
        value = found->second;
        return true;
    }
    Status Run(NativeReturnMappingPlan& output) { return CheckNativeReturnMappings(*this, input, output); }
};

NativeReturnMappingPlan Sentinel() {
    NativeReturnMappingPlan output{};
    output.call = {1, 2, 3, 4, 5, 6, 7}; output.page_count = 3;
    output.near_return = 0x123; output.shadow_return = 0x456;
    for (u32 i = 0; i < 4; ++i) {
        output.pages[i] = 0x8000 + i * 0x1000;
        output.proofs[i].linear = output.pages[i]; output.proofs[i].shadow = i == 3;
        output.proofs[i].host.count = output.proofs[i].guest.count = 1;
        output.proofs[i].host.entries[0] = output.proofs[i].guest.entries[0] = 0x1003;
    }
    return output;
}
bool Same(const NativeReturnMappingPlan& a, const NativeReturnMappingPlan& b) {
    if (a.call.stack_base != b.call.stack_base || a.call.iret_frame != b.call.iret_frame ||
        a.call.spill != b.call.spill || a.call.used_end != b.call.used_end ||
        a.call.caller_return != b.call.caller_return || a.call.mapping_end != b.call.mapping_end ||
        a.call.return_rsp != b.call.return_rsp || a.page_count != b.page_count ||
        a.near_return != b.near_return || a.shadow_return != b.shadow_return) return false;
    for (u32 i = 0; i < 4; ++i) {
        if (a.pages[i] != b.pages[i] || a.proofs[i].linear != b.proofs[i].linear ||
            a.proofs[i].shadow != b.proofs[i].shadow) return false;
        for (const bool host : {true, false}) {
            const auto& left = host ? a.proofs[i].host : a.proofs[i].guest;
            const auto& right = host ? b.proofs[i].host : b.proofs[i].guest;
            if (left.count != right.count || left.leaf_level != right.leaf_level ||
                !native_handoff_mapping_detail::Same(left.translation, right.translation)) return false;
            for (u32 j = 0; j < 4; ++j)
                if (left.frames[j] != right.frames[j] || left.entries[j] != right.entries[j]) return false;
        }
    }
    return true;
}
void Reject(TestState& state, Fixture& fixture, Status expected, const char* name) {
    auto output = Sentinel(); const auto before = output; const auto tables = fixture.tables; const auto words = fixture.words;
    const auto actual = fixture.Run(output);
    Check(state, name, actual == expected && Same(output, before) && fixture.tables == tables && fixture.words == words,
        std::to_string(static_cast<u32>(actual)));
}

void CheckPlans(TestState& state) {
    Fixture f;
    const auto tables = f.tables; const auto words = f.words;
    NativeReturnMappingPlan output = Sentinel();
    const bool success = f.Run(output) == Status::Success;
    Check(state, "preflight derives B and P from original E and proves four exact flush pages", success &&
        output.call.stack_base == kBase + 0x1E08 && output.call.return_rsp == kBase + 0x1E18 &&
        output.call.caller_return == kBase + 0x2008 && output.call.mapping_end == kBase + 0x2010 &&
        output.page_count == 4 && output.pages[0] == kBase + 0x1000 && output.pages[1] == kBase + 0x2000 &&
        output.pages[2] == kBase + 0x5000 && output.pages[3] == kBase + 0x6000 &&
        output.near_return == kReturn && output.shadow_return == kReturn);
    Check(state, "proofs retain actual guest paths and ordinary owned-root aliases without any PTE or return writes", success &&
        output.proofs[0].host.count == 4 && output.proofs[0].guest.count == 4 &&
        output.proofs[0].guest.entries[3] == 0x1001003 && output.proofs[0].guest.leaf_level == 1 &&
        output.proofs[0].guest.translation.physical == 0x1001000 && !output.proofs[0].shadow &&
        output.proofs[2].host.count == 0 && output.proofs[2].guest.entries[3] == 0x2005041 &&
        output.proofs[2].shadow && !output.proofs[2].guest.translation.writable &&
        f.tables == tables && f.words == words);
    Fixture ordinary{false}; ordinary.input.live_ssp = 3;
    output = Sentinel();
    Check(state, "inactive shadow mode proves only ordinary pages and never reads a latent SSP", ordinary.Run(output) == Status::Success &&
        output.page_count == 2 && output.shadow_return == 0 && ordinary.physical_reads == 2);
    Fixture one{false}; one.input.entry_rsp = kBase + 0x2808; one.words[0x1002808] = kReturn;
    Check(state, "one ordinary page is flushed once despite distinct range endpoints", one.Run(output) == Status::Success &&
        output.page_count == 1 && output.pages[0] == kBase + 0x2000);
    Fixture compact; compact.input.live_ssp = kBase + 0x6800; compact.words[0x2006800] = kReturn;
    Check(state, "a shadow range contained in one page uses a three-page plan", compact.Run(output) == Status::Success &&
        output.page_count == 3 && output.pages[2] == kBase + 0x6000);
    Fixture cpu57; cpu57.input.linear_bits = 57;
    Check(state, "a 57-bit CPU with four-level paging uses the supported 48-bit stack region", cpu57.Run(output) == Status::Success);
    Fixture pcid; pcid.input.paging.guest.cr4 |= 1U << 17; pcid.input.paging.guest.cr3 |= 0xFFF;
    Check(state, "guest PCID bits do not become table cache selectors", pcid.Run(output) == Status::Success);
    Fixture nx; nx.tables[0x8000][5] |= kNativePagingNx;
    Check(state, "NX shadow data pages remain legal for shadow accesses", nx.Run(output) == Status::Success);
    Fixture effective; effective.tables[0x8000][5] |= 4; effective.tables[0x8000][6] |= 4;
    Check(state, "supervisor permission is effective over ancestors rather than leaf-only", effective.Run(output) == Status::Success);
}

void CheckInvalidInput(TestState& state) {
    for (u32 fault = 0; fault < 17; ++fault) {
        Fixture f;
        if (fault == 0) f.input.entry_rsp = 0x1008;
        if (fault == 1) f.input.entry_rsp &= ~0xFULL;
        if (fault == 2) f.input.entry_rsp = 8;
        if (fault == 3) f.input.entry_rsp = ~u64{0} - 7;
        if (fault == 4) f.input.linear_bits = 49;
        if (fault == 5) f.input.live_ssp |= 4;
        if (fault == 6) f.input.live_ssp = 16;
        if (fault == 7) f.input.live_ssp = ~u64{0} - 7;
        if (fault == 8) f.input.paging.physical_bits = 31;
        if (fault == 9) f.input.paging.physical_bits = 53;
        if (fault == 10) f.input.shadow_stack = false;
        if (fault == 11) f.input.paging.guest.s_cet = 0;
        if (fault == 12) f.input.paging.guest.cr4 &= ~kCet;
        if (fault == 13) f.input.entry_rsp = 0xFFFF000000001008ULL;
        if (fault == 14) f.input.live_ssp = 0xFFFF000000006008ULL;
        if (fault == 15) f.words[0x1002008] = 0;
        if (fault == 16) f.words[0x1002008] = 0x800000000000ULL;
        Reject(state, f, Status::InvalidInput, "invalid frame selector widths alignment or shadow mode cannot publish a partial plan");
        if (fault < 15) Check(state, "structurally invalid preflight fails before physical reads", f.reads == 0 && f.physical_reads == 0);
    }
    for (u32 fault = 0; fault < 9; ++fault) {
        Fixture f;
        if (fault == 0) f.input.paging.guest.cr4 |= 1ULL << 12;
        if (fault == 1) f.input.paging.host.cr4 |= 1ULL << 12;
        if (fault == 2) f.input.paging.host.cr4 |= kCet, f.input.paging.host.s_cet = 1;
        if (fault == 3) f.input.paging.guest.cr4 |= 1ULL << 24;
        if (fault == 4) f.input.paging.guest.cr3 |= 0x18;
        if (fault == 5) f.input.paging.guest.cr0 &= ~(1ULL << 16);
        if (fault == 6) f.input.paging.guest.pat ^= 1ULL << 32;
        if (fault == 7) f.input.paging.guest.efer &= ~(1ULL << 11);
        if (fault == 8) { f.input.linear_bits = 57; f.input.entry_rsp = 0xFF00000000002008ULL; }
        Reject(state, f, Status::Unsupported, "unimplemented paging protection cache and canonicality modes are not treated as five-level support");
        Check(state, "unsupported mode rejection performs no table or payload IO", f.reads == 0 && f.physical_reads == 0);
    }
}

void CheckPermissions(TestState& state) {
    for (u32 fault = 0; fault < 11; ++fault) {
        Fixture f;
        if (fault == 0) f.tables[0x8000][1] = 0;
        if (fault == 1) f.tables[0x8000][1] &= ~2ULL;
        if (fault == 2) f.tables[0x4000][1] &= ~2ULL;
        if (fault == 3) for (const auto table : {0x5000ULL, 0x6000ULL, 0x7000ULL, 0x8000ULL})
            for (auto& entry : f.tables[table]) entry |= 4;
        if (fault == 4) f.tables[0x8000][5] |= 2;
        if (fault == 5) f.tables[0x8000][5] &= ~0x40ULL;
        if (fault == 6) f.tables[0x7000][0] &= ~2ULL;
        if (fault == 7) f.tables[0x8000][6] = 0;
        if (fault == 8) f.tables[0x8000][1] += 0x1000;
        if (fault == 9) f.words[0x2006008] ^= 0x10;
        if (fault == 10) { f.input.live_ssp = kBase + 0x2008; }
        const auto expected = fault == 0 || fault == 7 ? Status::Unmapped :
            fault == 8 || fault == 9 ? Status::PhysicalMismatch : Status::Permission;
        Reject(state, f, expected, "ordinary and shadow permissions missing pages aliases and return words fail closed");
    }
    Fixture alias;
    alias.tables[0x8000][5] = 0x1001041;
    Reject(state, alias, Status::PhysicalMismatch, "a shadow page cannot alias an ordinary writable physical frame");
    Fixture cache; cache.tables[0x8000][5] |= 8;
    Reject(state, cache, Status::Cache, "shadow leaf cache selection must resolve to WB");
    Fixture parent_cache; parent_cache.tables[0x6000][0] |= 8;
    Reject(state, parent_cache, Status::Cache, "nonleaf table cache controls retain the shared walker policy");
    Fixture reserved; reserved.tables[0x8000][5] |= 1ULL << 48;
    Reject(state, reserved, Status::Unsupported, "out-of-range physical address bits cannot be silently truncated");
}

void CheckLargeAndEdges(TestState& state) {
    NativeReturnMappingPlan output{};
    Fixture large;
    large.tables[0x3000][0] = large.tables[0x7000][0] = 0x1000083;
    large.tables[0x7000][1] = 0x20010C1;
    large.input.live_ssp = kBase + 0x206008;
    Check(state, "large ordinary and shadow leaves retain PAT bit12 while exposing actual leaf depth",
        large.Run(output) == Status::Success && output.proofs[0].host.count == 3 &&
        output.proofs[0].guest.leaf_level == 2 && output.proofs[2].guest.leaf_level == 2 &&
        output.proofs[2].guest.translation.physical == 0x2005000 && output.proofs[2].guest.translation.cache_index == 4);
    Fixture giga;
    giga.tables[0x2000][0] = giga.tables[0x6000][0] = 0x40000083;
    giga.tables[0x6000][1] = 0x800000C1;
    giga.input.live_ssp = kBase + 0x40006008;
    giga.words[0x40002008] = giga.words[0x80006008] = kReturn;
    Check(state, "one-gigabyte leaves use captured support and retain physical page offsets", giga.Run(output) == Status::Success &&
        output.proofs[0].guest.count == 2 && output.proofs[0].guest.leaf_level == 3 &&
        output.proofs[2].guest.translation.physical == 0x80005000);
    giga.input.paging.guest.supports_1gb = false;
    Reject(state, giga, Status::Unsupported, "one-gigabyte leaf support cannot be invented by a walker default");
    Fixture reserved;
    reserved.tables[0x7000][0] = 0x20020C1;
    Reject(state, reserved, Status::Unsupported, "large leaf reserved address bits retain the existing shared validation");
    Fixture top;
    top.tables[0x5000][256] |= 0x80;
    Reject(state, top, Status::Unsupported, "a PML4 entry cannot be misclassified as a large page");
    const u64 pointers[] = {kBase + 0x5FF8, kBase + 0x6000, kBase + 0x6018};
    const u32 counts[] = {3, 4, 3};
    for (u32 i = 0; i < 3; ++i) {
        Fixture edge;
        edge.input.live_ssp = pointers[i];
        edge.words[0x2000000 + (pointers[i] - kBase)] = kReturn;
        Check(state, "shadow range endpoints include exactly S minus24 through S plus8", edge.Run(output) == Status::Success &&
            output.page_count == counts[i]);
    }
    Fixture boundary{false};
    boundary.input.entry_rsp = kBase + 0x1FF8; boundary.words[0x1001FF8] = kReturn;
    Check(state, "an ordinary range ending exactly at a page boundary does not flush its next page",
        boundary.Run(output) == Status::Success && output.page_count == 1 && output.pages[0] == kBase + 0x1000);
}

void CheckFailures(TestState& state) {
    Fixture baseline;
    NativeReturnMappingPlan output{};
    const bool ready = baseline.Run(output) == Status::Success;
    Check(state, "failure injection starts from a complete real four-page proof", ready && baseline.reads != 0 && baseline.identities != 0);
    for (u32 call = 1; call <= baseline.reads; ++call) {
        Fixture f; f.fail_read = call;
        Reject(state, f, Status::BackendFailure, "every owned and guest table backend failure leaves output and memory unchanged");
    }
    for (u32 call = 1; call <= baseline.physical_reads; ++call) {
        Fixture f; f.fail_physical = call;
        Reject(state, f, Status::BackendFailure, "every physical near or shadow word failure leaves output and memory unchanged");
    }
    for (u32 call = 1; call <= baseline.identities; ++call) {
        Fixture f; f.fail_identity = call;
        Reject(state, f, Status::Identity, "every ownership boundary including final publication rejects a lost frozen identity");
    }
    Fixture remap; remap.mutate_read = 9;
    output = Sentinel(); const auto before = output;
    Check(state, "a changed ordinary mapping between observations cannot publish a plan", remap.Run(output) == Status::Changed && Same(output, before));
    Fixture ad; ad.mutate_read = 9; ad.change_ad = true;
    Check(state, "ordinary hardware A/D changes do not invalidate stable mapping permissions", ad.Run(output) == Status::Success);
    Fixture changed_word; changed_word.mutate_word = 3;
    output = Sentinel();
    Check(state, "changing a near return after comparison invalidates the snapshot", changed_word.Run(output) == Status::Changed && Same(output, before));
}
}  // namespace

void RunNativeReturnMappingContract(TestState& state) {
    CheckPlans(state); CheckInvalidInput(state); CheckPermissions(state); CheckLargeAndEdges(state); CheckFailures(state);
}
}  // namespace knhv_tests
