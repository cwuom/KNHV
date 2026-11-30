#include "test_support.h"
#include "knhv_native_return_validation.h"

#include <array>
#include <cstring>
#include <map>

namespace knhv_tests {
namespace {
using namespace knhv;
using Status = NativeReturnValidationStatus;
using Table = std::array<u64, 512>;
constexpr u64 kBase = 0xFFFF800000000000ULL;
constexpr u64 kPreflight = kBase + 0x10000, kUnload = kBase + 0x10100, kFarReturn = kBase + 0x10200;
constexpr u64 kNearReturn = kBase + 0x123450;
template <class T>
auto Bytes(const T& value) {
    std::array<u8, sizeof(T)> bytes{};
    std::memcpy(bytes.data(), &value, sizeof(T));
    return bytes;
}

struct Fixture {
    std::map<u64, Table> tables;
    std::map<u64, u64> words;
    NativeReturnProof proof{};
    NativeReturnProofBinding binding{kBase + 0x1000, kBase + 0x40000, 0x9000, 7, 8, 9, 2};
    NativeReturnProofSnapshot before{}, current{};
    NativeReturnMappingInput input{};
    NativeReturnMappingPlan captured{};
    u64 expected_unload = kUnload, expected_far = kFarReturn;
    u32 reads = 0, physical_reads = 0, identities = 0;
    u32 fail_read = 0, fail_physical = 0, fail_identity = 0, cancel_physical = 0;
    bool started = false;

    explicit Fixture(bool shadow = true) {
        input.paging = {{0x80010033, 0x1000, 0x20, 0xD01, 0x0007040600070406ULL, true},
            {0x80010033, 0x5000, 0x20, 0xD01, 0x0007040600070406ULL, true}, 48};
        input.entry_rsp = kBase + 0x2008; input.live_ssp = kBase + 0x6008;
        input.shadow_stack = shadow;
        if (shadow) { input.paging.guest.cr4 |= 1ULL << 23; input.paging.guest.s_cet = 1; }
        tables[0x1000][256] = 0x2003; tables[0x2000][0] = 0x3003; tables[0x3000][0] = 0x4003;
        tables[0x5000][256] = 0x6003; tables[0x6000][0] = 0x7003; tables[0x7000][0] = 0x8003;
        for (u32 page = 0; page < 512; ++page)
            tables[0x4000][page] = tables[0x8000][page] = 0x1000003ULL + page * 0x1000ULL;
        for (const u32 page : {5U, 6U}) {
            tables[0x8000][page] = 0x2000041ULL + page * 0x1000ULL;
            tables[0x4000][page] = 0;
        }
        words[0x1002008] = words[0x2006008] = kNearReturn;
        before.rip = kPreflight; before.rsp = input.entry_rsp; before.ssp = input.live_ssp;
        before.cr0 = input.paging.guest.cr0; before.cr3 = input.paging.guest.cr3; before.cr4 = input.paging.guest.cr4;
        before.efer = input.paging.guest.efer; before.pat = input.paging.guest.pat; before.s_cet = input.paging.guest.s_cet;
        before.cs = 0x10; before.ss = 0x18; before.rflags = 2; before.exit_count = 40; before.shadow_stack = shadow;
        started = PrepareNativeReturnProof(proof, binding, before, kPreflight) &&
            CheckNativeReturnMappings(*this, input, captured) == NativeReturnMappingStatus::Success;
        current = before; current.rip = kUnload; current.rsp = before.rsp - 0x200;
        current.ssp = before.ssp - (shadow ? 24U : 0U); current.rflags = 6; current.exit_count = 41;
        const u64 normal[] = {kFarReturn, 0x10, 6, current.rsp + 0x10, 0x18};
        for (u32 i = 0; i < 5; ++i) words[0x1001E08 + i * 8] = normal[i];
        if (shadow) {
            words[0x2005FF0] = before.ssp; words[0x2005FF8] = kFarReturn; words[0x2006000] = 0x10;
        }
        reads = physical_reads = identities = 0;
    }
    bool Identity() { return ++identities != fail_identity; }
    bool ReadTable(bool owned, u64 frame, u32 index, u64& value) {
        if (++reads == fail_read || index >= 512 || (owned && frame >= 0x5000)) return false;
        const auto found = tables.find(frame);
        if (found == tables.end()) return false;
        value = found->second[index]; return true;
    }
    bool ReadPhysical(u64 physical, u64& value) {
        if (++physical_reads == fail_physical) return false;
        if (physical_reads == cancel_physical) ObserveNativeReturnProof(proof, 41, 0, kBase + 0x30000, kUnload);
        const auto found = words.find(physical);
        if (found == words.end()) return false;
        value = found->second; return true;
    }
    Status Run() { return ValidateNativeReturnFrame(*this, proof, binding, current, input, captured, expected_unload, expected_far); }
    void CheckResult(TestState& state, Status expected, const char* name) {
        const auto old_proof = Bytes(proof);
        const auto old_binding = Bytes(binding);
        const auto old_current = Bytes(current);
        const auto old_input = Bytes(input);
        const auto old_plan = Bytes(captured);
        const auto old_tables = tables; const auto old_words = words;
        const auto actual = Run();
        Check(state, name, started && actual == expected && Bytes(proof) == old_proof && Bytes(binding) == old_binding &&
            Bytes(current) == old_current && Bytes(input) == old_input && Bytes(captured) == old_plan &&
            tables == old_tables && words == old_words, std::to_string(static_cast<u32>(actual)));
    }
};

void CheckWholePipeline(TestState& state) {
    for (const bool shadow : {false, true}) {
        Fixture f{shadow};
        f.CheckResult(state, Status::Ready, "actual proof mapping and five-slot frame form one read-only native return pipeline");
        Check(state, "the complete pipeline reads the real ordinary frame and optional three-word shadow frame",
            f.started && f.physical_reads == (shadow ? 12U : 7U));
        ObserveNativeReturnProof(f.proof, 41, 0, kBase + 0x30000, kUnload);
        f.current.exit_count = 42;
        f.CheckResult(state, Status::Defer, "cancelled proof defers only after the complete fresh frame and mapping checks");
    }
    Fixture tracker;
    tracker.current.s_cet |= 0x400; tracker.input.paging.guest.s_cet = tracker.current.s_cet;
    tracker.CheckResult(state, Status::Ready, "actual ENDBR tracker changes preserve stable CET controls without reusing an old input");
    Fixture ad;
    ad.tables[0x8000][1] |= 0x60; ad.tables[0x4000][1] |= 0x60;
    ad.tables[0x6000][0] |= 0x20; ad.tables[0x8000][5] |= 0x20;
    ad.CheckResult(state, Status::Ready, "ordinary A/D and shadow accessed updates preserve a valid captured proof");
    Fixture replay;
    const bool consumed = ConsumeNativeReturnProof(replay.proof, replay.binding, replay.current, kUnload);
    replay.CheckResult(state, Status::Invalid, "an actually consumed proof cannot authorize a second physical frame validation");
    Check(state, "replay regression really consumed a production proof", consumed);
}

void CheckFrameWords(TestState& state) {
    const u64 addresses[] = {0x1001E08, 0x1001E10, 0x1001E18, 0x1001E20, 0x1001E28,
        0x2005FF0, 0x2005FF8, 0x2006000};
    for (const auto address : addresses) {
        Fixture f; f.words[address] ^= 8;
        f.CheckResult(state, Status::Invalid, "every real ordinary or shadow far-frame word must match its precise role");
        ObserveNativeReturnProof(f.proof, 41, 0, kBase + 0x30000, kUnload);
        f.current.exit_count = 42;
        f.CheckResult(state, Status::Invalid, "cancelled proof cannot defer an unsafe physical far frame");
    }
    Fixture old_ssp;
    old_ssp.words[0x2005FF0] = old_ssp.current.ssp;
    old_ssp.CheckResult(state, Status::Invalid, "the shadow token stores original S rather than subtracting the far frame twice");
}

void CheckInputAndAuthority(TestState& state) {
    for (u32 fault = 0; fault < 25; ++fault) {
        Fixture f;
        if (fault == 0) f.input.entry_rsp += 0x1000;
        if (fault == 1) f.input.live_ssp += 8;
        if (fault == 2) f.input.linear_bits = 57;
        if (fault == 3) f.input.shadow_stack = false;
        if (fault == 4) f.input.paging.guest.cr0 ^= 8;
        if (fault == 5) f.input.paging.guest.cr3 |= 1;
        if (fault == 6) f.input.paging.guest.cr4 ^= 0x80;
        if (fault == 7) f.input.paging.guest.efer ^= 1;
        if (fault == 8) f.input.paging.guest.pat ^= 0x10000;
        if (fault == 9) f.input.paging.guest.s_cet ^= 0x400;
        if (fault == 10) f.current.exit_count = 40;
        if (fault == 11) f.current.exit_count = 42;
        if (fault == 12) ++f.binding.epoch;
        if (fault == 13) ++f.binding.cpu;
        if (fault == 14) ++f.binding.attempt;
        if (fault == 15) ++f.binding.sequence;
        if (fault == 16) f.binding.frame += 64;
        if (fault == 17) f.current.entry_failure = true;
        if (fault == 18) f.current.reason |= 1U << 31;
        if (fault == 19) f.current.instruction_length = 2;
        if (fault == 20) f.expected_unload += 3;
        if (fault == 21) f.expected_far += 8;
        if (fault == 22) f.current.rsp += 0x10;
        if (fault == 23) f.current.ssp -= 24;
        if (fault == 24) f.current.s_cet ^= 8;
        f.CheckResult(state, Status::Invalid, "input snapshots owner epoch counters and exact source remain bound through final validation");
    }
}

void CheckCapturedShape(TestState& state) {
    for (u32 fault = 0; fault < 24; ++fault) {
        Fixture f;
        if (fault == 0) f.captured.page_count = 5;
        if (fault == 1) f.captured.page_count = ~u32{0};
        if (fault == 2) f.captured.proofs[0].host.count = 5;
        if (fault == 3) f.captured.proofs[0].guest.count = ~u32{0};
        if (fault == 4) f.captured.proofs[3].host.count = ~u32{0};
        if (fault == 5) f.captured.call.stack_base += 8;
        if (fault == 6) f.captured.call.return_rsp += 8;
        if (fault == 7) f.captured.call.iret_frame += 8;
        if (fault == 8) f.captured.call.spill += 8;
        if (fault == 9) f.captured.call.used_end += 8;
        if (fault == 10) f.captured.call.caller_return += 8;
        if (fault == 11) f.captured.call.mapping_end += 8;
        if (fault == 12) f.captured.pages[0] += 0x1000;
        if (fault == 13) f.captured.proofs[0].linear += 0x1000;
        if (fault == 14) f.captured.proofs[0].shadow = true;
        if (fault == 15) f.captured.proofs[0].host.translation.physical ^= 0x1000;
        if (fault == 16) f.captured.proofs[0].guest.translation.cache_index ^= 4;
        if (fault == 17) f.captured.proofs[0].guest.translation.executable = false;
        if (fault == 18) f.captured.proofs[0].guest.frames[3] ^= 0x1000;
        if (fault == 19) f.captured.proofs[0].guest.entries[3] ^= 0x1000;
        if (fault == 20) f.captured.proofs[0].guest.leaf_level = 2;
        if (fault == 21) f.captured.near_return ^= 8;
        if (fault == 22) f.captured.shadow_return ^= 8;
        if (fault == 23) f.captured.proofs[2].guest.entries[3] &= ~0x40ULL;
        f.CheckResult(state, Status::Invalid, "corrupt counts layout paths flags or captured shadow D bits cannot be indexed or trusted");
    }
    Fixture path;
    path.tables[0xA000] = path.tables[0x8000]; path.tables[0x7000][0] = 0xA003;
    path.CheckResult(state, Status::Invalid, "a changed intermediate path is rejected even with identical final physical mappings");
    Fixture dirty; dirty.tables[0x8000][5] &= ~0x40ULL;
    dirty.CheckResult(state, Status::Invalid, "a shadow leaf losing D1 invalidates the complete return pipeline");
    Fixture changed;
    changed.tables[0x4000][1] += 0x1000; changed.tables[0x8000][1] += 0x1000;
    changed.CheckResult(state, Status::Invalid, "matching new root and guest aliases cannot replace the frozen captured physical page");
}

void CheckFailures(TestState& state) {
    Fixture baseline;
    const bool ready = baseline.Run() == Status::Ready;
    Check(state, "failure injection starts from the real complete physical pipeline", baseline.started && ready);
    for (u32 call = 1; call <= baseline.reads; ++call) {
        Fixture f; f.fail_read = call;
        f.CheckResult(state, Status::Invalid, "every fresh mapping read failure leaves proof plan and all memory unchanged");
    }
    for (u32 call = 1; call <= baseline.physical_reads; ++call) {
        Fixture f; f.fail_physical = call;
        f.CheckResult(state, Status::Invalid, "every near-return ordinary-slot and shadow-slot backend failure rejects without writes");
    }
    for (u32 call = 1; call <= baseline.identities; ++call) {
        Fixture f; f.fail_identity = call;
        f.CheckResult(state, Status::Invalid, "every fresh and added physical-word ownership boundary refuses a lost identity");
    }
    Fixture during;
    during.cancel_physical = 12;
    Check(state, "a proof cancelled during the final physical read cannot be returned as Ready", during.started &&
        during.Run() == Status::Defer && during.proof.phase == NativeReturnProofPhase::Cancelled);
}
}  // namespace
void RunNativeReturnValidationContract(TestState& state) {
    CheckWholePipeline(state); CheckFrameWords(state); CheckInputAndAuthority(state); CheckCapturedShape(state); CheckFailures(state);
}
}  // namespace knhv_tests
