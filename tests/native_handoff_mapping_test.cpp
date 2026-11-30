#include "test_support.h"
#include "knhv_native_handoff_mapping.h"
#include "knhv_native_call.h"
#include <array>
#include <map>

extern "C" knhv::u64 HvTestNativeCallUnwind();
extern "C" const knhv::u8 HvTestNativeCallUnwindBody[], HvTestNativeCallUnwindContinuation[];
extern "C" const knhv::u8 HvTestNativeCallUnwindEpilog[], HvTestNativeCallUnwindReturn[];
extern "C" const knhv::u8 HvTestNativeCallUnwindFarReturn[];

namespace knhv_tests {
namespace {
using namespace knhv;
using Status = NativeHandoffMappingStatus;
using Table = std::array<u64, 512>;
constexpr u64 kBase = 0xFFFF800000000000ULL;
struct Fixture {
    std::map<u64, Table> tables;
    NativeHandoffMappingInput input{{0x80010033, 0x1000, 0x20, 0xD01, 0x0007040600070406ULL, true},
        {0x80010033, 0x5000, 0x20, 0xD01, 0x0007040600070406ULL, true}, 48};
    u32 reads = 0, identities = 0, fail_read = 0, fail_identity = 0, mutate_at = 0;
    bool mutate_ad = false;
    Fixture() {
        tables[0x1000][256] = 0x2003; tables[0x2000][0] = 0x3003; tables[0x3000][0] = 0x4003;
        tables[0x5000][256] = 0x6003; tables[0x6000][0] = 0x7003; tables[0x7000][0] = 0x8003;
        for (u32 page = 0; page < 512; ++page) tables[0x4000][page] = tables[0x8000][page] = 0x1000003ULL + page * 0x1000ULL;
    }
    bool Identity() { return ++identities != fail_identity; }
    bool ReadTable(bool owned, u64 frame, u32 index, u64& value) {
        if (++reads == fail_read || index >= 512 || (owned && frame >= 0x5000)) return false;
        if (reads == mutate_at) tables[0x8000][0] ^= mutate_ad ? 0x60ULL : 0x1000ULL;
        const auto found = tables.find(frame);
        if (found == tables.end()) return false;
        value = found->second[index]; return true;
    }
    NativeHandoffMappingResult Run(u64 linear = kBase, u64 length = 1, u32 flags = kNativeHandoffWrite) {
        const NativeHandoffRange range{linear, length, flags};
        return CheckNativeHandoffMappings(*this, input, &range, 1);
    }
};

void CheckRanges(TestState& test) {
    Fixture t;
    const auto before = t.tables;
    const auto result = t.Run(kBase + 0xFF0, 0x1020);
    Check(test, "handoff verifies every crossed page under both CR3s without changing table A/D or resource contents",
        result.status == Status::Success && result.checked_pages == 3 && t.reads == 48 && t.tables == before);
    Fixture middle;
    middle.tables[0x8000][1] = 0;
    const auto missing = middle.Run(kBase + 0xFF0, 0x1020);
    Check(test, "a missing middle page is rejected even when both ends of the transition range are mapped",
        missing.status == Status::Unmapped && missing.checked_pages == 1 && missing.linear == kBase + 0x1000);
    Fixture alias;
    alias.tables[0x8000][0] += 0x1000;
    Check(test, "a present writable target alias to a different frame cannot authorize direct spill writes",
        alias.Run().status == Status::PhysicalMismatch);
    Fixture bounded;
    const auto limit = bounded.Run(kBase, (kNativeHandoffMaxPages + 1ULL) * 0x1000);
    Check(test, "handoff page walks have a finite total budget and preserve the checked prefix on exhaustion",
        limit.status == Status::InvalidInput && limit.checked_pages == kNativeHandoffMaxPages);
    for (u32 variant = 0; variant < 7; ++variant) {
        Fixture invalid;
        NativeHandoffRange range{kBase, 1, kNativeHandoffWrite};
        if (variant == 0) range.length = 0;
        if (variant == 1) range.linear = 0x1000;
        if (variant == 2) range.linear = 0xFFFF000000001000ULL;
        if (variant == 3) { range.linear = ~0ULL - 7; range.length = 16; }
        if (variant == 4) range.flags = 4;
        const auto rejected = CheckNativeHandoffMappings(invalid, invalid.input, variant == 5 ? nullptr : &range,
            variant == 6 ? 0U : 1U);
        Check(test, "empty invalid overflowing and non-kernel handoff ranges fail before table IO",
            rejected.status == Status::InvalidInput && invalid.reads == 0, std::to_string(variant));
    }
    Fixture many;
    std::array<NativeHandoffRange, kNativeHandoffMaxRanges + 1> ranges{};
    Check(test, "oversized range lists are rejected before dereferencing any element",
        CheckNativeHandoffMappings(many, many.input, ranges.data(), static_cast<u32>(ranges.size())).status == Status::InvalidInput && many.reads == 0);
}

void CheckPermissionsAndCache(TestState& test) {
    Fixture pat_transition;
    pat_transition.tables[0x4000][0] |= 0x80;
    pat_transition.input.guest.pat &= ~(0xFFULL << 32);
    Check(test, "restoring guest PAT while still on the owned CR3 cannot change a live root alias from WB to UC",
        pat_transition.Run().status == Status::Unsupported);
    for (u32 variant = 0; variant < 7; ++variant) {
        Fixture t;
        if (variant == 0) t.tables[0x4000][0] &= ~2ULL;
        if (variant == 1) t.tables[0x6000][0] &= ~2ULL;
        if (variant == 2) t.tables[0x8000][0] |= kNativePagingNx;
        if (variant == 3) t.tables[0x2000][0] |= kNativePagingNx;
        if (variant == 4) for (const u64 frame : {0x1000ULL, 0x2000ULL, 0x3000ULL, 0x4000ULL})
            t.tables[frame][frame == 0x1000 ? 256 : 0] |= 4;
        if (variant == 5) for (const u64 frame : {0x5000ULL, 0x6000ULL, 0x7000ULL, 0x8000ULL})
            t.tables[frame][frame == 0x5000 ? 256 : 0] |= 4;
        if (variant == 6) t.tables[0x5000][256] &= ~2ULL;
        const u32 flags = variant == 2 || variant == 3 ? kNativeHandoffExecute : kNativeHandoffWrite;
        Check(test, "effective permissions across all levels constrain both sides of the transition",
            t.Run(kBase, 1, flags).status == Status::Permission, std::to_string(variant));
    }
    Fixture mixed;
    mixed.tables[0x8000][0] |= 4;
    Check(test, "a supervisor parent retains an effective supervisor mapping despite a user leaf",
        mixed.Run().status == Status::Success);
    Fixture readonly;
    readonly.tables[0x8000][0] &= ~2ULL;
    Check(test, "descriptor reads do not spuriously require writable mappings", readonly.Run(kBase, 1, 0).status == Status::Success);
    for (u32 variant = 0; variant < 3; ++variant) {
        Fixture cache;
        if (variant == 0) cache.tables[0x8000][0] |= 8;
        if (variant == 1) cache.tables[0x3000][0] |= 0x10;
        if (variant == 2) cache.tables[0x6000][0] |= 8;
        Check(test, "non-WB leaves and unsupported page-table cache selections never authorize a transition",
            cache.Run().status == Status::Cache, std::to_string(variant));
    }
    Fixture duplicate_wb;
    duplicate_wb.input.guest.pat = (duplicate_wb.input.guest.pat & ~0xFF00ULL) | 0x600ULL;
    duplicate_wb.input.host.pat = duplicate_wb.input.guest.pat;
    duplicate_wb.tables[0x8000][0] |= 8;
    Check(test, "different PAT indices are accepted when both describe the same WB physical memory type",
        duplicate_wb.Run().status == Status::Success);
}

void CheckModesAndLeaves(TestState& test) {
    Fixture inactive_cet;
    inactive_cet.input.guest.cr4 |= 1ULL << 23;
    Check(test, "inactive guest S_CET does not make an ordinary writable native stack unmappable",
        inactive_cet.Run().status == Status::Success);
    for (u32 variant = 0; variant < 18; ++variant) {
        Fixture t;
        auto& space = t.input.guest;
        if (variant == 0) space.cr0 &= ~1ULL;
        if (variant == 1) space.cr0 &= ~(1ULL << 31);
        if (variant == 2) space.cr0 |= 1ULL << 29;
        if (variant == 3) space.cr4 &= ~0x20ULL;
        if (variant >= 4 && variant <= 8) space.cr4 |= 1ULL << std::array<u32, 5>{12, 23, 24, 27, 28}[variant - 4];
        if (variant == 5) space.s_cet = 1;
        if (variant >= 9 && variant <= 11) space.efer &= ~(1ULL << std::array<u32, 3>{8, 10, 11}[variant - 9]);
        if (variant == 12) t.input.host.cr0 &= ~(1ULL << 31);
        if (variant == 13) space.pat &= ~0xFFULL;
        if (variant == 14) space.cr3 |= 0x18;
        if (variant == 15) space.cr3 |= 1;
        if (variant == 16) space.cr3 |= 1ULL << 63;
        if (variant == 17) t.input.host.cr4 |= 1ULL << 12;
        Check(test, "unproven paging modes and table-cache profiles are explicit unsupported results before IO",
            t.Run().status == Status::Unsupported && t.reads == 0, std::to_string(variant));
    }
    Fixture pcid;
    pcid.input.guest.cr4 |= 1U << 17; pcid.input.guest.cr3 |= 0xFFF;
    Check(test, "PCIDE makes every low CR3 bit part of PCID rather than a page-table cache selector",
        pcid.Run().status == Status::Success);
    for (u32 variant = 0; variant < 4; ++variant) {
        Fixture t;
        t.tables[0x2000][0] = t.tables[0x6000][0] = 0x40000083;
        if (variant == 1) t.input.guest.supports_1gb = false;
        if (variant == 2) t.tables[0x6000][0] |= 0x2000;
        if (variant == 3) t.tables[0x5000][256] |= 0x80;
        Check(test, "1GB support and large-page reserved bits use actual capabilities rather than the old walker defaults",
            t.Run().status == (variant == 0 ? Status::Success : Status::Unsupported), std::to_string(variant));
    }
    Fixture large_pat;
    large_pat.input.guest.supports_1gb = false;
    large_pat.tables[0x3000][0] = large_pat.tables[0x7000][0] = 0x2001083;
    Check(test, "legal large-page PAT bit 12 is preserved without mistaking it for an address alignment error",
        large_pat.Run().status == Status::Success);
    Fixture high_frame;
    high_frame.tables[0x8000][0] |= 1ULL << 48;
    Check(test, "physical address bits beyond the captured width cannot be truncated into a valid alias",
        high_frame.Run().status == Status::Unsupported);
    Fixture widest;
    widest.input.physical_bits = 52;
    widest.tables[0x4000][0] |= 1ULL << 51; widest.tables[0x8000][0] |= 1ULL << 51;
    Check(test, "captured 52-bit physical widths preserve legal high address bits in both aliases", widest.Run().status == Status::Success);
    for (const u32 width : {0U, 31U, 53U}) {
        Fixture invalid; invalid.input.physical_bits = width;
        Check(test, "invalid physical width inputs fail without undefined shifts or page-table reads",
            invalid.Run().status == Status::InvalidInput && invalid.reads == 0, std::to_string(width));
    }
}

void CheckFailuresAndChanges(TestState& test) {
    Fixture baseline;
    const bool ready = baseline.Run().status == Status::Success;
    for (u32 call = 1; call <= baseline.reads; ++call) {
        Fixture t; t.fail_read = call;
        const auto original = t.tables;
        Check(test, "every owned or physical page-table read failure preserves memory and rejects the handoff",
            ready && t.Run().status == Status::BackendFailure && t.tables == original, std::to_string(call));
    }
    for (u32 call = 1; call <= baseline.identities; ++call) {
        Fixture t; t.fail_identity = call;
        Check(test, "every identity failure rejects a mapping receipt including the final check",
            t.Run().status == Status::Identity, std::to_string(call));
    }
    Fixture changed; changed.mutate_at = 9;
    Check(test, "a remap between the two walks is rejected as a changed snapshot", changed.Run().status == Status::Changed);
    Fixture ad; ad.mutate_at = 9; ad.mutate_ad = true;
    Check(test, "hardware A/D updates do not invalidate otherwise identical translation snapshots", ad.Run().status == Status::Success);
}

void CheckWiring(const fs::path& root, TestState& test) {
    const auto source = ReadText(root / "src/vmx/native_handoff_mapping.cpp", test);
    Check(test, "the real handoff checker binds the live guest CR3 and uses owned tables or the protected physical backend",
        Contains(source, "CheckNativeHandoffMappings") && Contains(source, "FindOwnedTable") && Contains(source, "ReadNativePhysical") &&
        Contains(source, "VmReadChecked(GUEST_CR3") && Contains(source, "TeardownRequest") && !Contains(source, "selftest"));
    Check(test, "guest cache modes are classified by the shared profile after host-only backend identity validation",
        Contains(source, "CheckNativePhysicalContext(window, input.host.cr0)"));
    Check(test, "the physical mapping source rejects a busy window and binds the actual fixed VMCALL site",
        Contains(source, "InterlockedCompareExchange(&window.busy, 0, 0) == 0") &&
        Contains(source, "vcpu.LastGuestRip == reinterpret_cast<u64>(HvNativeCallInstruction)") &&
        Contains(source, "context.GuestRip == reinterpret_cast<u64>(HvNativeCallContinuation)"));
    Check(test, "actual transition ranges include full code stack spill descriptors and TSS rather than only endpoints",
        Contains(source, "HvNativeRestoreMappingBegin") && Contains(source, "HvNativeCallMappingEnd") &&
        Contains(source, "kVmxHostStackSize") && Contains(source, "call.stack_base, knhv::kNativeCallStackBytes") &&
        Contains(source, "call.caller_return, sizeof(u64), 0") &&
        Contains(source, "HostGdtBase") && Contains(source, "HostIdtBase") && Contains(source, "HostTrBase"));
    const auto entry = ReadText(root / "src/asm/vmx_entry.asm", test);
    const auto launch = ReadText(root / "src/asm/vmx_launch.asm", test);
    const auto call_contract = ReadText(root / "src/asm/native_call.inc", test);
    const auto far_contract = ReadText(root / "src/asm/native_far_call.inc", test);
    const auto marker = ReadText(root / "src/vmx/native_teardown.cpp", test);
    Check(test, "the VMCALL actually reserves the complete callee-owned frame until its normal epilog",
        Contains(call_contract, "NATIVE_CALL_STACK_BYTES equ 200h") &&
        Contains(far_contract, "NATIVE_FAR_OUTER_BYTES equ 1F0h") &&
        Contains(far_contract, "NATIVE_FAR_BODY_BYTES equ 200h") &&
        Contains(far_contract, ".allocstack 1E8h") && Contains(far_contract, ".allocstack 8"));
    Check(test, "every production teardown configuration binds the fixed call site and checks the owned layout before authorization",
        Contains(marker, "IsNativeCallSource") && Contains(marker, "BuildNativeCallLayout"));
    Check(test, "the VMCALL wrapper describes its actual stack allocation for Windows exception unwinding",
        Contains(launch, "HvCall proc frame") && Contains(launch, "NATIVE_FAR_OUTER_PROLOG") &&
        Contains(launch, "NATIVE_FAR_OUTER_EPILOG") && Contains(launch, "NATIVE_FAR_BODY_PROLOG"));
    Check(test, "exported mapping labels cover complete native restore and VMCALL continuations",
        ContainsInOrder(entry, {"HvRestoreStateAndReturn proc", "HvNativeRestoreMappingBegin::", "iretq", "HvNativeRestoreMappingEnd::", "HvRestoreStateAndReturn endp"}) &&
        ContainsInOrder(launch, {"HvCall proc frame", "HvNativeCallMappingBegin::", "NATIVE_FAR_ENTER", "HvNativeCallFarReturn::",
            "NATIVE_FAR_OUTER_EPILOG", "HvCall endp", "HvNativeCallFarBody proc frame", "NATIVE_FAR_BODY_PROLOG", "vmcall",
            "HvNativeCallContinuation::", "HvNativeCallMappingEnd::", "HvNativeCallFarBody endp"}));
    Check(test, "the native packet targets the far continuation without rewriting the authenticated source context",
        Contains(entry, "lea r14, HvNativeCallFarReturn") &&
        Contains(entry, "lea rax, [r11 + NATIVE_CALL_RETURN_RSP_OFFSET]") &&
        !Contains(entry, "mov [r10 + CTX_GUEST_RIP], r14") && !Contains(entry, "mov [r10 + CTX_GUEST_RSP], r11"));
}

void CheckCallUnwind(TestState& test) {
    Check(test, "the shared VMCALL frame prolog and epilog preserve an actual ordinary caller", HvTestNativeCallUnwind() == 0);
    alignas(16) std::array<u64, 192> stack{};
    const auto entry_rsp = reinterpret_cast<DWORD64>(stack.data()) + 0x308;
    constexpr DWORD64 caller = 0x123456789ULL;
    *reinterpret_cast<DWORD64*>(entry_rsp) = caller;
    const auto body_rsp = entry_rsp - kNativeCallStackBytes;
    const auto native_rsp = body_rsp + kNativeCallReturnRspOffset;
    auto* frame = reinterpret_cast<DWORD64*>(body_rsp);
    frame[0] = reinterpret_cast<DWORD64>(HvTestNativeCallUnwindFarReturn);
    frame[1] = 0x33; frame[2] = 0x202; frame[3] = native_rsp; frame[4] = 0x2B;
    const std::array<DWORD64, 5> points{reinterpret_cast<DWORD64>(HvTestNativeCallUnwind),
        reinterpret_cast<DWORD64>(HvTestNativeCallUnwindBody), reinterpret_cast<DWORD64>(HvTestNativeCallUnwindContinuation),
        reinterpret_cast<DWORD64>(HvTestNativeCallUnwindEpilog), reinterpret_cast<DWORD64>(HvTestNativeCallUnwindReturn)};
    for (u32 index = 0; index < points.size(); ++index) {
        CONTEXT context{};
        context.ContextFlags = CONTEXT_FULL;
        context.Rip = points[index];
        context.Rsp = index == 0 || index == 4 ? entry_rsp : index == 3 ? native_rsp : body_rsp;
        context.Rbx = 0xABCDEF01; context.Rbp = 0x12345678;
        context.Rsi = 0x3456789A; context.Rdi = 0x56789ABC;
        context.R12 = 0x12; context.R13 = 0x13; context.R14 = 0x14; context.R15 = 0x15;
        DWORD64 image_base = 0, establisher = 0;
        PVOID handler_data = nullptr;
        const auto function = RtlLookupFunctionEntry(context.Rip, &image_base, nullptr);
        if (function != nullptr)
            (void)RtlVirtualUnwind(UNW_FLAG_NHANDLER, image_base, context.Rip, function, &context, &handler_data, &establisher, nullptr);
        bool first_boundary = function != nullptr;
        if (index == 1 || index == 2) {
            first_boundary = first_boundary && context.Rip == frame[0] && context.Rsp == native_rsp;
            const auto outer = RtlLookupFunctionEntry(context.Rip, &image_base, nullptr);
            first_boundary = first_boundary && outer != nullptr;
            if (outer != nullptr)
                (void)RtlVirtualUnwind(UNW_FLAG_NHANDLER, image_base, context.Rip, outer, &context, &handler_data, &establisher, nullptr);
        }
        Check(test, "Windows unwinds the real far body and outer frame without a leaf fallback",
            first_boundary && context.Rip == caller && context.Rsp == entry_rsp + sizeof(u64) &&
            context.Rbx == 0xABCDEF01 && context.Rbp == 0x12345678 && context.Rsi == 0x3456789A && context.Rdi == 0x56789ABC &&
            context.R12 == 0x12 && context.R13 == 0x13 && context.R14 == 0x14 && context.R15 == 0x15, std::to_string(index));
    }
}

void CheckOwnedCallMappings(TestState& test) {
    for (u32 variant = 0; variant < 3; ++variant) {
        Fixture t;
        NativeCallLayout call{};
        const u64 rsp = kBase + (variant == 0 ? 0xDF8ULL : variant == 1 ? 0xE08ULL : 0xFF8ULL);
        const bool built = BuildNativeCallLayout(rsp, 48, call);
        t.tables[0x8000][1] = 0;
        const NativeHandoffRange ranges[] = {{call.stack_base, kNativeCallStackBytes, kNativeHandoffWrite},
            {call.caller_return, sizeof(u64), 0}};
        const auto result = CheckNativeHandoffMappings(t, t.input, ranges, 2);
        Check(test, "owned stack mapping includes cross-page restoration and caller returns while excluding the caller home area",
            built && result.status == (variant == 0 ? Status::Success : Status::Unmapped) &&
            (variant != 0 || (result.range_index == 1 && result.checked_pages == 2)), std::to_string(variant));
    }
    Fixture changed;
    NativeCallLayout call{};
    const bool built = BuildNativeCallLayout(kBase + 0xDF8, 48, call);
    const NativeHandoffRange ranges[] = {{call.stack_base, kNativeCallStackBytes, kNativeHandoffWrite},
        {call.caller_return, sizeof(u64), 0}};
    changed.mutate_at = 17;
    const auto receipt = CheckNativeHandoffMappings(changed, changed.input, ranges, 2);
    Check(test, "the caller return range is freshly verified after the owned frame rather than inheriting an earlier page receipt",
        built && receipt.status == Status::PhysicalMismatch && receipt.range_index == 1 && receipt.checked_pages == 1);
}
}  // namespace
void RunNativeHandoffMappingContract(const fs::path& root, TestState& test) {
    CheckRanges(test); CheckPermissionsAndCache(test); CheckModesAndLeaves(test); CheckFailuresAndChanges(test);
    CheckWiring(root, test); CheckCallUnwind(test); CheckOwnedCallMappings(test);
}
}  // namespace knhv_tests
