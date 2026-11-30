#include "native_msr_transfer_fixture.h"
#include "knhv_native_vmcs02.h"

namespace knhv_tests {
namespace {
using namespace msr_transfer;

void CheckPreflight(TestState& state) {
    Fixture empty;
    empty.input.memory = {};
    Check(state, "empty MSR tables require no physical checks mappings or reads",
        PreflightNativeMsrLists(empty.input, empty.preflight) && empty.preflight.status == NativeMsrTransferStatus::Success &&
            empty.preflight.checked_bytes == 0 && empty.reads == 0 && empty.stores == 0);
    Fixture pages;
    pages.Table(NativeMsrListKind::EntryLoad, 0xFF0, 258);
    const bool checked = PreflightNativeMsrLists(pages.input, pages.preflight);
    Check(state, "MSR preflight splits only the exact table range into single page physical chunks",
        checked && pages.checks.size() == 3 && pages.preflight.checked_bytes == 4128 && pages.preflight.checked_lists == 1 &&
            pages.checks[0].address == 0xFF0 && pages.checks[0].length == 16 &&
            pages.checks[1].address == 0x1000 && pages.checks[1].length == 4096 &&
            pages.checks[2].address == 0x2000 && pages.checks[2].length == 16 && pages.reads == 0 && pages.stores == 0);
    Fixture store;
    store.Table(NativeMsrListKind::ExitStore, 0xFF0, 2);
    Check(state, "MSR store preflight checks both read and write access without transferring table bytes",
        PreflightNativeMsrLists(store.input, store.preflight) && store.checks.size() == 4 &&
            store.checks[0].access == NativeMemoryAccess::Read && store.checks[1].access == NativeMemoryAccess::Write &&
            store.preflight.checked_bytes == 32 && store.reads == 0 && store.stores == 0);
    Fixture failure;
    failure.Table(NativeMsrListKind::EntryLoad, 0xFF0, 258);
    failure.fail_check = 2;
    Check(state, "MSR preflight retains the failing chunk range without guessing a bad entry or fabricating guest faults",
        !PreflightNativeMsrLists(failure.input, failure.preflight) && failure.preflight.status == NativeMsrTransferStatus::BackendFailure &&
            failure.preflight.checked_bytes == 16 && failure.preflight.access.index == 1 &&
            failure.preflight.access.address == 0x1000 && failure.preflight.access.requested == 4096 &&
            failure.preflight.access.memory_status == NativeMemoryStatus::HostPolicyDenied && failure.reads == 0);
    const auto calls = failure.checks.size();
    Check(state, "failed or completed preflight records cannot be implicitly reset and replayed",
        !PreflightNativeMsrLists(failure.input, failure.preflight) && failure.checks.size() == calls &&
            !PreflightNativeMsrLists(pages.input, pages.preflight) && pages.checks.size() == 3);
    Fixture oversized;
    oversized.Table(NativeMsrListKind::EntryLoad, 0, 513);
    Check(state, "MSR physical preflight rejects unbounded or inconsistent descriptors before any callback",
        !PreflightNativeMsrLists(oversized.input, oversized.preflight) &&
            oversized.preflight.status == NativeMsrTransferStatus::InvalidInput && oversized.checks.empty());
    Fixture physical;
    physical.input.physical_bits = 52;
    physical.Table(NativeMsrListKind::EntryLoad, 0x800000000000ULL, 1);
    Check(state, "MSR physical preflight does not impose linear canonical checks or translate through guest paging",
        PreflightNativeMsrLists(physical.input, physical.preflight) && physical.checks[0].address == 0x800000000000ULL);
}

void CheckCache(TestState& state) {
    u32 type = 99;
    Check(state, "MSR area memory type follows frozen BASIC and the matching host PAT slot",
        SelectNativeMsrListMemoryType(6ULL << 50, 0x0606060606060606ULL, type) == NativeMemoryStatus::Success && type == 6 &&
            SelectNativeMsrListMemoryType(0, 0, type) == NativeMemoryStatus::Success && type == 0);
    bool invalid = true;
    for (const u64 raw : {1ULL, 2ULL, 3ULL, 4ULL, 5ULL, 7ULL, 15ULL})
        invalid &= SelectNativeMsrListMemoryType(raw << 50, 0x0605040100070302ULL, type) == NativeMemoryStatus::UnsupportedCache;
    Check(state, "ordinary PAT cache encodings cannot authorize a reserved BASIC MSR area memory type", invalid);
    Check(state, "missing sealed host PAT memory type remains a backend cache limitation",
        SelectNativeMsrListMemoryType(6ULL << 50, 0, type) == NativeMemoryStatus::UnsupportedCache);
}

}  // namespace

void RunNativeMsrPreflightContract(const fs::path& root, TestState& state) {
    CheckPreflight(state); CheckCache(state);
    NativeVmcs02Plan plan{};
    plan.msr_lists.status = NativeMsrListsStatus::Success;
    plan.msr_lists.ranges[1] = {0x1000, 1};
    plan.failure_field = kVmcsFieldExitMsrStoreCount;
    Check(state, "only the validated nonzero list execution gate requests physical preflight",
        NeedsNativeMsrListPreflight(NativeVmcs02Status::UnsupportedControl, plan) &&
            !NeedsNativeMsrListPreflight(NativeVmcs02Status::InvalidControl, plan) &&
            !NeedsNativeMsrListPreflight(NativeVmcs02Status::Success, plan));
    bool all_kinds = true;
    constexpr u32 counts[] = {kVmcsFieldVmentryMsrLoadCount, kVmcsFieldExitMsrStoreCount, kVmcsFieldExitMsrLoadCount};
    for (u32 kind = 0; kind < 3; ++kind) {
        NativeVmcs02Plan selected{};
        selected.msr_lists.status = NativeMsrListsStatus::Success;
        selected.msr_lists.ranges[kind] = {0x1000, 1};
        selected.failure_field = counts[kind];
        all_kinds &= NeedsNativeMsrListPreflight(NativeVmcs02Status::UnsupportedControl, selected);
    }
    Check(state, "physical preflight recognizes each of the three MSR list execution gates", all_kinds);
    plan.msr_lists.ranges[0] = {0x2000, 1};
    plan.failure_field = kVmcsFieldExitMsrStoreCount;
    Check(state, "a mixed plan still recognizes an exit gate after its owned entry area was supplied",
        NeedsNativeMsrListPreflight(NativeVmcs02Status::UnsupportedControl, plan));
    plan.failure_field = kVmcsFieldPrimaryControls;
    Check(state, "unrelated unsupported controls cannot trigger speculative MSR table access",
        !NeedsNativeMsrListPreflight(NativeVmcs02Status::UnsupportedControl, plan));
    const auto entry = ReadText(root / "src/vmx/native_nested_entry.cpp", state);
    Check(state, "the native candidate path preflights physical lists while preserving the unavailable transfer engine",
        ContainsInOrder(entry, {"BuildNativeVmcs02Plan(entry.source01, input, entry.plan02)",
            "!entry.coordinator.pending", "NeedsNativeMsrListPreflight", "PreflightNativeMsrListCandidate(vcpu, candidate)",
            "return ValidateHostProfile(entry, input)"}));
    const auto binding = ReadText(root / "src/vmx/native_msr_list_binding.cpp", state);
    Check(state, "native MSR preflight checks physical identity before cache policy and never executes table or MSR transfers",
        ContainsInOrder(binding, {"MemoryBarrier()", "if (!Identity())", "CheckNativePhysicalContext(window, guest_cr0)",
            "SelectNativeMsrListMemoryType", "ValidateNativePhysical", "return Identity() ? result"}) &&
            ContainsInOrder(binding, {"entry.msr_preflight.status != NativeMsrTransferStatus::Idle",
                "entry.msr_identity =", "PreflightNativeMsrLists(input, entry.msr_preflight)", "if (!access.Identity())"}) &&
            Contains(binding, "input.memory = {&access, CandidateAccess::Check, nullptr, nullptr}") &&
            !Contains(binding, "ExecuteNativeMsrList(") && !Contains(binding, "ReadNativeGuestMemory(") &&
            !Contains(binding, "InjectGuestException(") && !Contains(binding, "__writecr2("));
}

}  // namespace knhv_tests
