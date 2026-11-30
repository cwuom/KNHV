#include "test_support.h"
#include "knhv_native_memory.h"

#include <array>
#include <cstring>

namespace knhv_tests {
namespace {

using namespace knhv;

struct WindowFixture {
    std::array<u8, 0x2000> ram{};
    std::array<u8, 0x1000> staging{};
    u8* mapped[2]{};
    u32 maps = 0;
    u32 unmaps = 0;
    u32 writes = 0;
    bool busy = false;
    bool deny_second = false;
    bool deny_atomic = false;
    bool missing_staging = false;
    bool fail_first_map = false;
    bool fail_second_map = false;

    bool Acquire() { if (busy) return false; busy = true; return true; }
    void Release() { busy = false; }
    u8* StageBuffer() { return missing_staging ? nullptr : staging.data(); }
    NativeMemoryStatus Validate(const NativePhysicalSpan& span, NativeMemoryAccess access) const {
        if (span.cache_type != 6) return NativeMemoryStatus::UnsupportedCache;
        if (span.address < 0x1000 || span.address >= 0x3000 ||
            (deny_second && span.address >= 0x2000) ||
            (deny_atomic && access == NativeMemoryAccess::Atomic)) return NativeMemoryStatus::HostPolicyDenied;
        return NativeMemoryStatus::Success;
    }
    bool Map(u32 slot, const NativePhysicalSpan& span, NativeMemoryAccess) {
        if ((slot == 0 && fail_first_map) || (slot == 1 && fail_second_map)) return false;
        mapped[slot] = ram.data() + (span.address & ~0xFFFULL) - 0x1000;
        ++maps;
        return true;
    }
    void Unmap(u32 slot) { mapped[slot] = nullptr; ++unmaps; }
    void Read(u32 slot, u32 offset, void* destination, u32 length) {
        std::memcpy(destination, mapped[slot] + offset, length);
    }
    void Write(u32 slot, u32 offset, const void* source, u32 length) {
        ++writes;
        std::memcpy(mapped[slot] + offset, source, length);
    }
    u64 CompareExchange(u32 slot, u32 offset, u64 expected, u64 desired) {
        u64 observed = 0;
        std::memcpy(&observed, mapped[slot] + offset, sizeof(observed));
        if (observed == expected) std::memcpy(mapped[slot] + offset, &desired, sizeof(desired));
        return observed;
    }
};

void CheckTransfer(TestState& state) {
    WindowFixture fixture;
    const NativePhysicalSpan spans[] = {{0x2FF8, 8, 6}, {0x1000, 8, 6}};
    const u64 input[2] = {0xA123B456C789D012ULL, 0x1122334455667788ULL};
    u64 output[2]{};
    const auto written = WriteNativeWindow(fixture, spans, 2, input, sizeof(input));
    const auto read = ReadNativeWindow(fixture, spans, 2, output, sizeof(output));
    Check(state, "native two-slot transfers preserve bytes across noncontiguous page boundaries",
          written.status == NativeMemoryStatus::Success && written.transferred == sizeof(input) &&
              read.status == NativeMemoryStatus::Success && read.transferred == sizeof(output) &&
              std::memcmp(input, output, sizeof(input)) == 0 && fixture.maps == 4 &&
              fixture.unmaps == 4 && !fixture.busy);
}

void CheckPreflight(TestState& state) {
    const NativePhysicalSpan spans[] = {{0x1FF8, 8, 6}, {0x2000, 8, 6}};
    const u64 input[2] = {1, 2};
    WindowFixture denied;
    denied.deny_second = true;
    const auto rejected = WriteNativeWindow(denied, spans, 2, input, sizeof(input));
    Check(state, "a denied second page cannot modify the first page",
          rejected.status == NativeMemoryStatus::HostPolicyDenied && rejected.transferred == 0 &&
              denied.maps == 0 && denied.writes == 0 && denied.ram[0xFF8] == 0 && !denied.busy);
    WindowFixture failed;
    failed.fail_second_map = true;
    const auto unmapped = WriteNativeWindow(failed, spans, 2, input, sizeof(input));
    Check(state, "failed second-slot installation drains the first slot before releasing its owner",
          unmapped.status == NativeMemoryStatus::HostFailure && failed.writes == 0 &&
              failed.maps == 1 && failed.unmaps == 1 && !failed.busy && failed.mapped[0] == nullptr);
}

void CheckBoundaries(TestState& state) {
    WindowFixture fixture;
    const NativePhysicalSpan page{0x1000, 8, 6};
    u64 output = 99;
    fixture.busy = true;
    const auto nested = ReadNativeWindow(fixture, &page, 1, &output, sizeof(output));
    Check(state, "native window reentry never waits for the interrupted owner",
          nested.status == NativeMemoryStatus::Reentrant && fixture.maps == 0 && output == 99 && fixture.busy);
    fixture.busy = false;
    const NativePhysicalSpan crossing{0x1FFF, 8, 6};
    const auto invalid = ReadNativeWindow(fixture, &crossing, 1, &output, sizeof(output));
    Check(state, "each native slot rejects a span that crosses its registered frame",
          invalid.status == NativeMemoryStatus::InvalidRange && fixture.maps == 0 && output == 99);
    const auto empty = ReadNativeWindow(fixture, &page, 0, &output, sizeof(output));
    const auto excessive = ReadNativeWindow(fixture, &page, 3, &output, sizeof(output));
    const auto null_buffer = ReadNativeWindow(fixture, &page, 1, nullptr, sizeof(output));
    const auto null_spans = ReadNativeWindow(fixture, nullptr, 1, &output, sizeof(output));
    const auto mismatch = WriteNativeWindow(fixture, &page, 1, &output, 4);
    Check(state, "invalid native transfer metadata cannot acquire or map a window",
          empty.status == NativeMemoryStatus::InvalidRange &&
              excessive.status == NativeMemoryStatus::InvalidRange &&
              null_buffer.status == NativeMemoryStatus::InvalidRange &&
              null_spans.status == NativeMemoryStatus::InvalidRange &&
              mismatch.status == NativeMemoryStatus::InvalidRange && fixture.maps == 0 && !fixture.busy);
    const NativePhysicalSpan uncached{0x1000, 8, 0};
    const auto cache = ReadNativeWindow(fixture, &uncached, 1, &output, sizeof(output));
    Check(state, "unsupported cache intent cannot publish bytes or install a mapping",
          cache.status == NativeMemoryStatus::UnsupportedCache && output == 99 &&
              fixture.maps == 0 && !fixture.busy);
}

void CheckReadFailure(TestState& state) {
    const NativePhysicalSpan spans[] = {{0x1FF8, 8, 6}, {0x2000, 8, 6}};
    u64 output[2] = {99, 100};
    WindowFixture denied;
    denied.deny_second = true;
    const auto rejected = ReadNativeWindow(denied, spans, 2, output, sizeof(output));
    Check(state, "a denied second read page leaves the caller buffer unchanged",
          rejected.status == NativeMemoryStatus::HostPolicyDenied && output[0] == 99 &&
              output[1] == 100 && denied.maps == 0 && !denied.busy);
    WindowFixture failed;
    failed.fail_second_map = true;
    const auto unmapped = ReadNativeWindow(failed, spans, 2, output, sizeof(output));
    Check(state, "failed second read mapping drains ownership without publishing partial bytes",
          unmapped.status == NativeMemoryStatus::HostFailure && output[0] == 99 && output[1] == 100 &&
              failed.maps == 1 && failed.unmaps == 1 && !failed.busy);
    WindowFixture first;
    first.fail_first_map = true;
    const auto no_mapping = WriteNativeWindow(first, spans, 2, output, sizeof(output));
    Check(state, "failure before installing the first slot releases the owner without unmapping",
          no_mapping.status == NativeMemoryStatus::HostFailure && first.maps == 0 &&
              first.unmaps == 0 && first.writes == 0 && !first.busy);
    WindowFixture no_stage;
    no_stage.missing_staging = true;
    const auto unavailable = ReadNativeWindow(no_stage, spans, 2, output, sizeof(output));
    Check(state, "missing staging storage releases its owner without exposing caller memory",
          unavailable.status == NativeMemoryStatus::HostFailure && output[0] == 99 &&
              output[1] == 100 && no_stage.maps == 0 && !no_stage.busy);
}

void CheckAtomic(TestState& state) {
    WindowFixture fixture;
    const NativePhysicalSpan word{0x1000, 8, 6};
    u64 observed = 99;
    const auto exchanged = CompareExchangeNativeWindow(fixture, word, 0, 0x1234, &observed);
    Check(state, "native aligned CAS reports the value observed before a successful exchange",
          exchanged.status == NativeMemoryStatus::Success && observed == 0 && !fixture.busy);
    const auto raced = CompareExchangeNativeWindow(fixture, word, 0, 0x5678, &observed);
    u64 actual = 0;
    std::memcpy(&actual, fixture.ram.data(), sizeof(actual));
    Check(state, "native CAS contention returns the observed value without overwriting it",
          raced.status == NativeMemoryStatus::Success && observed == 0x1234 && actual == 0x1234 &&
              fixture.maps == fixture.unmaps && !fixture.busy);
    const NativePhysicalSpan unaligned{0x1001, 8, 6};
    const NativePhysicalSpan short_word{0x1000, 4, 6};
    WindowFixture invalid;
    observed = 99;
    const auto alignment = CompareExchangeNativeWindow(invalid, unaligned, 0, 1, &observed);
    const auto length = CompareExchangeNativeWindow(invalid, short_word, 0, 1, &observed);
    const auto null_output = CompareExchangeNativeWindow(invalid, word, 0, 1, nullptr);
    Check(state, "invalid CAS operands preserve the observed value without mapping",
          alignment.status == NativeMemoryStatus::InvalidRange && length.status == NativeMemoryStatus::InvalidRange &&
              null_output.status == NativeMemoryStatus::InvalidRange && observed == 99 && invalid.maps == 0);
    invalid.deny_atomic = true;
    const auto permission = CompareExchangeNativeWindow(invalid, word, 0, 1, &observed);
    Check(state, "CAS requires atomic write permission even when its comparison would fail",
          permission.status == NativeMemoryStatus::HostPolicyDenied && observed == 99 &&
              invalid.maps == 0 && !invalid.busy);
}

void CheckPhysicalPolicy(TestState& state) {
    const NativePhysicalRange ram[] = {{0x1000, 0x3000}, {0x4000, 0x5000}};
    const NativePhysicalRange protected_bytes[] = {{0x1100, 0x1108}, {0x2000, 0x2010}};
    const NativePhysicalSpan adjacent{0x1108, 8, 6};
    const NativePhysicalSpan overlap{0x1107, 2, 6};
    const NativePhysicalSpan hole{0x3000, 8, 6};
    const auto accepted = CheckNativePhysicalSpan(adjacent, 48, ram, 2, protected_bytes, 2);
    Check(state, "native physical policy allows adjacent bytes on a shared pool frame",
          accepted == NativeMemoryStatus::Success &&
              CheckNativePhysicalSpan(overlap, 48, ram, 2, protected_bytes, 2) == NativeMemoryStatus::HostPolicyDenied &&
              CheckNativePhysicalSpan(hole, 48, ram, 2, protected_bytes, 2) == NativeMemoryStatus::HostPolicyDenied);
    const NativePhysicalSpan too_wide{1ULL << 48, 8, 6};
    Check(state, "native physical policy rejects addresses outside MAXPHYADDR",
          CheckNativePhysicalSpan(too_wide, 48, ram, 2, protected_bytes, 2) == NativeMemoryStatus::InvalidRange);
    u32 index = 99;
    const bool found = FindNativePatIndex(0x0007040600070406ULL, 7, index);
    Check(state, "native PAT translation matches raw cache type rather than guest slot number",
          found && index == 2 && !FindNativePatIndex(0x0007040600070406ULL, 1, index) &&
              !FindNativePatIndex(0x0202020202020202ULL, 2, index));
}

void CheckOwnerSeals(TestState& state) {
    const u64 unique[] = {0xFFFFF80000001000ULL, 0xFFFFF80000002000ULL};
    const u64 duplicate[] = {unique[0], unique[0]};
    const u64 missing[] = {unique[0], 0};
    Check(state, "all native owner seals are registered and unique before any window can run",
          NativeHostSealsValid(unique, 2) && !NativeHostSealsValid(duplicate, 2) &&
              !NativeHostSealsValid(missing, 2) && !NativeHostSealsValid(nullptr, 2) &&
              !NativeHostSealsValid(unique, 0) && !NativeHostSealsValid(unique, 65));
}

void CheckNativeHandoff(const fs::path& root, TestState& state) {
    const auto assembly = ReadText(root / "src/asm/vmx_entry.asm", state);
    const auto start = assembly.find("HvRestoreStateAndReturn proc");
    const auto end = assembly.find("HvRestoreStateAndReturn endp", start);
    const auto restore = start != std::string::npos && end > start ?
        assembly.substr(start, end - start) : std::string{};
    Check(state, "owned native handoff flushes all PCIDs and global mappings after installing guest CR3",
          ContainsInOrder(restore, {"mov rax, [r9 + RST_CR4]", "btc rax, 7",
              "mov cr3, rax", "btc rax, 7", "mov cr4, rax"}));
    const auto native_memory = ReadText(root / "src/vmx/native_host_memory.cpp", state);
    Check(state, "fatal owned-root handoff restores CR4 after flushing across the System CR3 switch",
          ContainsInOrder(native_memory, {"RestoreNativeSystemCr3ForFatal", "__writecr4(cr4 ^",
              "__writecr3(source)", "__writecr4(cr4)"}));
}

}  // namespace

void RunNativeMemoryContract(const fs::path& root, TestState& state) {
    CheckTransfer(state);
    CheckPreflight(state);
    CheckBoundaries(state);
    CheckReadFailure(state);
    CheckAtomic(state);
    CheckPhysicalPolicy(state);
    CheckOwnerSeals(state);
    CheckNativeHandoff(root, state);
}

}  // namespace knhv_tests
