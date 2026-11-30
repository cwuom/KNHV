#include "test_support.h"
#include "knhv_native_guest_memory.h"

#include <array>
#include <cstring>
#include <vector>

namespace knhv_tests {
namespace {

using namespace knhv;
constexpr u64 kWp = 1ULL << 16;
constexpr u64 kSmap = 1ULL << 21;
constexpr u64 kAc = 1ULL << 18;

struct GuestFixture {
    std::array<u8, 0x20000> bytes{};
    NativeGuestSnapshot snapshot{};
    u64 denied = ~u64{0};
    u64 race_entry = ~u64{0};
    u64 race_value = 0;
    bool continuous_race = false;
    bool backend_busy = false;
    u32 copies = 0;
    std::vector<u32> read_cache;
    std::vector<u32> cas_cache;
    std::vector<u32> write_cache;

    GuestFixture() {
        auto& space = snapshot.space;
        space.cr0 = (1ULL << 31) | kWp | 1;
        space.cr3 = 0x1000;
        space.cr4 = 1ULL << 5;
        space.efer = (1ULL << 8) | (1ULL << 10) | (1ULL << 11);
        space.rflags = 2;
        space.max_physical_address_bits = 48;
        space.supports_1gb_pages = true;
        snapshot.pat = 0x0007040600070406ULL;
        Put(0x1000, 0x2007); Put(0x2000, 0x3007);
        Put(0x3000, 0x4007); Put(0x4000, 0x8007); Put(0x4008, 0xB007);
    }
    void Put(u64 address, u64 value) { std::memcpy(bytes.data() + address, &value, sizeof(value)); }
    u64 Get(u64 address) const {
        u64 value = 0; std::memcpy(&value, bytes.data() + address, sizeof(value)); return value;
    }
    static NativeMemoryStatus CheckSpans(void* context, const NativePhysicalSpan* spans, u32 count, NativeMemoryAccess) {
        const auto& fixture = *static_cast<GuestFixture*>(context);
        if (fixture.backend_busy) return NativeMemoryStatus::Reentrant;
        for (u32 index = 0; index < count; ++index) {
            const auto& span = spans[index];
            if (span.address >= fixture.bytes.size() || span.length > fixture.bytes.size() - span.address ||
                (span.address <= fixture.denied && fixture.denied - span.address < span.length)) {
                return NativeMemoryStatus::HostPolicyDenied;
            }
        }
        return NativeMemoryStatus::Success;
    }
    static NativeMemoryResult Read(void* context, const NativePhysicalSpan* spans, u32 count, void* destination, u32 length) {
        auto& fixture = *static_cast<GuestFixture*>(context);
        const auto status = CheckSpans(context, spans, count, NativeMemoryAccess::Read);
        if (status != NativeMemoryStatus::Success) return {status, 0};
        u32 offset = 0;
        for (u32 index = 0; index < count; ++index) {
            fixture.read_cache.push_back(spans[index].cache_type);
            std::memcpy(static_cast<u8*>(destination) + offset,
                fixture.bytes.data() + spans[index].address, spans[index].length);
            offset += spans[index].length;
        }
        return {NativeMemoryStatus::Success, length};
    }
    static NativeMemoryResult Write(void* context, const NativePhysicalSpan* spans, u32 count, const void* source, u32 length) {
        auto& fixture = *static_cast<GuestFixture*>(context);
        const auto status = CheckSpans(context, spans, count, NativeMemoryAccess::Write);
        if (status != NativeMemoryStatus::Success) return {status, 0};
        ++fixture.copies;
        u32 offset = 0;
        for (u32 index = 0; index < count; ++index) {
            fixture.write_cache.push_back(spans[index].cache_type);
            std::memcpy(fixture.bytes.data() + spans[index].address,
                static_cast<const u8*>(source) + offset, spans[index].length);
            offset += spans[index].length;
        }
        return {NativeMemoryStatus::Success, length};
    }
    static NativeMemoryResult Cas(void* context, const NativePhysicalSpan& span, u64 expected, u64 desired, u64* observed) {
        auto& fixture = *static_cast<GuestFixture*>(context);
        const auto status = CheckSpans(context, &span, 1, NativeMemoryAccess::Atomic);
        if (status != NativeMemoryStatus::Success) return {status, 0};
        fixture.cas_cache.push_back(span.cache_type);
        if (span.address == fixture.race_entry) {
            fixture.Put(span.address, fixture.continuous_race ? fixture.Get(span.address) ^ 0x1000 : fixture.race_value);
            if (!fixture.continuous_race) fixture.race_entry = ~u64{0};
        }
        *observed = fixture.Get(span.address);
        if (*observed == expected) fixture.Put(span.address, desired);
        return {NativeMemoryStatus::Success, sizeof(u64)};
    }
    NativeGuestIo Io() { return {this, CheckSpans, Read, Write, Cas}; }
    NativeGuestResult ReadAt(u64 linear, void* output, u32 length = 8, GuestOperandSegment segment = GuestOperandSegment::Data) {
        return ReadNativeGuestMemory(snapshot, Io(), linear, output, length, segment);
    }
    NativeGuestResult WriteAt(u64 linear, const void* input, u32 length = 8) {
        return WriteNativeGuestMemory(snapshot, Io(), linear, input, length, GuestOperandSegment::Data);
    }
};

void CheckTransfers(TestState& state) {
    GuestFixture fixture;
    fixture.Put(0x8120, 0x1122334455667788ULL);
    u64 output = 0;
    const auto read = fixture.ReadAt(0x120, &output);
    Check(state, "native guest reads update all paging A bits without dirtying the data leaf",
          read.outcome == NativeGuestOutcome::Success && read.transferred == 8 && output == 0x1122334455667788ULL &&
              (fixture.Get(0x1000) & 0x20) != 0 && (fixture.Get(0x2000) & 0x20) != 0 &&
              (fixture.Get(0x3000) & 0x20) != 0 && (fixture.Get(0x4000) & 0x60) == 0x20);
    const u64 input = 0x8877665544332211ULL;
    const auto written = fixture.WriteAt(0xFFC, &input);
    u64 actual = 0;
    std::memcpy(&actual, fixture.bytes.data() + 0x8FFC, 4);
    std::memcpy(reinterpret_cast<u8*>(&actual) + 4, fixture.bytes.data() + 0xB000, 4);
    Check(state, "native guest writes span nonadjacent physical pages in one checked transfer",
          written.outcome == NativeGuestOutcome::Success && actual == input && fixture.copies == 1 &&
              (fixture.Get(0x4000) & 0x40) != 0 && (fixture.Get(0x4008) & 0x40) != 0);
}

void CheckFaults(TestState& state) {
    GuestFixture missing;
    missing.Put(0x4008, 0);
    missing.Put(0x8FF8, 0x5555555555555555ULL);
    const u64 input = ~u64{0};
    const auto fault = missing.WriteAt(0xFFC, &input);
    Check(state, "a missing second guest page cannot write data or dirty the first leaf",
          fault.outcome == NativeGuestOutcome::Fault && fault.fault.vector == 14 &&
              fault.fault.error_code == 2 && fault.fault.linear == 0x1000 && fault.fault.updates_cr2 &&
              missing.Get(0x8FF8) == 0x5555555555555555ULL && (missing.Get(0x4000) & 0x40) == 0 && missing.copies == 0);
    GuestFixture denied;
    denied.denied = 0xB000;
    const auto backend = denied.WriteAt(0xFFC, &input);
    Check(state, "physical policy refusal remains an L0 failure and does not become a guest page fault",
          backend.outcome == NativeGuestOutcome::HostFailure && backend.backend == NativeMemoryStatus::HostPolicyDenied &&
              (denied.Get(0x4000) & 0x40) == 0 && denied.copies == 0);
    u64 output = 99;
    const auto stack = denied.ReadAt(0x0000800000000000ULL, &output, 8, GuestOperandSegment::Stack);
    Check(state, "noncanonical native stack operands raise SS without changing CR2 or the output",
          stack.outcome == NativeGuestOutcome::Fault && stack.fault.vector == 12 &&
              !stack.fault.updates_cr2 && output == 99);
    GuestFixture reserved;
    reserved.snapshot.space.efer &= ~(1ULL << 11);
    reserved.Put(0x4000, reserved.Get(0x4000) | (1ULL << 63));
    const auto bad = reserved.ReadAt(0, &output);
    reserved.Put(0x4000, 1ULL << 63);
    const auto absent = reserved.ReadAt(0, &output);
    Check(state, "native paging diagnoses reserved present entries after checking presence",
          bad.outcome == NativeGuestOutcome::Fault && bad.fault.error_code == 9 &&
              absent.outcome == NativeGuestOutcome::Fault && absent.fault.error_code == 0);
    GuestFixture narrow;
    narrow.snapshot.space.max_physical_address_bits = 36;
    narrow.Put(0x4000, narrow.Get(0x4000) | (1ULL << 40));
    const auto width = narrow.ReadAt(0, &output);
    Check(state, "native paging uses the owning CPU physical width before accessing a data frame",
          width.outcome == NativeGuestOutcome::Fault && width.fault.error_code == 9 && output == 99);
}

void CheckPermissions(TestState& state) {
    GuestFixture fixture;
    fixture.snapshot.space.cr4 |= kSmap;
    u64 output = 99;
    const auto blocked = fixture.ReadAt(0, &output);
    fixture.snapshot.space.rflags |= kAc;
    const auto allowed = fixture.ReadAt(0, &output);
    Check(state, "native explicit supervisor accesses honor SMAP and AC without setting PF user mode",
          blocked.outcome == NativeGuestOutcome::Fault && blocked.fault.error_code == 1 &&
              allowed.outcome == NativeGuestOutcome::Success);
    fixture.snapshot.space.cr4 &= ~kSmap;
    fixture.Put(0x4000, 0x8005);
    const u64 input = 7;
    const auto protected_write = fixture.WriteAt(0, &input);
    fixture.snapshot.space.cr0 &= ~kWp;
    fixture.snapshot.supports_cet = true;
    const auto bypass = fixture.WriteAt(0, &input);
    Check(state, "CET-capable CPUs preserve D on read-only leaves during WP-disabled writes",
          protected_write.outcome == NativeGuestOutcome::Fault && protected_write.fault.error_code == 3 &&
              bypass.outcome == NativeGuestOutcome::Success && fixture.Get(0x8000) == input &&
              (fixture.Get(0x4000) & 0x40) == 0);
    fixture.snapshot.space.cr4 |= 1ULL << 22;
    Check(state, "native paging refuses unsnapshotted protection-key state explicitly",
          fixture.ReadAt(0, &output).outcome == NativeGuestOutcome::Unsupported);
}

void CheckCetOperands(TestState& state) {
    GuestFixture fixture;
    fixture.snapshot.space.cr4 |= 1ULL << 23;
    fixture.snapshot.supports_cet = true;
    const u64 input = 456;
    u64 output = 0;
    const auto written = fixture.WriteAt(0, &input);
    const auto read = fixture.ReadAt(0, &output);
    Check(state, "native explicit data access works with guest CET and WP enabled",
          written.outcome == NativeGuestOutcome::Success && read.outcome == NativeGuestOutcome::Success && output == input);
    fixture.Put(0x4000, 0x8045);
    const auto shadow_read = fixture.ReadAt(0, &output);
    const auto shadow_write = fixture.WriteAt(0, &input);
    Check(state, "ordinary writes to CET shadow-stack pages fault without the SS error bit",
          shadow_read.outcome == NativeGuestOutcome::Success && shadow_write.outcome == NativeGuestOutcome::Fault &&
              shadow_write.fault.vector == 14 && shadow_write.fault.error_code == 3);
    fixture.snapshot.space.cr0 &= ~kWp;
    Check(state, "guest CET without WP is rejected before page access",
          fixture.ReadAt(0, &output).outcome == NativeGuestOutcome::Unsupported);
    fixture.snapshot.space.cr0 |= kWp;
    fixture.snapshot.supports_cet = false;
    Check(state, "guest CET cannot exceed the owning CPU capability",
          fixture.ReadAt(0, &output).outcome == NativeGuestOutcome::Unsupported);
}

void CheckRacesAndCache(TestState& state) {
    GuestFixture race;
    race.race_entry = 0x4000; race.race_value = 0xA007; race.Put(0xA000, 123);
    u64 output = 0;
    const auto retried = race.ReadAt(0, &output);
    Check(state, "native A-bit CAS restarts translation after a concurrent PFN change",
          retried.outcome == NativeGuestOutcome::Success && output == 123 && (race.Get(0x4000) & ~0x60ULL) == 0xA007);
    GuestFixture contended;
    contended.race_entry = 0x4000; contended.continuous_race = true; output = 99;
    const auto busy = contended.ReadAt(0, &output);
    Check(state, "continuous page-table changes produce bounded retry without an invented PF",
          busy.outcome == NativeGuestOutcome::Retry && ShouldRetryNativeGuest(busy) && output == 99 && contended.cas_cache.size() <= 40);
    GuestFixture backend_busy;
    backend_busy.backend_busy = true;
    const auto held_window = backend_busy.ReadAt(0, &output);
    Check(state, "an occupied root window cannot be mistaken for a safe guest page-table retry",
          held_window.outcome == NativeGuestOutcome::Retry && held_window.backend == NativeMemoryStatus::Reentrant &&
              !ShouldRetryNativeGuest(held_window) && output == 99);
    GuestFixture cache;
    cache.snapshot.space.cr3 |= 8;
    cache.Put(0x1000, 0x2017); cache.Put(0x2000, 0x300F); cache.Put(0x3000, 0x401F); cache.Put(0x4000, 0x809F);
    cache.snapshot.pat = 0x0107040600070406ULL;
    const auto read = cache.ReadAt(0, &output);
    Check(state, "native paging transports each parent and final leaf raw cache type",
          read.outcome == NativeGuestOutcome::Success && cache.read_cache == std::vector<u32>({4, 7, 4, 0, 1}) &&
              cache.cas_cache == std::vector<u32>({4, 7, 4, 0}));
    GuestFixture pcid;
    pcid.snapshot.space.cr4 |= 1ULL << 17; pcid.snapshot.space.cr3 |= 0xFFF;
    Check(state, "PCID bits do not select the root page-table cache type",
          pcid.ReadAt(0, &output).outcome == NativeGuestOutcome::Success && pcid.read_cache.front() == 6);
    const u64 value = 123;
    const auto written = cache.WriteAt(0, &value);
    Check(state, "dirty updates retain the leaf-entry cache type rather than the final data type",
          written.outcome == NativeGuestOutcome::Success && cache.cas_cache.back() == 0 &&
              cache.write_cache == std::vector<u32>({1}));
}

void CheckDescriptorAndLargePages(TestState& state) {
    GuestFixture descriptor;
    const u64 expected[2] = {0x1020304050607080ULL, 0x9988776655443322ULL};
    std::memcpy(descriptor.bytes.data() + 0x8FF9, expected, 7);
    std::memcpy(descriptor.bytes.data() + 0xB000, reinterpret_cast<const u8*>(expected) + 7, 9);
    u64 output[2]{};
    const auto read = descriptor.ReadAt(0xFF9, output, sizeof(output));
    Check(state, "native unaligned 16-byte descriptors can cross nonadjacent physical pages",
          read.outcome == NativeGuestOutcome::Success && std::memcmp(expected, output, sizeof(output)) == 0);
    descriptor.Put(0x4008, 0);
    output[0] = output[1] = 99;
    const auto fault = descriptor.ReadAt(0xFF9, output, sizeof(output));
    Check(state, "a missing second descriptor page preserves the entire destination",
          fault.outcome == NativeGuestOutcome::Fault && fault.fault.linear == 0x1000 &&
              output[0] == 99 && output[1] == 99);
    GuestFixture large;
    large.Put(0x3000, 0x87); large.Put(0x120, 456);
    const auto two_mb = large.ReadAt(0x120, output);
    large.Put(0x2000, 0x87);
    const auto one_gb = large.ReadAt(0x120, output);
    Check(state, "native paging terminates at 2MB and 1GB leaves",
          two_mb.outcome == NativeGuestOutcome::Success && one_gb.outcome == NativeGuestOutcome::Success && output[0] == 456);
    large.snapshot.space.supports_1gb_pages = false;
    const auto reserved = large.ReadAt(0x120, output);
    Check(state, "native paging rejects unsupported large-page encodings as reserved faults",
          reserved.outcome == NativeGuestOutcome::Fault && reserved.fault.error_code == 9);
    GuestFixture invalid;
    output[0] = 99;
    const auto overflow = invalid.ReadAt(~u64{0} - 3, output);
    const auto empty = invalid.ReadAt(0, output, 0);
    const auto null_output = invalid.ReadAt(0, nullptr);
    const auto null_input = invalid.WriteAt(0, nullptr);
    Check(state, "invalid native operand ranges and buffers cannot touch paging or data memory",
          overflow.outcome == NativeGuestOutcome::Fault && overflow.fault.vector == 13 &&
              empty.outcome == NativeGuestOutcome::HostFailure && null_output.outcome == NativeGuestOutcome::HostFailure &&
              null_input.outcome == NativeGuestOutcome::HostFailure && output[0] == 99 && invalid.read_cache.empty());
}

void CheckFaultDelivery(TestState& state) {
    struct Target {
        u64 cr2 = 0x123;
        u64 rip = 0x456;
        u64 flags = 0x246;
        u32 vector = 0;
        bool accepts = true;
        bool Inject(const GuestFault& fault) { if (!accepts) return false; vector = fault.vector; return true; }
        void SetCr2(u64 value) { cr2 = value; }
    } target;
    NativeGuestResult page{};
    page.outcome = NativeGuestOutcome::Fault;
    page.fault = {14, 2, 0xABC000, true, true};
    Check(state, "native PF delivery commits CR2 while preserving RIP and status flags",
          DeliverNativeGuestFault(page, target) && target.cr2 == 0xABC000 && target.vector == 14 &&
              target.rip == 0x456 && target.flags == 0x246);
    page.fault = {12, 0, 0x0000800000000000ULL, true, false};
    Check(state, "native SS delivery leaves CR2 unchanged",
          DeliverNativeGuestFault(page, target) && target.cr2 == 0xABC000 && target.vector == 12);
    target.accepts = false;
    page.fault = {14, 0, 0x987000, true, true};
    Check(state, "failed exception injection cannot commit a new CR2",
          !DeliverNativeGuestFault(page, target) && target.cr2 == 0xABC000 && target.vector == 12);
}

}  // namespace

void RunNativeGuestMemoryContract(TestState& state) {
    CheckTransfers(state);
    CheckFaults(state);
    CheckPermissions(state);
    CheckCetOperands(state);
    CheckRacesAndCache(state);
    CheckFaultDelivery(state);
    CheckDescriptorAndLargePages(state);
}

}  // namespace knhv_tests
