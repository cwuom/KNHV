#include "test_support.h"
#include "knhv_native_msr_lists.h"
#include <map>
#include <vector>

namespace knhv_tests {
namespace {

using namespace knhv;
constexpr u32 kCounts[] = {kVmcsFieldVmentryMsrLoadCount, kVmcsFieldExitMsrStoreCount,
                           kVmcsFieldExitMsrLoadCount};
constexpr u32 kAddresses[] = {kVmcsFieldVmentryMsrLoadAddress, kVmcsFieldVmexitMsrStoreAddress,
                              kVmcsFieldVmexitMsrLoadAddress};

struct Fixture {
    std::map<u32, u64> fields;
    std::vector<u32> reads;
    NativeMsrListsInput input{this, Read, 48, 0, 0, true};
    NativeMsrListsPlan plan{};

    Fixture() {
        for (u32 index = 0; index < 3; ++index) {
            fields[kCounts[index]] = 0;
            fields[kAddresses[index]] = ~u64{0};
        }
    }
    static bool Read(void* context, u32 field, u64& value) {
        auto& fixture = *static_cast<Fixture*>(context);
        fixture.reads.push_back(field);
        const auto found = fixture.fields.find(field);
        if (found == fixture.fields.end()) return false;
        value = found->second;
        return true;
    }
    void Set(u32 kind, u64 address, u64 count) {
        fields[kCounts[kind]] = count;
        fields[kAddresses[kind]] = address;
    }
    NativeMsrListsStatus Run() { return ValidateNativeMsrLists(input, plan); }
    bool Empty() const {
        for (const auto& range : plan.ranges) if (range.address != 0 || range.count != 0) return false;
        return true;
    }
};

void CheckRanges(TestState& state) {
    Fixture empty;
    empty.input.vmx_misc_known = false;
    Check(state, "empty MSR lists ignore every address field and need no fabricated capacity",
        empty.Run() == NativeMsrListsStatus::Success && empty.Empty() &&
            empty.reads.size() == 3 && empty.plan.max_entries == 0);
    Fixture all;
    all.Set(0, 0x1000, 1);
    all.Set(1, 0x2000, 2);
    all.Set(2, 0x3000, 3);
    Check(state, "MSR list controls retain separate entry load exit store and exit load ranges",
        all.Run() == NativeMsrListsStatus::Success && all.plan.max_entries == 512 &&
            all.plan.ranges[0].address == 0x1000 && all.plan.ranges[0].count == 1 &&
            all.plan.ranges[1].address == 0x2000 && all.plan.ranges[1].count == 2 &&
            all.plan.ranges[2].address == 0x3000 && all.plan.ranges[2].count == 3 && all.reads.size() == 6);
    Fixture alias;
    alias.Set(0, 0x1000, 3);
    alias.Set(1, 0x1010, 2);
    alias.Set(2, 0x1000, 3);
    Check(state, "overlapping MSR list regions retain their raw ranges rather than being rejected or merged",
        alias.Run() == NativeMsrListsStatus::Success && alias.plan.ranges[1].address == 0x1010 &&
            alias.plan.ranges[2].address == 0x1000 && alias.plan.ranges[0].count == 3);
    Fixture physical;
    physical.input.physical_address_bits = 52;
    physical.Set(0, 0x0000800000000000ULL, 1);
    Check(state, "MSR list addresses are physical values and need no canonical linear address",
        physical.Run() == NativeMsrListsStatus::Success &&
            physical.plan.ranges[0].address == 0x0000800000000000ULL);
    bool boundary = true;
    for (const u32 bits : {32U, 48U, 52U}) {
        Fixture last;
        last.input.physical_address_bits = bits;
        last.Set(0, (1ULL << bits) - 16, 1);
        boundary &= last.Run() == NativeMsrListsStatus::Success && last.plan.ranges[0].count == 1;
    }
    Check(state, "one MSR entry may end exactly at the physical address limit", boundary);
    bool invalid = true;
    for (u32 kind = 0; kind < 3; ++kind) {
        for (const u64 address : {1ULL, 0x1008ULL, 1ULL << 48, 0xFFFFFFFFFFFFFFF0ULL}) {
            Fixture fixture;
            fixture.Set(kind, address, 1);
            invalid &= fixture.Run() == NativeMsrListsStatus::InvalidControl && fixture.Empty() &&
                fixture.plan.failure_field == kAddresses[kind];
        }
        Fixture crossing;
        crossing.Set(kind, (1ULL << 48) - 16, 2);
        invalid &= crossing.Run() == NativeMsrListsStatus::InvalidControl && crossing.Empty() &&
            crossing.plan.failure_field == kAddresses[kind];
    }
    Check(state, "each MSR list rejects misalignment overflow and an out of range final byte", invalid);
    Fixture narrow;
    narrow.input.vmx_basic = 1ULL << 48;
    narrow.Set(0, 0xFFFFFFF0, 1);
    const bool accepted = narrow.Run() == NativeMsrListsStatus::Success;
    narrow.Set(0, 0xFFFFFFF0, 2);
    Check(state, "BASIC48 limits the complete MSR list to 32 bits including its last byte",
        accepted && narrow.Run() == NativeMsrListsStatus::InvalidControl && narrow.Empty() &&
            narrow.plan.failure_field == kVmcsFieldVmentryMsrLoadAddress);
    narrow.Set(0, 0x100000000ULL, 1);
    Check(state, "BASIC48 also rejects a list whose base alone exceeds 32 bits",
        narrow.Run() == NativeMsrListsStatus::InvalidControl && narrow.Empty());
    Fixture huge;
    huge.input.physical_address_bits = 32;
    huge.Set(0, 0, 0xFFFFFFFFULL);
    Check(state, "MSR list size arithmetic never truncates the 32 bit count product",
        huge.Run() == NativeMsrListsStatus::InvalidControl && huge.Empty());
}

void CheckCapacity(TestState& state) {
    bool capacity = true;
    for (u32 encoding = 0; encoding < 8; ++encoding) {
        const u32 expected = 512U * (encoding + 1U);
        Fixture fixture;
        fixture.input.vmx_misc = static_cast<u64>(encoding) << 25;
        fixture.Set(0, 0x1000, expected);
        capacity &= fixture.Run() == NativeMsrListsStatus::Success && fixture.plan.max_entries == expected &&
            fixture.plan.ranges[0].count == expected;
        fixture.Set(0, 0x1000, expected + 1U);
        capacity &= fixture.Run() == NativeMsrListsStatus::CapacityExceeded && fixture.Empty() &&
            fixture.plan.max_entries == expected && fixture.plan.failure_field == kVmcsFieldVmentryMsrLoadCount;
    }
    Check(state, "MSR list capacity uses all eight MISC encodings and never forwards counts beyond the recommendation", capacity);
    Fixture per_list;
    for (u32 kind = 0; kind < 3; ++kind) per_list.Set(kind, 0x1000, 512);
    Check(state, "the MSR list recommendation applies to each list instead of the combined total",
        per_list.Run() == NativeMsrListsStatus::Success && per_list.plan.ranges[2].count == 512);
    Fixture later;
    later.Set(0, 0x1000, 1);
    later.Set(2, 0x3000, 513);
    Check(state, "a later list capacity failure cannot publish an earlier valid descriptor",
        later.Run() == NativeMsrListsStatus::CapacityExceeded && later.Empty() &&
            later.plan.failure_field == kVmcsFieldExitMsrLoadCount);
    Fixture unknown;
    unknown.input.vmx_misc_known = false;
    unknown.Set(1, 0x2000, 1);
    Check(state, "unknown MSR list capacity remains unavailable and cannot turn into a guest control error",
        unknown.Run() == NativeMsrListsStatus::CapabilitiesUnavailable && unknown.Empty() &&
            unknown.plan.failure_field == kVmcsFieldExitMsrStoreCount);
}

void CheckFailures(TestState& state) {
    bool missing = true, count_width = true;
    for (u32 kind = 0; kind < 3; ++kind) {
        Fixture count;
        count.fields.erase(kCounts[kind]);
        missing &= count.Run() == NativeMsrListsStatus::SourceReadFailed && count.Empty() &&
            count.plan.failure_field == kCounts[kind];
        Fixture address;
        address.Set(kind, 0x1000, 1);
        address.fields.erase(kAddresses[kind]);
        missing &= address.Run() == NativeMsrListsStatus::SourceReadFailed && address.Empty() &&
            address.plan.failure_field == kAddresses[kind];
        Fixture wide;
        wide.Set(kind, 0x1000, 0x100000000ULL);
        count_width &= wide.Run() == NativeMsrListsStatus::InvalidControl && wide.Empty() &&
            wide.plan.failure_field == kCounts[kind];
    }
    Check(state, "missing MSR control fields preserve the exact backend failure field with no partial ranges", missing);
    Check(state, "MSR list count callbacks cannot smuggle nonzero upper 32 bits", count_width);
    Fixture changed;
    changed.Set(0, 0x1000, 1);
    const bool prepared = changed.Run() == NativeMsrListsStatus::Success;
    changed.fields.erase(kVmcsFieldExitMsrLoadCount);
    Check(state, "revalidation failure clears every descriptor from an earlier successful MSR list plan",
        prepared && changed.Run() == NativeMsrListsStatus::SourceReadFailed && changed.Empty() &&
            changed.plan.failure_field == kVmcsFieldExitMsrLoadCount);
    Fixture null_read;
    null_read.input.read12 = nullptr;
    Check(state, "MSR list validation rejects a missing source before reading any fields",
        null_read.Run() == NativeMsrListsStatus::InvalidInput && null_read.reads.empty() && null_read.Empty());
    bool invalid_bits = true;
    for (const u32 bits : {0U, 31U, 53U, 64U}) {
        Fixture fixture;
        fixture.input.physical_address_bits = bits;
        invalid_bits &= fixture.Run() == NativeMsrListsStatus::InvalidInput && fixture.reads.empty();
    }
    Check(state, "MSR list control parsing requires a supported physical width before arithmetic", invalid_bits);
}

}  // namespace

void RunNativeMsrListsContract(TestState& state) {
    CheckRanges(state);
    CheckCapacity(state);
    CheckFailures(state);
}

}  // namespace knhv_tests
