#include "knhv_native_msr_lists.h"

namespace knhv {
namespace {

constexpr u32 kCounts[] = {kVmcsFieldVmentryMsrLoadCount, kVmcsFieldExitMsrStoreCount,
                           kVmcsFieldExitMsrLoadCount};
constexpr u32 kAddresses[] = {kVmcsFieldVmentryMsrLoadAddress, kVmcsFieldVmexitMsrStoreAddress,
                              kVmcsFieldVmexitMsrLoadAddress};
constexpr u64 kEntryBytes = 16;

struct Validator {
    const NativeMsrListsInput& input;
    NativeMsrListsPlan& result;
    NativeMsrListsPlan candidate{};
    u64 limit;

    bool Fail(NativeMsrListsStatus status, u32 field) {
        result.status = status;
        result.failure_field = field;
        return false;
    }
    bool Read(u32 field, u64& value) {
        return input.read12(input.context, field, value) || Fail(NativeMsrListsStatus::SourceReadFailed, field);
    }
    bool Range(u32 kind) {
        u64 count = 0, address = 0;
        if (!Read(kCounts[kind], count)) return false;
        if (count > 0xFFFFFFFFULL) return Fail(NativeMsrListsStatus::InvalidControl, kCounts[kind]);
        if (count == 0) return true;
        if (!Read(kAddresses[kind], address)) return false;
        const u64 bytes = count * kEntryBytes;
        if ((address & 15U) != 0 || address >= limit || bytes > limit - address)
            return Fail(NativeMsrListsStatus::InvalidControl, kAddresses[kind]);
        candidate.ranges[kind] = {address, static_cast<u32>(count)};
        return true;
    }
    bool Capacity() {
        if (input.vmx_misc_known)
            result.max_entries = 512U * (static_cast<u32>((input.vmx_misc >> 25) & 7U) + 1U);
        for (u32 kind = 0; kind < kNativeMsrListKinds; ++kind) {
            const u32 count = candidate.ranges[kind].count;
            if (count == 0) continue;
            if (!input.vmx_misc_known) return Fail(NativeMsrListsStatus::CapabilitiesUnavailable, kCounts[kind]);
            if (count > result.max_entries) return Fail(NativeMsrListsStatus::CapacityExceeded, kCounts[kind]);
        }
        candidate.max_entries = result.max_entries;
        return true;
    }
    void Run() {
        for (u32 kind = 0; kind < kNativeMsrListKinds; ++kind) if (!Range(kind)) return;
        if (!Capacity()) return;
        candidate.status = NativeMsrListsStatus::Success;
        result = candidate;
    }
};

}  // namespace

NativeMsrListsStatus ValidateNativeMsrLists(const NativeMsrListsInput& input, NativeMsrListsPlan& plan) {
    plan = {};
    if (input.read12 == nullptr || input.physical_address_bits < 32 || input.physical_address_bits > 52)
        return plan.status;
    const u32 bits = (input.vmx_basic & (1ULL << 48)) != 0 ? 32U : input.physical_address_bits;
    Validator validator{input, plan, {}, 1ULL << bits};
    validator.Run();
    return plan.status;
}

}  // namespace knhv
