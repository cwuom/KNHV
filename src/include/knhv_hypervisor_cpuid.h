#pragma once

#include "knhv_cpu_policy.h"

namespace knhv {

constexpr u32 kKnhvHypervisorVendorLeaf = 0x40000000U;
constexpr u32 kKnhvHypervisorInterfaceLeaf = 0x40000001U;
constexpr u32 kKnhvHypervisorStatusLeaf = 0x40000002U;
constexpr u32 kKnhvHypervisorEngineLeaf = 0x40000003U;
constexpr u32 kKnhvHypervisorVendorWord = 0x56484E4BU;
constexpr u32 kKnhvHypervisorInterface = 0x31234E4BU;
constexpr u32 kKnhvHypervisorStatusVersion = 1U;
constexpr u32 kKnhvHypervisorEngineVersion = 1U;
constexpr u32 kKnhvEngineAvailable = 1U << 16;
// this bit proves only a local VMCS selection and restoration check, never L2 entry
constexpr u32 kKnhvStatusVmcs02Verified = 1U << 0;

enum class KnhvDiscoveryState : u32 {
    ReadFailed, Absent, OtherHypervisor, UnsupportedInterface, InvalidStatus, Present
};

struct KnhvHypervisorStatus {
    KnhvDiscoveryState state = KnhvDiscoveryState::ReadFailed;
    CpuidResult vendor{};
    CpuidResult interface_id{};
    CpuidResult status{};
    CpuidResult engine{};
    bool nested_engine_available = false;
    u64 nested_engine_generation = 0;
};

using ReadHypervisorCpuidFn = bool (*)(void*, u32, u32, CpuidResult&);

// VMX requires a published engine generation; all other native flags are preserved
inline bool ApplyKnhvHypervisorCpuid(u32 leaf, u32 subleaf, u32 logical_index,
                                    bool vmcs02_verified, CpuidResult& result,
                                    bool nested_engine_available = false,
                                    u64 nested_engine_generation = 0) noexcept {
    const bool engine_available = nested_engine_available && nested_engine_generation != 0;
    if (leaf == 1U) {
        result.ecx = (result.ecx & ~kCpuidLeaf1EcxVmx) |
                     (engine_available ? kCpuidLeaf1EcxVmx : 0U);
        return true;
    }
    if (leaf < kKnhvHypervisorVendorLeaf || leaf > 0x400000FFU) return false;
    result = {};
    if (subleaf != 0) return true;
    if (leaf == kKnhvHypervisorVendorLeaf) {
        result = {kKnhvHypervisorEngineLeaf, kKnhvHypervisorVendorWord,
                  kKnhvHypervisorVendorWord, kKnhvHypervisorVendorWord};
    } else if (leaf == kKnhvHypervisorInterfaceLeaf) {
        result.eax = kKnhvHypervisorInterface;
    } else if (leaf == kKnhvHypervisorStatusLeaf) {
        result = {kKnhvHypervisorStatusVersion, logical_index,
                  vmcs02_verified ? kKnhvStatusVmcs02Verified : 0U, 0};
    } else if (leaf == kKnhvHypervisorEngineLeaf) {
        const u64 generation = engine_available ? nested_engine_generation : 0;
        result = {kKnhvHypervisorEngineVersion |
                      (engine_available ? kKnhvEngineAvailable : 0U),
                  logical_index, static_cast<u32>(generation),
                  static_cast<u32>(generation >> 32)};
    }
    return true;
}

inline KnhvHypervisorStatus QueryKnhvHypervisorStatus(
    ReadHypervisorCpuidFn read, void* context, u32 expected_logical_index) {
    KnhvHypervisorStatus result;
    CpuidResult features{};
    if (read == nullptr || !read(context, 1, 0, features)) return result;
    if (!read(context, kKnhvHypervisorVendorLeaf, 0, result.vendor)) return result;
    if (result.vendor.ebx != kKnhvHypervisorVendorWord ||
        result.vendor.ecx != kKnhvHypervisorVendorWord ||
        result.vendor.edx != kKnhvHypervisorVendorWord) {
        result.state = (features.ecx & kCpuidLeaf1EcxHypervisor) != 0
                           ? KnhvDiscoveryState::OtherHypervisor
                           : KnhvDiscoveryState::Absent;
        return result;
    }
    result.state = KnhvDiscoveryState::UnsupportedInterface;
    if (result.vendor.eax < kKnhvHypervisorInterfaceLeaf ||
        result.vendor.eax > 0x400000FFU) return result;
    result.state = KnhvDiscoveryState::ReadFailed;
    if (!read(context, kKnhvHypervisorInterfaceLeaf, 0, result.interface_id)) return result;
    result.state = KnhvDiscoveryState::UnsupportedInterface;
    if (result.interface_id.eax != kKnhvHypervisorInterface || result.interface_id.ebx != 0 ||
        result.interface_id.ecx != 0 || result.interface_id.edx != 0 ||
        result.vendor.eax < kKnhvHypervisorStatusLeaf) return result;
    result.state = KnhvDiscoveryState::ReadFailed;
    if (!read(context, kKnhvHypervisorStatusLeaf, 0, result.status)) return result;
    result.state = KnhvDiscoveryState::InvalidStatus;
    if (result.status.eax != kKnhvHypervisorStatusVersion ||
        result.status.ebx != expected_logical_index ||
        (result.status.ecx & ~kKnhvStatusVmcs02Verified) != 0 || result.status.edx != 0) return result;
    if (result.vendor.eax >= kKnhvHypervisorEngineLeaf) {
        result.state = KnhvDiscoveryState::ReadFailed;
        if (!read(context, kKnhvHypervisorEngineLeaf, 0, result.engine)) return result;
        result.state = KnhvDiscoveryState::InvalidStatus;
        if ((result.engine.eax & ~kKnhvEngineAvailable) != kKnhvHypervisorEngineVersion ||
            result.engine.ebx != expected_logical_index) return result;
        const bool available = (result.engine.eax & kKnhvEngineAvailable) != 0;
        const u64 generation = result.engine.ecx | (static_cast<u64>(result.engine.edx) << 32);
        if (available != (generation != 0)) return result;
        result.nested_engine_available = available;
        result.nested_engine_generation = generation;
    }
    result.state = KnhvDiscoveryState::Present;
    return result;
}

}  // namespace knhv
