#pragma once

#include "knhv_cpu_policy.h"

namespace knhv {

constexpr u32 kKnhvHypervisorVendorLeaf = 0x40000000U;
constexpr u32 kKnhvHypervisorInterfaceLeaf = 0x40000001U;
constexpr u32 kKnhvHypervisorStatusLeaf = 0x40000002U;
constexpr u32 kKnhvHypervisorVendorWord = 0x56484E4BU;
constexpr u32 kKnhvHypervisorInterface = 0x31234E4BU;
constexpr u32 kKnhvHypervisorStatusVersion = 1U;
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
};

using ReadHypervisorCpuidFn = bool (*)(void*, u32, u32, CpuidResult&);

// preserve native features except VMX until L1 has a hardware nested-entry contract
inline bool ApplyKnhvHypervisorCpuid(u32 leaf, u32 subleaf, u32 logical_index,
                                    bool vmcs02_verified, CpuidResult& result) noexcept {
    if (leaf == 1U) {
        result.ecx = (result.ecx & ~kCpuidLeaf1EcxVmx) | kCpuidLeaf1EcxHypervisor;
        return true;
    }
    if (leaf < kKnhvHypervisorVendorLeaf || leaf > 0x400000FFU) return false;
    result = {};
    if (subleaf != 0) return true;
    if (leaf == kKnhvHypervisorVendorLeaf) {
        result = {kKnhvHypervisorStatusLeaf, kKnhvHypervisorVendorWord,
                  kKnhvHypervisorVendorWord, kKnhvHypervisorVendorWord};
    } else if (leaf == kKnhvHypervisorInterfaceLeaf) {
        result.eax = kKnhvHypervisorInterface;
    } else if (leaf == kKnhvHypervisorStatusLeaf) {
        result = {kKnhvHypervisorStatusVersion, logical_index,
                  vmcs02_verified ? kKnhvStatusVmcs02Verified : 0U, 0};
    }
    return true;
}

inline KnhvHypervisorStatus QueryKnhvHypervisorStatus(
    ReadHypervisorCpuidFn read, void* context, u32 expected_logical_index) {
    KnhvHypervisorStatus result;
    CpuidResult features{};
    if (read == nullptr || !read(context, 1, 0, features)) return result;
    if ((features.ecx & kCpuidLeaf1EcxHypervisor) == 0) {
        result.state = KnhvDiscoveryState::Absent;
        return result;
    }
    if (!read(context, kKnhvHypervisorVendorLeaf, 0, result.vendor)) return result;
    if (result.vendor.ebx != kKnhvHypervisorVendorWord ||
        result.vendor.ecx != kKnhvHypervisorVendorWord ||
        result.vendor.edx != kKnhvHypervisorVendorWord) {
        result.state = KnhvDiscoveryState::OtherHypervisor;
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
    result.state = KnhvDiscoveryState::Present;
    return result;
}

}  // namespace knhv
