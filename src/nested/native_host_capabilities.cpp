#include "knhv_native_host12.h"

namespace knhv {
namespace {

constexpr u32 kTmeActivate = 0x982;
constexpr u32 kPerfCapabilities = 0x345;

bool ReadMsr(const NativeHost12CaptureSource& source, u32 msr, u64& value) {
    return source.read_msr != nullptr && source.read_msr(source.context, msr, value);
}

u64 LowMask(u32 count) { return count == 0 ? 0 : count == 32 ? 0xFFFFFFFFULL : (1ULL << count) - 1; }

void CapturePerf(const NativeHost12CaptureSource& source, u32 basic_max, u32 feature_ecx,
                 NativeHost12Capabilities& capabilities) {
    u32 registers[4]{};
    if (basic_max >= 0xA) source.cpuid(source.context, 0xA, 0, registers);
    const u32 version = registers[0] & 0xFFU;
    const u32 general_count = (registers[0] >> 8) & 0xFFU;
    const u32 fixed_count = registers[3] & 0x1FU;
    if (version == 0) { capabilities.perf_known = true; return; }
    if (version > 5 || general_count > 32 || fixed_count > 16 ||
        (version == 1 && fixed_count != 0) ||
        (version < 5 && registers[2] != 0) || (registers[2] & ~0xFFFFU) != 0) return;
    u64 perf = 0;
    if ((feature_ecx & (1U << 15)) != 0 && !ReadMsr(source, kPerfCapabilities, perf)) return;
    const u64 sparse = version >= 5 ? registers[2] : 0;
    capabilities.perf_allowed = LowMask(general_count) | ((LowMask(fixed_count) | sparse) << 32);
    if ((perf & (1U << 15)) != 0) capabilities.perf_allowed |= 1ULL << 48;
    capabilities.perf_known = true;
}

bool CaptureAddress(const NativeHost12CaptureSource& source, u32 features,
                    NativeHost12Snapshot& snapshot) {
    auto& capabilities = snapshot.capabilities;
    u32 registers[4]{};
    source.cpuid(source.context, 0x80000000, 0, registers);
    if (registers[0] < 0x80000008) return false;
    source.cpuid(source.context, 0x80000008, 0, registers);
    snapshot.raw_physical_bits = registers[0] & 0xFFU;
    capabilities.linear_bits = (registers[0] >> 8) & 0xFFU;
    if (snapshot.raw_physical_bits < 32 || snapshot.raw_physical_bits > 52 ||
        (capabilities.linear_bits != 48 && capabilities.linear_bits != 57)) return false;
    if ((features & (1U << 13)) != 0 && !ReadMsr(source, kTmeActivate, snapshot.tme_activate)) return false;
    // MAXPHYADDR follows the configured reservation, not the encryption enable bit
    const u32 reserved = (snapshot.tme_activate & 1U) != 0 ?
        static_cast<u32>((snapshot.tme_activate >> 36) & 0xFU) : 0;
    if (reserved > snapshot.raw_physical_bits - 32) return false;
    capabilities.physical_bits = snapshot.raw_physical_bits - reserved;
    source.cpuid(source.context, 0x80000001, 0, registers);
    snapshot.tsc_aux_available = (registers[3] & (1U << 27)) != 0;
    if ((registers[3] & (1U << 29)) == 0) return false;
    capabilities.efer_allowed = (1ULL << 8) | (1ULL << 10);
    if ((registers[3] & (1U << 11)) != 0) capabilities.efer_allowed |= 1;
    if ((registers[3] & (1U << 20)) != 0) capabilities.efer_allowed |= 1ULL << 11;
    return true;
}

}  // namespace

bool CollectNativeHost12Capabilities(const NativeHost12CaptureSource& source,
    u64 generation, u32 logical_index, NativeHost12Snapshot& snapshot) {
    snapshot = {};
    if (source.cpuid == nullptr || generation == 0 || logical_index == ~u32{0}) return false;
    snapshot.generation = generation;
    snapshot.logical_index = logical_index;
    u32 registers[4]{};
    source.cpuid(source.context, 0, 0, registers);
    const u32 basic_max = registers[0];
    if (basic_max < 1) return false;
    source.cpuid(source.context, 1, 0, registers);
    const u32 feature_ecx = registers[2];
    snapshot.vmx_misc_known = (feature_ecx & (1U << 5)) != 0 && ReadMsr(source, 0x485, snapshot.vmx_misc);
    if (basic_max >= 0xD && (feature_ecx & (1U << 26)) != 0) {
        source.cpuid(source.context, 0xD, 1, registers);
        snapshot.xss_available = (registers[0] & (1U << 3)) != 0;
        if (snapshot.xss_available) snapshot.xss_arch_mask = registers[2] | (static_cast<u64>(registers[3]) << 32);
    }
    u32 structured[4]{};
    if (basic_max >= 7) source.cpuid(source.context, 7, 0, structured);
    snapshot.capabilities.bus_lock_detect = (structured[2] & (1U << 24)) != 0;
    snapshot.capabilities.cet_ss = (structured[2] & (1U << 7)) != 0;
    snapshot.capabilities.cet_ibt = (structured[3] & (1U << 20)) != 0;
    if (!CaptureAddress(source, structured[2], snapshot)) return false;
    snapshot.tsc_aux_available |= (structured[2] & (1U << 22)) != 0;
    CapturePerf(source, basic_max, feature_ecx, snapshot.capabilities);
    snapshot.ready = true;
    return true;
}

}  // namespace knhv
