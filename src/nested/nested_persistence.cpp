#include "nested_internal.h"

namespace knhv::nested_internal {
namespace {

constexpr u64 kVmcsRegionMagic = 0x3153434D56484E4BULL;
constexpr u32 kVmcsRegionVersion = 1;
constexpr u32 kVmcsRegionOffset = 8;

struct VmcsRegionImage {
    u64 magic;
    u32 version;
    u32 size;
    u64 checksum;
    u64 fields[kNestedVmcsFields];
};

static_assert(sizeof(VmcsRegionImage) + kVmcsRegionOffset <= kNestedPageSize,
    "virtual VMCS image must fit the advertised region");

u64 Checksum(const VmcsRegionImage& image) {
    u64 value = 14695981039346656037ULL;
    const auto* bytes = reinterpret_cast<const u8*>(image.fields);
    for (u32 index = 0; index < sizeof(image.fields); ++index)
        value = (value ^ bytes[index]) * 1099511628211ULL;
    return value;
}

bool ReadImage(const NestedVcpu& vcpu, u64 region, VmcsRegionImage& image,
    NativeOperandContext* operands) {
    if (operands == nullptr)
        return vcpu.memory.read != nullptr && vcpu.memory.read(vcpu.memory.context,
            region + kVmcsRegionOffset, &image, sizeof(image));
    if (operands->failed) return false;
    const bool success = operands->read_vmcs_region != nullptr &&
        operands->read_vmcs_region(operands->context, region + kVmcsRegionOffset, &image, sizeof(image));
    operands->failed = !success;
    return success;
}

bool WriteImage(const NestedVcpu& vcpu, u64 region, const VmcsRegionImage& image,
    NativeOperandContext* operands) {
    if (operands == nullptr)
        return vcpu.memory.write != nullptr && vcpu.memory.write(vcpu.memory.context,
            region + kVmcsRegionOffset, &image, sizeof(image));
    if (operands->failed) return false;
    const bool success = operands->write_vmcs_region != nullptr &&
        operands->write_vmcs_region(operands->context, region + kVmcsRegionOffset, &image, sizeof(image));
    operands->failed = !success;
    return success;
}

}  // namespace

VmcsRegionStorageStatus LoadVmcsRegion(const NestedVcpu& vcpu, u64 region,
    NestedVmcs12& vmcs, NativeOperandContext* operands) {
    VmcsRegionImage image{};
    if (!ReadImage(vcpu, region, image, operands)) return VmcsRegionStorageStatus::MemoryFailure;
    const bool stored = image.magic == kVmcsRegionMagic;
    if (stored && (image.version != kVmcsRegionVersion || image.size != sizeof(image) ||
        image.checksum != Checksum(image))) return VmcsRegionStorageStatus::InvalidImage;
    // only a successful complete read may replace an inactive cache slot
    vmcs = {};
    vmcs.region_gpa = region;
    vmcs.revision = vcpu.capabilities.vmx_revision & kNestedVmxRevisionMask;
    vmcs.allocated = 1;
    vmcs.state = Vmcs12State::Clear;
    if (stored) {
        for (u32 index = 0; index < kNestedVmcsFields; ++index) vmcs.fields[index] = image.fields[index];
        vmcs.dirty_groups = ~u64{0};
    }
    return VmcsRegionStorageStatus::Success;
}

VmcsRegionStorageStatus StoreVmcsRegion(const NestedVcpu& vcpu,
    const NestedVmcs12& vmcs, NativeOperandContext* operands) {
    VmcsRegionImage image{};
    image.magic = kVmcsRegionMagic;
    image.version = kVmcsRegionVersion;
    image.size = sizeof(image);
    for (u32 index = 0; index < kNestedVmcsFields; ++index) image.fields[index] = vmcs.fields[index];
    image.checksum = Checksum(image);
    // revision and abort indicator belong to the architectural first eight bytes
    return WriteImage(vcpu, vmcs.region_gpa, image, operands) ?
        VmcsRegionStorageStatus::Success : VmcsRegionStorageStatus::MemoryFailure;
}

}  // namespace knhv::nested_internal
