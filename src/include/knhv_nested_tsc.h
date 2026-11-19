#pragma once

#include "knhv_abi.h"

namespace knhv {

constexpr u64 kNestedTscScaleOneQ48 = 1ULL << 48;
// these flags describe resolved controls rather than raw VMCS control bits
// a VMCS encoder must also enable TSC offsetting when it enables scaling
constexpr u32 kNestedTscControlScaling = 1U << 0;
constexpr u32 kNestedTscControlOffset = 1U << 1;
constexpr u32 kNestedTscKnownControls =
    kNestedTscControlScaling | kNestedTscControlOffset;

struct VmxTscTransform {
    u64 multiplier_q48;
    u64 offset;
    u32 controls;
    u32 reserved;
};

enum class NestedTscStatus : u32 {
    Success = 0,
    Invalid = 1,
};

enum class NestedTscPlanKind : u32 {
    Invalid = 0,
    HardwareSingle = 1,
    SoftwareExact = 2,
};

struct NestedTscPlan {
    NestedTscPlanKind kind;
    VmxTscTransform hardware_transform;
};

NestedTscStatus EvaluateVmxTsc(const VmxTscTransform* transform,
                               u64 physical_tsc, u64* guest_tsc);
NestedTscStatus EvaluateNestedTsc(const VmxTscTransform* outer,
                                  const VmxTscTransform* inner,
                                  u64 physical_tsc, u64* guest_tsc);
// a unit inner scale lets both offsets follow the same rounding in a single transform
// software plans use both caller-owned transforms through EvaluateNestedTsc
NestedTscStatus BuildNestedTscPlan(const VmxTscTransform* outer,
                                   const VmxTscTransform* inner,
                                   NestedTscPlan* plan);

}  // namespace knhv
