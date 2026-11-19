#include "knhv_nested_tsc.h"

#include <intrin.h>

namespace knhv {
namespace {

constexpr u32 kTscFractionBits = 48U;
constexpr u32 kTscWordBits = 64U;

bool ResolveTransform(const VmxTscTransform* requested,
                      VmxTscTransform* effective) {
    if (requested == nullptr || requested->reserved != 0 ||
        (requested->controls & ~kNestedTscKnownControls) != 0) {
        return false;
    }
    const bool scaling =
        (requested->controls & kNestedTscControlScaling) != 0;
    if (scaling && requested->multiplier_q48 == 0) return false;
    *effective = {};
    effective->multiplier_q48 =
        scaling ? requested->multiplier_q48 : kNestedTscScaleOneQ48;
    effective->offset = (requested->controls & kNestedTscControlOffset) != 0
                            ? requested->offset : 0;
    if (effective->multiplier_q48 != kNestedTscScaleOneQ48) {
        effective->controls |= kNestedTscControlScaling;
    }
    if (effective->offset != 0) {
        effective->controls |= kNestedTscControlOffset;
    }
    return true;
}

u64 EvaluateEffective(const VmxTscTransform& effective, u64 source) {
    u64 high = 0;
    const u64 low = _umul128(source, effective.multiplier_q48, &high);
    // unsigned truncation preserves modulo semantics even for a wide product
    const u64 scaled =
        (high << (kTscWordBits - kTscFractionBits)) |
        (low >> kTscFractionBits);
    return scaled + effective.offset;
}

bool IsIdentity(const VmxTscTransform& effective) {
    return effective.multiplier_q48 == kNestedTscScaleOneQ48 &&
           effective.offset == 0;
}

}  // namespace

NestedTscStatus EvaluateVmxTsc(const VmxTscTransform* transform,
                               u64 physical_tsc, u64* guest_tsc) {
    VmxTscTransform effective = {};
    if (guest_tsc == nullptr || !ResolveTransform(transform, &effective)) {
        return NestedTscStatus::Invalid;
    }
    *guest_tsc = EvaluateEffective(effective, physical_tsc);
    return NestedTscStatus::Success;
}

NestedTscStatus EvaluateNestedTsc(const VmxTscTransform* outer,
                                  const VmxTscTransform* inner,
                                  u64 physical_tsc, u64* guest_tsc) {
    VmxTscTransform effective_outer = {};
    VmxTscTransform effective_inner = {};
    if (guest_tsc == nullptr ||
        !ResolveTransform(outer, &effective_outer) ||
        !ResolveTransform(inner, &effective_inner)) {
        return NestedTscStatus::Invalid;
    }
    const u64 intermediate = EvaluateEffective(effective_outer, physical_tsc);
    *guest_tsc = EvaluateEffective(effective_inner, intermediate);
    return NestedTscStatus::Success;
}

NestedTscStatus BuildNestedTscPlan(const VmxTscTransform* outer,
                                   const VmxTscTransform* inner,
                                   NestedTscPlan* plan) {
    VmxTscTransform effective_outer = {};
    VmxTscTransform effective_inner = {};
    if (plan == nullptr || !ResolveTransform(outer, &effective_outer) ||
        !ResolveTransform(inner, &effective_inner)) {
        return NestedTscStatus::Invalid;
    }
    NestedTscPlan candidate = {};
    if (IsIdentity(effective_outer)) {
        candidate.kind = NestedTscPlanKind::HardwareSingle;
        candidate.hardware_transform = effective_inner;
    } else if (effective_inner.multiplier_q48 == kNestedTscScaleOneQ48) {
        candidate.kind = NestedTscPlanKind::HardwareSingle;
        candidate.hardware_transform = effective_outer;
        auto& combined = candidate.hardware_transform;
        // both offsets follow the same rounding and wrap modulo 2^64
        combined.offset += effective_inner.offset;
        combined.controls =
            (combined.controls & kNestedTscControlScaling) |
            (combined.offset != 0 ? kNestedTscControlOffset : 0U);
    } else {
        candidate.kind = NestedTscPlanKind::SoftwareExact;
    }
    *plan = candidate;
    return NestedTscStatus::Success;
}

}  // namespace knhv
