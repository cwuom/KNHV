#include "test_support.h"

#include "knhv_nested_tsc.h"

namespace knhv_tests {
namespace {

constexpr std::uint64_t kOne = 0x1000000000000ULL;
constexpr std::uint32_t kScaling = knhv::kNestedTscControlScaling;
constexpr std::uint32_t kOffset = knhv::kNestedTscControlOffset;

void CheckSingleTransform(TestState& state) {
    struct Sample {
        const char* name;
        std::uint64_t source;
        std::uint64_t multiplier;
        std::uint64_t offset;
        std::uint32_t controls;
        std::uint64_t expected;
    };
    // literal expectations were calculated with independent arbitrary precision
    const Sample samples[] = {
        {"disabled controls ignore zero scaling and nonzero offset",
         17, 0, ~0ULL, 0, 17},
        {"Q48 identity preserves all source bits",
         ~0ULL, kOne, 0, kScaling, ~0ULL},
        {"Q48 fractional scale rounds down",
         5, kOne / 2, 0, kScaling, 2},
        {"disabled offset does not affect scaling",
         3, 2 * kOne, 77, kScaling, 6},
        {"disabled scaling permits zero multiplier",
         10, 0, 7, kOffset, 17},
        {"Q48 applies offset after the rounded scale",
         4, kOne / 2, 1, kScaling | kOffset, 3},
        {"TSC offset wraps at 64 bits",
         ~0ULL, kOne, 1, kScaling | kOffset, 0},
        {"negative offset bits use modular addition",
         10, kOne, ~4ULL, kOffset, 5},
        {"Q48 retains the low 64 bits of a wide product",
         ~0ULL, ~0ULL, 0, kScaling, 0xFFFFFFFFFFFE0000ULL},
        {"Q48 discards product bits above the architectural result",
         0x8000000000000000ULL, 0x8000000000000000ULL,
         0, kScaling, 0},
        {"Q48 fractional boundary retains its low bit",
         0xFFFFFFFFFFFFULL, 0x1000000000001ULL,
         0, kScaling, 0xFFFFFFFFFFFFULL},
        {"Q48 rounds a product below one tick down to zero",
         1, 0xFFFFFFFFFFFFULL, 0, kScaling, 0},
        {"Q48 wide product and offset match exact reference bits",
         0x123456789ABCDEF0ULL, 0xFEDCBA9876543210ULL,
         0x8877665544332211ULL, kScaling | kOffset,
         0x28823DD2B855457EULL},
        {"Q48 maximum product and offset both wrap",
         ~0ULL, ~0ULL, ~0ULL, kScaling | kOffset,
         0xFFFFFFFFFFFDFFFFULL},
    };
    for (const Sample& sample : samples) {
        const knhv::VmxTscTransform transform = {
            sample.multiplier, sample.offset, sample.controls, 0};
        std::uint64_t actual = 0x1234;
        Check(state, sample.name,
              knhv::EvaluateVmxTsc(&transform, sample.source, &actual) ==
                      knhv::NestedTscStatus::Success &&
                  actual == sample.expected);
    }

    knhv::VmxTscTransform transform = {kOne, 0, kOffset, 0};
    std::uint64_t before = 0;
    std::uint64_t after = 0;
    Check(state, "architectural TSC allows a legal backwards adjustment",
          knhv::EvaluateVmxTsc(&transform, 100, &before) ==
                  knhv::NestedTscStatus::Success &&
              (transform.offset = ~99ULL,
               knhv::EvaluateVmxTsc(&transform, 110, &after)) ==
                  knhv::NestedTscStatus::Success &&
              before == 100 && after == 10);
}

void CheckNestedTransform(TestState& state) {
    knhv::VmxTscTransform outer = {kOne / 2, 0, kScaling, 0};
    knhv::VmxTscTransform inner = {2 * kOne, 0, kScaling, 0};
    std::uint64_t value = 99;
    Check(state, "nested Q48 preserves the first rounding at an odd sample",
          knhv::EvaluateNestedTsc(&outer, &inner, 1, &value) ==
                  knhv::NestedTscStatus::Success && value == 0);
    Check(state, "nested Q48 does not replace two stages with unit scaling",
          knhv::EvaluateNestedTsc(&outer, &inner, 3, &value) ==
                  knhv::NestedTscStatus::Success && value == 2);
    outer = {0, ~0ULL, kOffset, 0};
    inner = {kOne / 2, 0, kScaling, 0};
    Check(state, "nested Q48 wraps the outer result before inner scaling",
          knhv::EvaluateNestedTsc(&outer, &inner, 2, &value) ==
                  knhv::NestedTscStatus::Success && value == 0);
    outer = {0, 7, kOffset, 0};
    inner = {0, ~4ULL, kOffset, 0};
    Check(state, "nested offset controls use each stage's effective scale",
          knhv::EvaluateNestedTsc(&outer, &inner, 10, &value) ==
                  knhv::NestedTscStatus::Success && value == 12);
}

void CheckPlan(TestState& state) {
    knhv::VmxTscTransform outer = {0, ~0ULL, 0, 0};
    knhv::VmxTscTransform inner = {kOne / 2, 7, kScaling | kOffset, 0};
    knhv::NestedTscPlan plan = {};
    std::uint64_t value = 0;
    Check(state, "identity outer plan supplies the exact inner hardware transform",
          knhv::BuildNestedTscPlan(&outer, &inner, &plan) ==
                  knhv::NestedTscStatus::Success &&
              plan.kind == knhv::NestedTscPlanKind::HardwareSingle &&
              knhv::EvaluateVmxTsc(&plan.hardware_transform, 5, &value) ==
                  knhv::NestedTscStatus::Success && value == 9);
    outer = {2 * kOne, ~0ULL, kScaling | kOffset, 0};
    inner = {kOne, 0, kScaling | kOffset, 0};
    Check(state, "identity inner plan supplies the exact outer hardware transform",
          knhv::BuildNestedTscPlan(&outer, &inner, &plan) ==
                  knhv::NestedTscStatus::Success &&
              plan.kind == knhv::NestedTscPlanKind::HardwareSingle &&
              knhv::EvaluateVmxTsc(&plan.hardware_transform, 3, &value) ==
                  knhv::NestedTscStatus::Success && value == 5);
    outer = {kOne / 2, 0, kScaling, 0};
    inner = {2 * kOne, 0, kScaling, 0};
    Check(state, "double rounding requests an exact software plan",
          knhv::BuildNestedTscPlan(&outer, &inner, &plan) ==
                  knhv::NestedTscStatus::Success &&
              plan.kind == knhv::NestedTscPlanKind::SoftwareExact &&
              knhv::EvaluateNestedTsc(&outer, &inner, 3, &value) ==
                  knhv::NestedTscStatus::Success && value == 2);
    outer = {kOne, 0, kScaling, 0};
    inner = {0, 33, 0, 0};
    Check(state, "identity hardware plan ignores disabled raw fields",
          knhv::BuildNestedTscPlan(&outer, &inner, &plan) ==
                  knhv::NestedTscStatus::Success &&
              plan.kind == knhv::NestedTscPlanKind::HardwareSingle &&
              knhv::EvaluateVmxTsc(&plan.hardware_transform, ~0ULL, &value) ==
                  knhv::NestedTscStatus::Success && value == ~0ULL);
}

void CheckOffsetOnlyInnerPlan(TestState& state) {
    using knhv::NestedTscPlanKind;
    using knhv::NestedTscStatus;
    struct Sample {
        const char* name;
        knhv::VmxTscTransform outer;
        knhv::VmxTscTransform inner;
        knhv::u64 multiplier;
        knhv::u64 offset;
        knhv::u32 controls;
    };
    const Sample samples[] = {
        {"TSC plan adds two offsets modulo 64 bits",
         {0, ~0ULL, kOffset, 0}, {0, 3, kOffset, 0}, kOne, 2, kOffset},
        {"TSC plan removes the offset control when offsets cancel",
         {0, ~0ULL, kOffset, 0}, {kOne, 1, kOffset | kScaling, 0}, kOne, 0, 0},
        {"TSC plan preserves the outer fractional scale and offset wrap",
         {kOne / 2, ~0ULL, kScaling | kOffset, 0}, {0, 3, kOffset, 0},
         kOne / 2, 2, kScaling | kOffset},
        {"TSC plan preserves a wide product when only scaling remains",
         {~0ULL, 7, kScaling | kOffset, 0}, {0, ~6ULL, kOffset, 0},
         ~0ULL, 0, kScaling},
        {"TSC plan takes the effective offset after disabled fields are resolved",
         {2 * kOne, 77, kScaling, 0}, {~0ULL, 5, kOffset, 0},
         2 * kOne, 5, kScaling | kOffset},
    };
    constexpr knhv::u64 ticks[] = {0, 1, 3, 0x8000000000000000ULL, ~0ULL - 1, ~0ULL};
    for (const auto& sample : samples) {
        knhv::NestedTscPlan plan{};
        const auto status = knhv::BuildNestedTscPlan(&sample.outer, &sample.inner, &plan);
        const auto& transform = plan.hardware_transform;
        Check(state, sample.name,
              status == NestedTscStatus::Success && plan.kind == NestedTscPlanKind::HardwareSingle &&
                  transform.multiplier_q48 == sample.multiplier && transform.offset == sample.offset &&
                  transform.controls == sample.controls && transform.reserved == 0);
        bool same_ticks = true;
        for (const auto source : ticks) {
            knhv::u64 planned = 0;
            knhv::u64 reference = 0;
            same_ticks = same_ticks &&
                knhv::EvaluateVmxTsc(&transform, source, &planned) == NestedTscStatus::Success &&
                knhv::EvaluateNestedTsc(&sample.outer, &sample.inner, source, &reference) ==
                    NestedTscStatus::Success && planned == reference;
        }
        Check(state, "single-stage TSC plan matches two-stage reference samples",
              same_ticks);
    }
}

void CheckInvalidInput(TestState& state) {
    knhv::VmxTscTransform valid = {kOne, 0, kScaling, 0};
    const knhv::VmxTscTransform invalid[] = {
        {0, 0, kScaling, 0},
        {kOne, 0, 1U << 31, 0},
        {kOne, 0, 0, 1},
    };
    for (const knhv::VmxTscTransform& transform : invalid) {
        std::uint64_t value = 123;
        knhv::NestedTscPlan plan = {};
        Check(state, "invalid TSC controls leave a single result untouched",
              knhv::EvaluateVmxTsc(&transform, 7, &value) ==
                      knhv::NestedTscStatus::Invalid && value == 123);
        Check(state, "invalid inner TSC controls leave a nested result untouched",
              knhv::EvaluateNestedTsc(&valid, &transform, 7, &value) ==
                      knhv::NestedTscStatus::Invalid && value == 123);
        Check(state, "invalid outer TSC controls cannot produce a plan",
              knhv::BuildNestedTscPlan(&transform, &valid, &plan) ==
                      knhv::NestedTscStatus::Invalid &&
                  plan.kind == knhv::NestedTscPlanKind::Invalid);
        Check(state, "invalid inner TSC controls cannot produce a plan",
              knhv::BuildNestedTscPlan(&valid, &transform, &plan) ==
                      knhv::NestedTscStatus::Invalid &&
                  plan.kind == knhv::NestedTscPlanKind::Invalid);
    }
    std::uint64_t value = 123;
    knhv::NestedTscPlan plan = {};
    Check(state, "single TSC evaluation rejects a null transform",
          knhv::EvaluateVmxTsc(nullptr, 7, &value) ==
              knhv::NestedTscStatus::Invalid && value == 123);
    Check(state, "single TSC evaluation rejects a null result",
          knhv::EvaluateVmxTsc(&valid, 7, nullptr) ==
              knhv::NestedTscStatus::Invalid);
    Check(state, "nested TSC evaluation rejects a null outer transform",
          knhv::EvaluateNestedTsc(nullptr, &valid, 7, &value) ==
              knhv::NestedTscStatus::Invalid && value == 123);
    Check(state, "nested TSC evaluation rejects a null inner transform",
          knhv::EvaluateNestedTsc(&valid, nullptr, 7, &value) ==
              knhv::NestedTscStatus::Invalid && value == 123);
    Check(state, "nested TSC evaluation rejects a null result",
          knhv::EvaluateNestedTsc(&valid, &valid, 7, nullptr) ==
              knhv::NestedTscStatus::Invalid);
    Check(state, "TSC planning rejects a null outer transform",
          knhv::BuildNestedTscPlan(nullptr, &valid, &plan) ==
              knhv::NestedTscStatus::Invalid);
    Check(state, "TSC planning rejects a null inner transform",
          knhv::BuildNestedTscPlan(&valid, nullptr, &plan) ==
              knhv::NestedTscStatus::Invalid);
    Check(state, "TSC planning rejects a null result",
          knhv::BuildNestedTscPlan(&valid, &valid, nullptr) ==
              knhv::NestedTscStatus::Invalid);
}

}  // namespace

void RunNestedTscModelContract(TestState& state) {
    CheckSingleTransform(state);
    CheckNestedTransform(state);
    CheckPlan(state);
    CheckOffsetOnlyInnerPlan(state);
    CheckInvalidInput(state);
}

}  // namespace knhv_tests
