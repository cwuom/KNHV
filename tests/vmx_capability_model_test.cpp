#include "test_support.h"

#include "knhv_vmx_capability.h"
#include "knhv_nested_runtime.h"
#include "knhv_vmx_probe_preflight.h"
#include "knhv_vmx_probe_timer.h"

namespace knhv_tests {
namespace {

knhv::VmxControlCapability PairCapability(std::uint32_t mandatory,
                                           std::uint32_t allowed) {
    knhv::VmxControlCapability capability = {};
    capability.size = sizeof(capability);
    capability.version = knhv::kVmxCapabilityContractVersion;
    capability.encoding = static_cast<std::uint32_t>(
        knhv::VmxControlEncoding::Pair32);
    capability.mandatory_one = mandatory;
    capability.allowed_one = allowed;
    return capability;
}

knhv::VmxControlCapability TertiaryCapability(std::uint64_t allowed) {
    knhv::VmxControlCapability capability = {};
    capability.size = sizeof(capability);
    capability.version = knhv::kVmxCapabilityContractVersion;
    capability.encoding = static_cast<std::uint32_t>(
        knhv::VmxControlEncoding::AllowedOne64);
    capability.allowed_one = allowed;
    return capability;
}

knhv::VmxCapabilitySample MakeSample(std::uint32_t index) {
    knhv::VmxCapabilitySample sample = {};
    sample.size = sizeof(sample);
    sample.version = knhv::kVmxCapabilityContractVersion;
    sample.logical_index = index;
    sample.processor_group = 0;
    sample.processor_number = index;
    sample.status = knhv::kVmxCapabilitySampleCollected;
    sample.generation = 9;
    sample.vmx_basic = 1 | knhv::kVmxBasicTrueControls |
                       (4096ULL << 32) | (6ULL << 50);
    sample.feature_control = knhv::kVmxFeatureControlLock |
                             knhv::kVmxFeatureControlVmxonOutsideSmx;
    sample.ept_vpid_cap = knhv::kVmxEptVpidCapBasicEpt |
                          knhv::kVmxEptVpidCapFullInvept |
                          knhv::kVmxEptVpidCapFullInvvpid;
    sample.pin_controls = PairCapability(0, 0xFFFFFFFFU);
    sample.primary_controls = PairCapability(
        0, 0xFFFFFFFFU);
    sample.secondary_controls = PairCapability(
        0, 0xFFFFFFFFU);
    sample.tertiary_controls = TertiaryCapability(~0ULL);
    sample.exit_controls = PairCapability(0, 0xFFFFFFFFU);
    sample.entry_controls = PairCapability(0, 0xFFFFFFFFU);
    sample.cr0_fixed0 = 0;
    sample.cr0_fixed1 = ~0ULL;
    sample.cr4_fixed0 = 0;
    sample.cr4_fixed1 = ~0ULL;
    return sample;
}

knhv::VmxControlSet MakeRequest() {
    knhv::VmxControlSet request = {};
    request.size = sizeof(request);
    request.version = knhv::kVmxCapabilityContractVersion;
    request.primary_controls = knhv::kVmxPrimaryActivateSecondary |
                               knhv::kVmxPrimaryActivateTertiary;
    request.secondary_controls = knhv::kVmxSecondaryEnableEpt |
                                 knhv::kVmxSecondaryEnableVpid |
                                 knhv::kVmxSecondaryEnableTscScaling;
    request.tertiary_controls = 1ULL;
    return request;
}

void CheckProbeTimerCapability(TestState& state) {
    const auto sample = MakeSample(3);
    knhv::VmxProbeTimerCapability capability = {};
    Check(state, "probe timer capability decodes the physical CPU rate and identity",
          knhv::DecodeVmxProbeTimerCapability(sample, (1ULL << 14U) | 5U, capability) &&
              capability.rate_shift == 5 && capability.logical_index == sample.logical_index &&
              capability.generation == sample.generation);
    Check(state, "a timer rate shift of zero is valid",
          knhv::DecodeVmxProbeTimerCapability(sample, 0, capability) &&
              capability.rate_shift == 0);
    auto unavailable = sample;
    unavailable.pin_controls.allowed_one &= ~knhv::kVmxPinActivatePreemptionTimer;
    Check(state, "timer sampling clears stale data when the pin control is unavailable",
          !knhv::DecodeVmxProbeTimerCapability(unavailable, 5, capability) &&
              capability.generation == 0);
    auto invalid = sample;
    invalid.feature_control = 0;
    Check(state, "timer sampling requires a VMX-ready feature-control sample",
          !knhv::DecodeVmxProbeTimerCapability(invalid, 5, capability));
}

void CheckProbeTimerBudget(TestState& state) {
    const knhv::VmxProbeTimerCapability capability{9, 3, 5};
    const knhv::VmxProbeTimerRequest request{11, 9, 1, 97, 3, 0};
    knhv::VmxProbeTimerPlan plan = {};
    Check(state, "probe budget rounds down in physical TSC ticks",
          knhv::BuildVmxProbeTimerPlan(capability, request, plan) &&
              plan.initial_count == 3 && plan.bounded_tsc_ticks == 96 &&
              plan.required_pin_controls == knhv::kVmxPinActivatePreemptionTimer &&
              plan.request.session_id == request.session_id &&
              plan.request.capability_generation == request.capability_generation &&
              plan.request.logical_index == request.logical_index);
    auto resumed = request;
    resumed.entry_sequence = 2;
    resumed.budget_tsc_ticks = 64;
    Check(state, "resuming a probe prepares a new entry budget",
          knhv::BuildVmxProbeTimerPlan(capability, resumed, plan) &&
              plan.request.entry_sequence == 2 && plan.initial_count == 2 &&
              plan.bounded_tsc_ticks == resumed.budget_tsc_ticks);
    plan.request.entry_sequence = 3;
    Check(state, "refreshing a plan can reuse its request storage",
          knhv::BuildVmxProbeTimerPlan(capability, plan.request, plan) &&
              plan.request.entry_sequence == 3 && plan.initial_count == 2);
    resumed.budget_tsc_ticks = 63;
    Check(state, "a probe budget that rounds down to one invalidates the previous plan",
          !knhv::BuildVmxProbeTimerPlan(capability, resumed, plan) &&
              plan.initial_count == 0 && plan.required_pin_controls == 0 &&
              plan.request.entry_sequence == 0);
    auto boundary = request;
    boundary.budget_tsc_ticks = (0xFFFFFFFFULL << 5U) | 31U;
    Check(state, "the largest representable nonzero probe counter is retained",
          knhv::BuildVmxProbeTimerPlan(capability, boundary, plan) &&
              plan.initial_count == 0xFFFFFFFFU &&
              plan.bounded_tsc_ticks == (0xFFFFFFFFULL << 5U));
    ++boundary.budget_tsc_ticks;
    Check(state, "an unrepresentable probe budget is rejected",
          !knhv::BuildVmxProbeTimerPlan(capability, boundary, plan) &&
              plan.bounded_tsc_ticks == 0);
    boundary.budget_tsc_ticks = 1;
    Check(state, "a zero rate shift still rejects a one-count probe budget",
          !knhv::BuildVmxProbeTimerPlan({9, 3, 0}, boundary, plan) &&
              plan.initial_count == 0 && plan.bounded_tsc_ticks == 0);
    boundary.budget_tsc_ticks = 2;
    Check(state, "a zero rate shift keeps the minimum supported count",
          knhv::BuildVmxProbeTimerPlan({9, 3, 0}, boundary, plan) &&
              plan.initial_count == 2 && plan.bounded_tsc_ticks == 2);
    boundary.budget_tsc_ticks = (0xFFFFFFFFULL << 31U) | 0x7FFFFFFFULL;
    Check(state, "the largest rate shift keeps a bounded countdown",
          knhv::BuildVmxProbeTimerPlan({9, 3, 31}, boundary, plan) &&
              plan.initial_count == 0xFFFFFFFFU &&
              plan.bounded_tsc_ticks == (0xFFFFFFFFULL << 31U));
    boundary.budget_tsc_ticks = ~0ULL;
    Check(state, "even the largest rate shift rejects an overflowing count",
          !knhv::BuildVmxProbeTimerPlan({9, 3, 31}, boundary, plan) &&
              plan.initial_count == 0);
}

void CheckProbeTimerIdentity(TestState& state) {
    const knhv::VmxProbeTimerCapability capability{9, 3, 5};
    const knhv::VmxProbeTimerRequest request{11, 9, 1, 96, 3, 0};
    knhv::VmxProbeTimerPlan plan = {};
    auto invalid = request;
    ++invalid.logical_index;
    Check(state, "a probe timer observation is scoped to its CPU",
          !knhv::BuildVmxProbeTimerPlan(capability, invalid, plan));
    invalid = request;
    --invalid.capability_generation;
    Check(state, "a previous capability generation cannot arm the probe timer",
          !knhv::BuildVmxProbeTimerPlan(capability, invalid, plan));
    invalid = request;
    invalid.guest_activity_state = 3;
    Check(state, "the isolated timer plan requires an active guest",
          !knhv::BuildVmxProbeTimerPlan(capability, invalid, plan));
    invalid = request;
    invalid.entry_sequence = 0;
    Check(state, "a timer budget must be tied to an entry attempt",
          !knhv::BuildVmxProbeTimerPlan(capability, invalid, plan));
    invalid = request;
    invalid.session_id = 0;
    Check(state, "an unidentified session cannot prepare a timer budget",
          !knhv::BuildVmxProbeTimerPlan(capability, invalid, plan));
    Check(state, "missing or invalid timer capabilities cannot prepare a budget",
          !knhv::BuildVmxProbeTimerPlan({}, request, plan) &&
              !knhv::BuildVmxProbeTimerPlan({9, 3, 32}, request, plan));
}

void CheckControlEncoding(TestState& state) {
    auto capability = PairCapability(0x2U, 0x7U);
    Check(state, "VMX pair capability accepts mandatory-one bits",
          knhv::IsVmxControlCapabilityValid(&capability));
    std::uint64_t normalized = 0;
    Check(state, "VMX control normalization adds mandatory bits",
          knhv::NormalizeVmxControlValue(&capability, 0x4, &normalized) &&
              normalized == 0x6 &&
              knhv::IsVmxControlValueAllowed(&capability, normalized));
    Check(state, "VMX pair capability rejects high requested bits",
          !knhv::NormalizeVmxControlValue(&capability, 1ULL << 32,
                                          &normalized));
    auto impossible = PairCapability(0x8U, 0x7U);
    Check(state, "VMX capability rejects mandatory bits outside allowed mask",
          !knhv::IsVmxControlCapabilityValid(&impossible));
    auto tertiary = TertiaryCapability(1ULL << 42);
    Check(state, "VMX tertiary capability uses the 64-bit allowed mask",
          knhv::NormalizeVmxControlValue(&tertiary, 1ULL << 42,
                                         &normalized) &&
              normalized == (1ULL << 42));
    tertiary.mandatory_one = 1;
    Check(state, "VMX tertiary capability rejects mandatory bits",
          !knhv::IsVmxControlCapabilityValid(&tertiary));
}

void CheckProbeCapabilityGaps(TestState& state) {
    using namespace knhv;
    auto sample = MakeSample(3);
    VmxProbeTimerCapability timer{9, 3, 5};
    VmxProbeAddressSample address{9, 3, 46, VmxProbeNxState::Supported};
    const auto gaps = [&] { return ClassifyVmxProbeCapabilityGaps(sample, timer, address, 9, 3); };
    Check(state, "probe preflight accepts matching EPT, timer and mode capabilities",
          gaps() == 0);
    sample.primary_controls.mandatory_one |= 1U << 28U;
    Check(state, "an unprepared mandatory MSR bitmap prevents probe eligibility",
          gaps() == kVmxProbeGapControlProfile);
    sample = MakeSample(3);
    sample.entry_controls.allowed_one &= ~(1U << 15U);
    Check(state, "IA-32e capability alone does not supply the guest EFER control",
          gaps() == kVmxProbeGapControlProfile);
    sample = MakeSample(3);
    Check(state, "missing samples report unavailable instead of hardware feature loss",
          ClassifyVmxProbeCapabilityGaps({}, timer, address, 9, 3) == kVmxProbeGapSampleUnavailable);
    Check(state, "probe preflight requires the selected CPU and sampling generation",
          ClassifyVmxProbeCapabilityGaps(sample, timer, address, 9, 4) == kVmxProbeGapSampleIdentity &&
              ClassifyVmxProbeCapabilityGaps(sample, timer, address, 10, 3) == kVmxProbeGapSampleIdentity);

    sample.feature_control &= ~kVmxFeatureControlVmxonOutsideSmx;
    Check(state, "probe preflight reports blocked firmware VMX control",
          gaps() == kVmxProbeGapFeatureControl);
    sample = MakeSample(3);
    sample.primary_controls.allowed_one &= ~kVmxPrimaryActivateSecondary;
    Check(state, "probe EPT needs the primary control that activates secondary controls",
          gaps() == kVmxProbeGapEpt);
    sample = MakeSample(3);
    sample.ept_vpid_cap &= ~kVmxEptVpidCapEptWriteBack;
    sample.ept_vpid_cap &= ~kVmxEptVpidCapInveptSingleContext;
    Check(state, "preflight preserves independent EPT and single-context invalidation gaps",
          gaps() == (kVmxProbeGapEpt | kVmxProbeGapSingleContextInvept));
    sample = MakeSample(3);
    sample.ept_vpid_cap &= ~kVmxEptVpidCapInveptAllContext;
    Check(state, "the private probe preflight accepts single-context invalidation alone",
          gaps() == 0);

    sample.pin_controls.allowed_one &= ~kVmxPinActivatePreemptionTimer;
    Check(state, "preflight distinguishes timer control from a missing timer sample",
          gaps() == kVmxProbeGapTimerControl);
    sample = MakeSample(3);
    timer = {9, 4, 5};
    Check(state, "preflight rejects a timer observation from another CPU",
          gaps() == kVmxProbeGapTimerObservation);
    timer = {8, 3, 5};
    Check(state, "preflight rejects a timer observation from another generation",
          gaps() == kVmxProbeGapTimerObservation);
    timer = {9, 3, 32};
    Check(state, "preflight rejects an invalid timer shift",
          gaps() == kVmxProbeGapTimerObservation);
    timer = {9, 3, 0};
    sample.entry_controls.allowed_one &= ~(1U << 9);
    Check(state, "preflight reports missing IA-32e guest entry separately",
          gaps() == kVmxProbeGapGuestIa32e);
    sample.exit_controls.allowed_one &= ~(1U << 9);
    Check(state, "preflight also reports missing IA-32e host exit",
          gaps() == (kVmxProbeGapGuestIa32e | kVmxProbeGapHostIa32e));

    sample = MakeSample(3);
    address = {8, 3, 46, VmxProbeNxState::Supported};
    Check(state, "a stale address observation cannot select a CPU for the private probe",
          gaps() == kVmxProbeGapAddressObservation);
    address = {9, 4, 46, VmxProbeNxState::Supported};
    Check(state, "address width from another CPU does not qualify the selected CPU",
          gaps() == kVmxProbeGapAddressObservation);
    address = {9, 3, 0, VmxProbeNxState::Unknown};
    Check(state, "missing NX and address width are recorded as independent gaps",
          gaps() == (kVmxProbeGapNxObservation | kVmxProbeGapPhysicalWidth));
    address = {9, 3, 46, VmxProbeNxState::Unsupported};
    Check(state, "an enumerated absence of NX is distinct from a missing sample",
          gaps() == kVmxProbeGapNxUnsupported);
}

void CheckProbeControlPlan(TestState& state) {
    using namespace knhv;
    auto sample = MakeSample(3);
    sample.pin_controls.mandatory_one = 1U << 1U;
    sample.primary_controls.mandatory_one = 1U << 6U;
    sample.exit_controls.mandatory_one = 1U << 8U;
    sample.entry_controls.mandatory_one = 1U << 12U;
    VmxProbeControlPlan plan{};
    Check(state, "probe control selection binds the fixed profile and reserved bits to the CPU",
          BuildVmxProbeControlPlan(sample, 9, 3, plan) &&
              plan.generation == 9 && plan.logical_index == 3 &&
              plan.controls.pin_controls == ((1U << 0U) | (1U << 1U) | (1U << 3U) |
                                             kVmxPinActivatePreemptionTimer) &&
              plan.controls.primary_controls == (kVmxPrimaryActivateSecondary |
                  (1U << 6U) | (1U << 7U) | (1U << 24U)) &&
              plan.controls.secondary_controls == kVmxSecondaryEnableEpt &&
              plan.controls.entry_controls == ((1U << 2U) | (1U << 9U) | (1U << 12U) | (1U << 15U)) &&
              plan.controls.exit_controls == ((1U << 2U) | (1U << 8U) | (1U << 9U) | (1U << 21U)) &&
              plan.controls.tertiary_controls == 0);
    const auto previous = plan;
    const auto rejects = [&](const VmxCapabilitySample& capability, u64 generation, u32 cpu) {
        plan = previous;
        return !BuildVmxProbeControlPlan(capability, generation, cpu, plan) &&
               plan.generation == 0 && plan.logical_index == 0 && plan.controls.size == 0 &&
               plan.controls.pin_controls == 0 && plan.controls.primary_controls == 0 &&
               plan.controls.secondary_controls == 0 && plan.controls.exit_controls == 0 &&
               plan.controls.entry_controls == 0 && plan.controls.tertiary_controls == 0;
    };
    Check(state, "a probe control plan cannot be reused for another CPU or generation",
          rejects(sample, 9, 4) && rejects(sample, 10, 3));
    auto unavailable = sample;
    unavailable.exit_controls.allowed_one &= ~(1U << 21U);
    Check(state, "the fixed profile requires host EFER load on exit", rejects(unavailable, 9, 3));
    auto forced = sample;
    forced.secondary_controls.mandatory_one = kVmxSecondaryEnableVpid;
    Check(state, "forced VPID cannot use the profile without a VPID lease", rejects(forced, 9, 3));
    forced = sample;
    forced.exit_controls.mandatory_one |= 1U << 15U;
    Check(state, "forced interrupt acknowledgement requires a different recovery profile",
          rejects(forced, 9, 3));
    forced = sample;
    forced.entry_controls.mandatory_one |= 1U << 2U;
    Check(state, "legacy default-one debug loading uses the explicit probe debug state",
          BuildVmxProbeControlPlan(forced, 9, 3, plan) &&
              (plan.controls.entry_controls & (1U << 2U)) != 0);
    unavailable = sample;
    unavailable.entry_controls.allowed_one &= ~(1U << 2U);
    Check(state, "hardware probe requires explicit guest debug-state loading",
          rejects(unavailable, 9, 3));
}

void CheckSampleContract(TestState& state) {
    auto sample = MakeSample(0);
    Check(state, "VMX capability sample validates with all controls",
          knhv::IsVmxCapabilitySampleValid(&sample) &&
              knhv::IsVmxCapabilitySampleUsable(&sample));
    const std::uint64_t features = knhv::GetVmxCapabilityFeatureFlags(&sample);
    Check(state, "VMX feature derivation includes EPT, VPID, and TSC scaling",
          (features & (knhv::kVmxFeatureEpt | knhv::kVmxFeatureVpid |
                       knhv::kVmxFeatureTscScaling)) ==
              (knhv::kVmxFeatureEpt | knhv::kVmxFeatureVpid |
               knhv::kVmxFeatureTscScaling));

    auto failed = knhv::VmxCapabilitySample{};
    failed.size = sizeof(failed);
    failed.version = knhv::kVmxCapabilityContractVersion;
    failed.logical_index = 1;
    failed.processor_number = 1;
    failed.status = knhv::kVmxCapabilitySampleMsrReadFailed |
                    knhv::kVmxCapabilitySampleOwnerConflict;
    Check(state, "VMX failed sample is valid but unusable",
          knhv::IsVmxCapabilitySampleValid(&failed) &&
              !knhv::IsVmxCapabilitySampleUsable(&failed));

    auto contradictory = sample;
    contradictory.status |= knhv::kVmxCapabilitySampleMsrReadFailed;
    Check(state, "VMX sample rejects collected and failure together",
          !knhv::IsVmxCapabilitySampleValid(&contradictory));
    auto bad_fixed = sample;
    bad_fixed.cr0_fixed0 = 1;
    bad_fixed.cr0_fixed1 = 0;
    Check(state, "VMX sample rejects contradictory fixed CR masks",
          !knhv::IsVmxCapabilitySampleValid(&bad_fixed));
    auto bad_encoding = sample;
    bad_encoding.tertiary_controls.encoding = static_cast<std::uint32_t>(
        knhv::VmxControlEncoding::Pair32);
    Check(state, "VMX sample rejects a tertiary pair encoding",
          !knhv::IsVmxCapabilitySampleValid(&bad_encoding));
    auto unknown_ept_bit = sample;
    unknown_ept_bit.ept_vpid_cap |= 1ULL << 2;
    Check(state, "VMX sample rejects reserved EPT capability bits",
          !knhv::IsVmxCapabilitySampleValid(&unknown_ept_bit));
}

void CheckControlDependencies(TestState& state) {
    const auto sample = MakeSample(0);
    const auto request = MakeRequest();
    knhv::VmxControlSet normalized = {};
    Check(state, "VMX control set normalizes with explicit dependencies",
          knhv::NormalizeVmxControlSet(&sample, &request, &normalized) &&
              (normalized.primary_controls &
               knhv::kVmxPrimaryActivateSecondary) != 0 &&
              (normalized.secondary_controls & knhv::kVmxSecondaryEnableEpt) !=
                  0);

    auto missing_primary = request;
    missing_primary.primary_controls = knhv::kVmxPrimaryActivateTertiary;
    Check(state, "VMX control set rejects secondary controls without activation",
          !knhv::NormalizeVmxControlSet(&sample, &missing_primary,
                                        &normalized));
    auto missing_ept = sample;
    missing_ept.ept_vpid_cap &= ~knhv::kVmxEptVpidCapBasicEpt;
    Check(state, "VMX control set rejects EPT without basic EPT capability",
          !knhv::NormalizeVmxControlSet(&missing_ept, &request, &normalized));
    auto missing_vpid = sample;
    missing_vpid.ept_vpid_cap &= ~knhv::kVmxEptVpidCapInvvpid;
    Check(state, "VMX control set rejects VPID without INVVPID",
          !knhv::NormalizeVmxControlSet(&missing_vpid, &request,
                                        &normalized));
    auto unlocked = sample;
    unlocked.feature_control &= ~knhv::kVmxFeatureControlLock;
    Check(state, "VMX control set rejects an unlocked feature-control MSR",
          !knhv::NormalizeVmxControlSet(&unlocked, &request, &normalized));
}

void CheckMatrixContract(TestState& state) {
    knhv::VmxCapabilitySample samples[2] = {MakeSample(0), MakeSample(1)};
    knhv::VmxCapabilityMatrix matrix = {};
    Check(state, "VMX capability matrix builds a uniform result",
          knhv::BuildVmxCapabilityMatrix(samples, 2, 2, &matrix) &&
              matrix.state == static_cast<std::uint32_t>(
                  knhv::VmxCapabilityMatrixState::CompleteUniform) &&
              knhv::IsVmxCapabilityMatrixUniform(
                  &matrix, knhv::kVmxFeatureEpt | knhv::kVmxFeatureVpid,
                  knhv::kVmxEptVpidCapBasicEpt));
    samples[1].ept_vpid_cap &= ~knhv::kVmxEptVpidCapInvvpidRetainGlobals;
    Check(state, "VMX capability matrix reports mixed EPT capabilities",
          knhv::BuildVmxCapabilityMatrix(samples, 2, 2, &matrix) &&
              matrix.state == static_cast<std::uint32_t>(
                  knhv::VmxCapabilityMatrixState::CompleteMixed) &&
              !knhv::IsVmxCapabilityMatrixUniform(&matrix, 0, 0));

    samples[1] = MakeSample(1);
    ++samples[1].generation;
    Check(state, "complete VMX matrix rejects samples from different generations",
          !knhv::BuildVmxCapabilityMatrix(samples, 2, 2, &matrix) &&
              !knhv::IsVmxCapabilityMatrixValid(&matrix));
    Check(state, "partial VMX matrix also rejects mixed generations",
          !knhv::BuildVmxCapabilityMatrix(samples, 2, 3, &matrix) &&
              !knhv::IsVmxCapabilityMatrixValid(&matrix));

    auto failed = knhv::VmxCapabilitySample{};
    failed.size = sizeof(failed);
    failed.version = knhv::kVmxCapabilityContractVersion;
    failed.logical_index = 1;
    failed.processor_number = 1;
    failed.status = knhv::kVmxCapabilitySampleOwnerConflict;
    samples[1] = failed;
    Check(state, "VMX capability matrix keeps owner failures incomplete",
          knhv::BuildVmxCapabilityMatrix(samples, 2, 2, &matrix) &&
              matrix.state == static_cast<std::uint32_t>(
                  knhv::VmxCapabilityMatrixState::Incomplete) &&
              matrix.invalid_count == 1);

    samples[1] = samples[0];
    Check(state, "VMX capability matrix rejects duplicate processor identity",
          !knhv::BuildVmxCapabilityMatrix(samples, 2, 2, &matrix));
    Check(state, "VMX capability matrix rejects an oversized expectation",
          !knhv::BuildVmxCapabilityMatrix(samples, 0,
                                          knhv::kVmxCapabilityMaxProcessors + 1,
                                          &matrix));

    samples[1] = MakeSample(1);
    Check(state, "VMX capability matrix summary validates its flags",
          knhv::BuildVmxCapabilityMatrix(samples, 2, 2, &matrix) &&
              knhv::IsVmxCapabilityMatrixValid(&matrix));
    matrix.flags ^= knhv::kVmxMatrixAllVmx;
    Check(state, "VMX capability matrix rejects forged summary flags",
          !knhv::IsVmxCapabilityMatrixValid(&matrix));
}

void CheckNestedRuntimeProfile(TestState& state) {
    knhv::VmxCapabilitySample samples[2] = {MakeSample(0), MakeSample(1)};
    knhv::VmxCapabilityMatrix matrix = {};
    knhv::NestedRuntimeProfile profile = {};
    knhv::InitializeNestedRuntimeProfile(&profile);
    Check(state, "nested runtime query starts as unavailable",
          knhv::IsNestedRuntimeProfileValid(&profile) &&
              knhv::ClassifyNestedRuntimeProfile(&profile) ==
                  knhv::HvStatus::NestedUnavailable);
    Check(state, "nested runtime profile observes a complete physical contract",
          knhv::BuildVmxCapabilityMatrix(samples, 2, 2, &matrix) &&
              knhv::BuildNestedRuntimeProfile(&matrix, false, &profile) &&
              profile.state == static_cast<std::uint32_t>(
                  knhv::NestedRuntimeState::Observed) &&
              profile.reason == static_cast<std::uint32_t>(
                  knhv::NestedRuntimeReason::EngineNotIntegrated) &&
              knhv::IsNestedRuntimeProfileValid(&profile));
    Check(state, "nested runtime candidate requires an integrated engine",
          knhv::BuildNestedRuntimeProfile(&matrix, true, &profile) &&
              profile.state == static_cast<std::uint32_t>(
                  knhv::NestedRuntimeState::ExecutableCandidate) &&
              knhv::ClassifyNestedRuntimeProfile(&profile) ==
                  knhv::HvStatus::Success &&
              knhv::IsNestedRuntimeProfileValid(&profile));

    samples[0].secondary_controls.allowed_one &=
        ~static_cast<std::uint64_t>(knhv::kVmxSecondaryEnableEpt);
    samples[1].secondary_controls.allowed_one &=
        ~static_cast<std::uint64_t>(knhv::kVmxSecondaryEnableEpt);
    Check(state, "nested runtime blocks a missing required feature",
          knhv::BuildVmxCapabilityMatrix(samples, 2, 2, &matrix) &&
              knhv::BuildNestedRuntimeProfile(&matrix, false, &profile) &&
              profile.state == static_cast<std::uint32_t>(
                  knhv::NestedRuntimeState::Blocked) &&
              profile.reason == static_cast<std::uint32_t>(
                  knhv::NestedRuntimeReason::RequiredFeatureMissing) &&
              knhv::IsNestedRuntimeProfileValid(&profile));

    samples[0] = MakeSample(0);
    samples[1] = MakeSample(1);
    samples[1].ept_vpid_cap &= ~knhv::kVmxEptVpidCapInvvpidRetainGlobals;
    Check(state, "nested runtime blocks mixed physical capabilities",
          knhv::BuildVmxCapabilityMatrix(samples, 2, 2, &matrix) &&
              knhv::BuildNestedRuntimeProfile(&matrix, false, &profile) &&
              profile.state == static_cast<std::uint32_t>(
                  knhv::NestedRuntimeState::Blocked) &&
              profile.reason == static_cast<std::uint32_t>(
                  knhv::NestedRuntimeReason::MatrixMixed) &&
              knhv::IsNestedRuntimeProfileValid(&profile));

    matrix.flags ^= knhv::kVmxMatrixAllVmx;
    Check(state, "nested runtime rejects a forged capability matrix",
          !knhv::BuildNestedRuntimeProfile(&matrix, false, &profile) &&
              profile.state == static_cast<std::uint32_t>(
                  knhv::NestedRuntimeState::Blocked) &&
              profile.reason == static_cast<std::uint32_t>(
                  knhv::NestedRuntimeReason::MatrixInvalid) &&
              knhv::IsNestedRuntimeProfileValid(&profile));

    Check(state, "nested runtime blocks an absent capability matrix",
          !knhv::BuildNestedRuntimeProfile(nullptr, false, &profile) &&
              profile.state == static_cast<std::uint32_t>(
                  knhv::NestedRuntimeState::Blocked) &&
              profile.reason == static_cast<std::uint32_t>(
                  knhv::NestedRuntimeReason::InvalidParameter) &&
              knhv::IsNestedRuntimeProfileValid(&profile));

    profile.reserved[0] = 1U;
    Check(state, "nested runtime query rejects a corrupted profile",
          knhv::ClassifyNestedRuntimeProfile(&profile) ==
              knhv::HvStatus::RecoveryRequired);
    Check(state, "nested runtime query rejects a null profile",
          knhv::ClassifyNestedRuntimeProfile(nullptr) ==
              knhv::HvStatus::InvalidParameter);
}

}  // namespace

void RunVmxCapabilityModelContract(TestState& state) {
    CheckProbeTimerCapability(state);
    CheckProbeTimerBudget(state);
    CheckProbeTimerIdentity(state);
    CheckProbeCapabilityGaps(state);
    CheckProbeControlPlan(state);
    CheckControlEncoding(state);
    CheckSampleContract(state);
    CheckControlDependencies(state);
    CheckMatrixContract(state);
    CheckNestedRuntimeProfile(state);
}

}  // namespace knhv_tests
