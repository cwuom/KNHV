#pragma once

#include "knhv_native_nmi_injection.h"
#include "knhv_native_retirement.h"
#include "knhv_native_handoff_mapping.h"
#include "knhv_native_handoff.h"

namespace knhv {
enum class NativeTeardownDecision : u64 { Invalid, Proceed, Defer };
enum class NativeTeardownReadiness : u32 { Ready, Pending, Invalid };

template <typename Ops>
NativeTeardownDecision CommitNativeSealedTeardownDeferral(Ops& ops,
    NativeHandoffState& state, const NativeHandoffBinding& supplied) {
    const auto id = supplied;
    const auto sealed = [&]() { return native_handoff_detail::CanDeferSealed(state, id); };
    using Decision = NativeTeardownDecision;
    if (!sealed() || !ops.Identity(true, false) || !ops.CancelledBeforeEntry() ||
        !ops.ExecutionReady()) return Decision::Invalid;
    // cancellation must be proven before restoring the ordinary VMCS and source frame
    if (!ops.RestoreOrdinaryVmcsAndContext() || !sealed() || !ops.Identity(true, false) ||
        !ops.CancelledBeforeEntry() || !ops.ExecutionReady() ||
        ops.Readiness() == NativeTeardownReadiness::Invalid || !ops.RestoreRequest()) return Decision::Invalid;
    if (!sealed() || !ops.Identity(false, false) || !ops.Defer() || !sealed() ||
        !ops.Identity(false, true) || !ops.ExecutionReady() ||
        !native_handoff_detail::UnsealForDeferral(state, id)) return Decision::Invalid;
    return Decision::Defer;
}

inline NativeTeardownReadiness InspectNativeTeardownNmi(const NativeRootNmiControl& capture,
    const NativeNmiDelivery& delivery, const NativeNmiKick& kick, const NativeNmiInjection& injection,
    const NativeNmiBinding& root, const NativeNmiKickBinding& nested) {
    if (root.owner != nested.owner || root.idt_base != nested.idt || root.vmcs01 != nested.vmcs01 ||
        root.frame != nested.frame || root.cpu != nested.cpu ||
        !IsNativeRootNmiControlValid(capture, root.owner, root.idt_base, root.cpu) ||
        !native_nmi_detail::Owner(delivery, root) || !native_nmi_kick_detail::Owner(kick, nested) ||
        !native_nmi_injection_detail::Owner(injection, nested) || !CanReleaseNativeNmiDelivery(delivery, root) ||
        !CanReleaseNativeNmiKick(kick, nested) || !CanReleaseNativeNmiInjection(injection, nested))
        return NativeTeardownReadiness::Invalid;
    const u64 pending = capture.pending;
    if (pending > 1) return NativeTeardownReadiness::Invalid;
    return pending == 0 ? NativeTeardownReadiness::Ready : NativeTeardownReadiness::Pending;
}

struct NativeDeferredUnloadInput {
    NativeRetirementIdentity identity{};
    NativeVmxCompletionInput original{};
    u64 retired_rip = 0;
};

template <typename Ops>
bool CommitNativeDeferredUnload(Ops& ops, const NativeDeferredUnloadInput& supplied, NativeVmxCompletionPlan& plan) {
    const auto source = supplied;
    const auto& id = source.identity;
    auto original = source.original;
    u64 current = 0, rip = 0, rsp = 0, flags = 0;
    if (id.owner == 0 || (id.owner & 7U) != 0 || id.frame == 0 || (id.frame & 63U) != 0 ||
        id.cpu >= kVmxCapabilityMaxProcessors || id.reason != 18 || !IsNativeVmcsFrame(id.vmcs01) ||
        original.update_vmx_status || !ops.Identity(false, false) || !ops.ReadCurrent(current) || current != id.vmcs01 ||
        !ops.ReadField(kVmcsFieldGuestRip, rip) || rip != source.retired_rip ||
        !ops.ReadField(kVmcsFieldGuestRsp, rsp) || rsp != original.rsp ||
        !ops.ReadField(kVmcsFieldGuestRflags, flags) || flags != original.rflags ||
        !ops.ReadField(kVmcsFieldGuestInterruptibilityInfo, original.blocking) ||
        !ops.ReadField(kVmcsFieldGuestPendingDebugExceptions, original.pending_debug) ||
        !ops.ReadField(kVmcsFieldGuestEfer, original.efer) || !ops.ReadField(kVmcsFieldGuestCsArBytes, original.cs_access) ||
        !BuildNativeVmxCompletion(original, plan) || plan.rip != source.retired_rip ||
        !ops.Identity(false, false)) return false;
    // the VMCALL RIP is already advanced; commit the same RIP with complete retirement state
    return CommitNativeVmxCompletion(ops, id.vmcs01, plan);
}

template <typename Ops>
NativeTeardownDecision CommitNativeTeardownMarker(Ops& ops) {
    using Decision = NativeTeardownDecision;
    using Readiness = NativeTeardownReadiness;
    const auto defer = [&]() {
        if (!ops.Identity(false, false) || !ops.ExecutionReady() || ops.Readiness() == Readiness::Invalid ||
            !ops.Defer() || !ops.Identity(false, true) || !ops.ExecutionReady()) return Decision::Invalid;
        return Decision::Defer;
    };
    if (!ops.Identity(false, false) || !ops.ExecutionReady()) return Decision::Invalid;
    const auto first = ops.Readiness();
    if (first == Readiness::Invalid || !ops.Identity(false, false) || !ops.ExecutionReady()) return Decision::Invalid;
    const auto final = ops.Readiness();
    if (final == Readiness::Invalid) return Decision::Invalid;
    if (first == Readiness::Pending || final == Readiness::Pending) return defer();
    const auto mappings = ops.MappingsReady();
    if (mappings == NativeHandoffMappingDisposition::Unavailable) return defer();
    if (mappings != NativeHandoffMappingDisposition::Ready) return Decision::Invalid;
    if (!ops.Identity(false, false) || !ops.ExecutionReady()) return Decision::Invalid;
    if (!ops.Consume()) {
        return ops.Identity(false, false) && ops.Readiness() == Readiness::Pending ? defer() : Decision::Invalid;
    }
    if (!ops.Identity(true, false)) return Decision::Invalid;
    const auto after = ops.Readiness();
    if (after == Readiness::Invalid) return Decision::Invalid;
    if (after == Readiness::Pending) {
        if (!ops.RestoreRequest()) return Decision::Invalid;
        return defer();
    }
    return Decision::Proceed;
}
}  // namespace knhv
