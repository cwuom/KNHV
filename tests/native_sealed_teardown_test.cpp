#include "test_support.h"
#include "knhv_native_teardown.h"

#include <array>
#include <cstring>
#include <map>
#include <memory>
#include <vector>

namespace knhv_tests {
namespace {
using namespace knhv;
using Decision = NativeTeardownDecision;
using Phase = NativeHandoffPhase;
constexpr u32 kEntryControls = 0x4012, kExitControls = 0x400C;
constexpr u32 kPinControls = 0x4000, kPrimaryControls = 0x4002;

struct SourceFrame {
    std::array<u64, 16> gprs{};
    std::array<u64, 64> xstate{};
    u64 rip = 0x1003, rsp = 0x4000, rflags = 0x10303;
    u64 abort = 1, native_restore = 0x8000;
};
struct alignas(64) FrameStorage {
    SourceFrame value{};
    std::array<u64, 3> padding{};
};
struct alignas(4096) NmiStorage { std::array<u8, kNativeHostIdtBytes> bytes{}; };

struct Fixture {
    NativeHandoffState packet{};
    NativeHandoffBinding id{}, protected_id{};
    std::unique_ptr<FrameStorage> frame_storage = std::make_unique<FrameStorage>();
    SourceFrame& frame = frame_storage->value;
    SourceFrame saved_frame{};
    NativeDeferredUnloadInput unload{};
    NativeVmxCompletionPlan continuation{};
    std::map<u32, u64> ordinary, live;
    std::unique_ptr<NmiStorage> storage = std::make_unique<NmiStorage>();
    NativeRootNmiControl* capture = nullptr;
    NativeNmiDelivery* delivery = nullptr;
    NativeNmiKick* kick = nullptr;
    NativeNmiInjection* injection = nullptr;
    NativeNmiBinding root{};
    NativeNmiKickBinding nested{};
    u64 current = 0x2000, request = 0, serial = 37, protected_serial = 37;
    u64 sequence = 7;
    u32 cpu = 2, calls = 0, restores = 0, resumes = 0;
    u32 fail_write = ~u32{0}, fail_read = ~u32{0};
    u32 continuation_write_failure = ~u32{0};
    u32 identities = 0, fail_identity = 0, executions = 0, fail_execution = 0;
    u32 cancellations = 0, fail_cancellation = 0;
    bool initialized = false, restore_verified = false, vmclear = false;
    bool before_entry = true, early_vmfail = false, failed_entry = false;
    bool cas_fail = false, corrupt_readback = false, arrive_restore = false;
    bool arrive_request = false, arrive_defer = false;
    bool clear_during_restore = false, corrupt_packet_during_restore = false;
    std::vector<u32> operations;

    Fixture() {
        for (std::size_t i = 0; i < frame.gprs.size(); ++i) frame.gprs[i] = 0xA000 + i;
        for (std::size_t i = 0; i < frame.xstate.size(); ++i) frame.xstate[i] = 0xB000 + i;
        saved_frame = frame;
        id.owner = reinterpret_cast<u64>(this);
        id.frame = reinterpret_cast<u64>(&frame);
        id.vmcs01 = current;
        id.cpu = cpu;
        const bool began = BeginNativeHandoff(packet, id);
        id.sequence = sequence;
        initialized = began && BindNativeHandoffRoot(packet, id) &&
            SealNativeHandoff(packet, id, 0x3726F8, kCr4Vmxe, 0, 0x3726F8);
        protected_id = id;
        ordinary = {{kVmcsFieldGuestRip, frame.rip}, {kVmcsFieldGuestRsp, frame.rsp},
            {kVmcsFieldGuestRflags, frame.rflags}, {kVmcsFieldGuestInterruptibilityInfo, 2},
            {kVmcsFieldGuestPendingDebugExceptions, 0}, {kVmcsFieldGuestEfer, 1U << 10},
            {kVmcsFieldGuestCsArBytes, 0xA09B}, {kVmcsFieldGuestCr4, packet.raw_cr4},
            {kVmcsFieldCr4GuestHostMask, packet.mask}, {kVmcsFieldCr4ReadShadow, packet.shadow},
            {kEntryControls, 1U << 20}, {kExitControls, 1U << 28},
            {kPinControls, 0x28}, {kPrimaryControls, 0x80000000},
            {kVmcsFieldHostRip, 0xFFFF800012340000ULL}, {kVmcsFieldGuestSCet, 0},
            {kVmcsFieldGuestSsp, 0xFFFF800098760000ULL}};
        live = ordinary;
        live[kVmcsFieldGuestRip] = 0x5000;
        live[kVmcsFieldGuestRsp] = 0x7000;
        live[kVmcsFieldGuestInterruptibilityInfo] = 8;
        live[kExitControls] = 0;
        live[kPinControls] = 8;
        live[kVmcsFieldHostRip] = 0xFFFF800056780000ULL;
        unload.identity = {id.owner, id.vmcs01, id.frame, id.sequence, id.cpu, 18, 37};
        unload.original.rip = 0x1000;
        unload.original.rsp = frame.rsp;
        unload.original.rflags = frame.rflags;
        unload.original.instruction_length = 3;
        unload.original.update_vmx_status = false;
        unload.retired_rip = frame.rip;
        auto* bytes = storage->bytes.data();
        capture = new (bytes + kNativeRootNmiOffset) NativeRootNmiControl{};
        delivery = new (bytes + kNativeNmiDeliveryOffset) NativeNmiDelivery{};
        kick = new (bytes + kNativeNmiKickOffset) NativeNmiKick{};
        injection = new (bytes + kNativeNmiInjectionOffset) NativeNmiInjection{};
        const auto idt = reinterpret_cast<u64>(bytes);
        root = {id.owner, idt, id.vmcs01, id.frame, cpu, 0};
        nested.owner = id.owner; nested.idt = idt; nested.frame = id.frame;
        nested.vmcs01 = id.vmcs01; nested.cpu = cpu;
        initialized = initialized && InitializeNativeRootNmiControl(*capture, id.owner, idt, cpu) &&
            InitializeNativeNmiDelivery(*delivery, root) && InitializeNativeNmiKick(*kick, nested) &&
            InitializeNativeNmiInjection(*injection, nested);
    }
    bool ProtectedIdentity() const {
        return IsNativeHandoffOwner(packet, protected_id) && current == id.vmcs01 && !vmclear &&
            cpu == protected_id.cpu && sequence == protected_id.sequence && serial == protected_serial &&
            unload.identity.exit_count == serial && unload.identity.reason == 18 &&
            unload.identity.owner == protected_id.owner && unload.identity.frame == protected_id.frame &&
            unload.identity.vmcs01 == protected_id.vmcs01 && unload.identity.sequence == protected_id.sequence &&
            unload.identity.cpu == protected_id.cpu;
    }
    bool Identity(bool consumed, bool resumed) {
        ++calls; ++identities;
        if (identities == fail_identity || !ProtectedIdentity() || request != (consumed ? 0U : 1U)) return false;
        if (!restore_verified) {
            // the protected cancellation proof precedes restoration of the ordinary guest RSP
            return consumed && !resumed && frame.rip == saved_frame.rip &&
                frame.rsp == saved_frame.rsp && frame.rflags == saved_frame.rflags && frame.abort == 1;
        }
        const auto rsp = live.find(kVmcsFieldGuestRsp);
        return rsp != live.end() && rsp->second == saved_frame.rsp && frame.rip == saved_frame.rip &&
            frame.rsp == saved_frame.rsp && frame.rflags == (resumed ? continuation.rflags : saved_frame.rflags) &&
            frame.abort == (resumed ? 0U : 1U) && frame.native_restore == (resumed ? 0U : saved_frame.native_restore);
    }
    bool CancelledBeforeEntry() {
        ++calls; ++cancellations; operations.push_back(1);
        return cancellations != fail_cancellation && ProtectedIdentity() &&
            !failed_entry && (before_entry || early_vmfail);
    }
    bool ExecutionReady() {
        ++calls; ++executions;
        return executions != fail_execution && ProtectedIdentity();
    }
    bool RestoreOrdinaryVmcsAndContext() {
        ++calls; ++restores; operations.push_back(2);
        const u32 fields[] = {kVmcsFieldGuestRip, kVmcsFieldGuestRsp, kVmcsFieldGuestRflags,
            kVmcsFieldGuestInterruptibilityInfo, kVmcsFieldGuestPendingDebugExceptions, kVmcsFieldGuestEfer,
            kVmcsFieldGuestCsArBytes, kVmcsFieldGuestCr4, kVmcsFieldCr4GuestHostMask, kVmcsFieldCr4ReadShadow,
            kEntryControls, kExitControls, kPinControls, kPrimaryControls, kVmcsFieldHostRip,
            kVmcsFieldGuestSCet, kVmcsFieldGuestSsp};
        for (const auto field : fields) {
            const auto source = ordinary.find(field);
            if (source == ordinary.end() || !WriteField(field, source->second)) return false;
        }
        if (corrupt_readback) ++live[kVmcsFieldGuestSsp];
        for (const auto field : fields) {
            u64 value = 0;
            if (!ReadField(field, value) || value != ordinary.at(field)) return false;
        }
        frame = saved_frame;
        restore_verified = true;
        if (arrive_restore) capture->pending = 1;
        if (clear_during_restore) vmclear = true;
        if (corrupt_packet_during_restore) packet.completed_attempt = id.attempt;
        return true;
    }
    NativeTeardownReadiness Readiness() {
        ++calls; operations.push_back(3);
        return InspectNativeTeardownNmi(*capture, *delivery, *kick, *injection, root, nested);
    }
    bool RestoreRequest() {
        ++calls; operations.push_back(4);
        if (cas_fail || request != 0) return false;
        request = 1;
        if (arrive_request) capture->pending = 1;
        return true;
    }
    bool Defer() {
        ++calls; operations.push_back(5);
        if (arrive_defer) capture->pending = 1;
        if (!CommitNativeDeferredUnload(*this, unload, continuation)) return false;
        frame.abort = 0; frame.native_restore = 0; ++resumes;
        return true;
    }
    bool ReadCurrent(u64& value) { value = vmclear ? ~u64{0} : current; return true; }
    bool WriteField(u32 field, u64 value) {
        if (field == fail_write || (restore_verified && field == continuation_write_failure)) return false;
        live[field] = value;
        return true;
    }
    bool ReadField(u32 field, u64& value) {
        const auto found = live.find(field);
        if (field == fail_read || found == live.end()) return false;
        value = found->second;
        return true;
    }
    bool CommitContext(const NativeVmxCompletionPlan& plan) {
        if (!Identity(false, false)) return false;
        frame.rip = plan.rip; frame.rsp = plan.rsp; frame.rflags = plan.rflags;
        return true;
    }
    Decision Run() { return CommitNativeSealedTeardownDeferral(*this, packet, id); }
};

bool SamePacket(const NativeHandoffState& a, const NativeHandoffState& b) {
    return std::memcmp(&a, &b, sizeof(a)) == 0;
}
bool BoundIdentity(const Fixture& f, const NativeHandoffState& before) {
    return IsNativeHandoffOwner(f.packet, f.protected_id) && f.packet.phase == Phase::Bound &&
        f.packet.signature == before.signature && f.packet.attempt == before.attempt &&
        f.packet.raw_cr4 == 0 && f.packet.mask == 0 && f.packet.shadow == 0 && f.packet.target_cr4 == 0 &&
        f.packet.completed_attempt == 0 && f.packet.vmxoff_flags == 0 && f.packet.applied_cr4 == 0;
}

void CheckSuccess(TestState& state) {
    Fixture f;
    const auto sealed = f.packet;
    Check(state, "sealed fixture begins with temporary bridge RSP", f.initialized &&
        !f.restore_verified && f.live.at(kVmcsFieldGuestRsp) != f.frame.rsp);
    Check(state, "ordinary cancellation still rejects a sealed packet", !CancelNativeHandoff(f.packet, f.id) &&
        SamePacket(sealed, f.packet));
    Check(state, "sealed cancellation restores and defers", f.Run() == Decision::Defer);
    Check(state, "deferral unseals without changing attempt authority", BoundIdentity(f, sealed));
    Check(state, "deferral restores ordinary VMCS controls and actual SSP", f.restore_verified &&
        f.live.at(kEntryControls) == (1U << 20) && f.live.at(kExitControls) == (1U << 28) &&
        f.live.at(kPinControls) == 0x28 && f.live.at(kPrimaryControls) == 0x80000000 &&
        f.live.at(kVmcsFieldHostRip) == 0xFFFF800012340000ULL &&
        f.live.at(kVmcsFieldGuestSsp) == 0xFFFF800098760000ULL);
    Check(state, "actual deferred builder retires VMCALL exactly once", f.resumes == 1 &&
        f.continuation.valid && f.frame.rip == 0x1003 && f.live.at(kVmcsFieldGuestRip) == 0x1003 &&
        f.frame.rflags == 0x303 && f.live.at(kVmcsFieldGuestInterruptibilityInfo) == 0 &&
        f.live.at(kVmcsFieldGuestPendingDebugExceptions) == 0x4000 && f.request == 1 &&
        f.frame.abort == 0 && f.frame.native_restore == 0);
    Check(state, "deferral preserves source GPR and private XSTATE images", f.frame.gprs == f.saved_frame.gprs &&
        f.frame.xstate == f.saved_frame.xstate && f.frame.rsp == f.saved_frame.rsp);
    Check(state, "proof restoration and request precede continuation", f.operations == std::vector<u32>{1, 2, 1, 3, 4, 5});
    const auto old = f.id;
    Check(state, "ordinary caller can cancel the deferred Bound attempt", CancelNativeHandoff(f.packet, old) &&
        f.packet.phase == Phase::Idle && f.packet.attempt == old.attempt);
    Check(state, "retry gets a fresh attempt without reusing root sequence", BeginNativeHandoff(f.packet, f.id) &&
        f.id.attempt == old.attempt + 1 && f.id.sequence == 0 && !IsNativeHandoffAttemptOwner(f.packet, old));
    Fixture btf;
    btf.unload.original.debugctl = 2;
    Check(state, "deferred builder respects BTF without inventing pending debug", btf.Run() == Decision::Defer &&
        btf.live.at(kVmcsFieldGuestPendingDebugExceptions) == 0);
    Fixture early;
    early.before_entry = false; early.early_vmfail = true;
    Check(state, "proven early VMfail before VMCLEAR can defer", early.Run() == Decision::Defer);
}

void CheckForeignAndReceipt(TestState& state) {
    for (u32 field = 0; field < 6; ++field) {
        Fixture f;
        const auto before = f.packet;
        switch (field) {
        case 0: f.id.owner += 8; break;
        case 1: f.id.frame += 64; break;
        case 2: f.id.vmcs01 += 0x1000; break;
        case 3: ++f.id.attempt; break;
        case 4: ++f.id.sequence; break;
        default: ++f.id.cpu; break;
        }
        Check(state, "foreign sealed identity has no side effects", f.Run() == Decision::Invalid &&
            f.calls == 0 && SamePacket(before, f.packet));
    }
    for (u32 field = 0; field < 6; ++field) {
        Fixture f;
        switch (field) {
        case 0: f.packet.completed_attempt = f.id.attempt; break;
        case 1: f.packet.vmxoff_flags = 2; break;
        case 2: f.packet.applied_cr4 = 1; break;
        case 3: f.packet.raw_cr4 &= ~kCr4Vmxe; break;
        case 4: f.packet.mask = 0; break;
        default: ++f.packet.target_cr4; break;
        }
        const auto before = f.packet;
        Check(state, "receipt or invalid CR4 seal cannot cancel", f.Run() == Decision::Invalid &&
            f.calls == 0 && SamePacket(before, f.packet));
    }
    for (const auto phase : {Phase::Idle, Phase::Armed, Phase::Bound, Phase::Off, Phase::Restored,
        Phase::Returned, Phase::Failed}) {
        Fixture f;
        f.packet.phase = phase;
        const auto before = f.packet;
        Check(state, "only Sealed is eligible for sealed deferral", f.Run() == Decision::Invalid &&
            f.calls == 0 && SamePacket(before, f.packet));
    }
}

void CheckFailures(TestState& state) {
    const u32 fields[] = {kVmcsFieldGuestRip, kVmcsFieldGuestRsp, kVmcsFieldGuestRflags,
        kVmcsFieldGuestInterruptibilityInfo, kVmcsFieldGuestPendingDebugExceptions, kVmcsFieldGuestEfer,
        kVmcsFieldGuestCsArBytes, kVmcsFieldGuestCr4, kVmcsFieldCr4GuestHostMask, kVmcsFieldCr4ReadShadow,
        kEntryControls, kExitControls, kPinControls, kPrimaryControls, kVmcsFieldHostRip,
        kVmcsFieldGuestSCet, kVmcsFieldGuestSsp};
    for (const auto field : fields) {
        for (u32 fault = 0; fault < 3; ++fault) {
            Fixture f;
            if (fault == 0) f.ordinary.erase(field);
            else if (fault == 1) f.fail_write = field;
            else f.fail_read = field;
            const auto before = f.packet;
            Check(state, "missing or failed VMCS restoration never defers", f.Run() == Decision::Invalid &&
                f.request == 0 && f.resumes == 0 && SamePacket(before, f.packet));
        }
    }
    for (u32 fault = 0; fault < 12; ++fault) {
        Fixture f;
        switch (fault) {
        case 0: f.vmclear = true; break;
        case 1: f.current += 0x1000; break;
        case 2: ++f.cpu; break;
        case 3: ++f.sequence; break;
        case 4: ++f.serial; break;
        case 5: f.before_entry = false; break;
        case 6: f.failed_entry = true; break;
        case 7: f.cas_fail = true; break;
        case 8: f.capture->pending = 2; break;
        case 9: f.corrupt_readback = true; break;
        case 10: f.frame.rsp += 8; break;
        default: f.request = 1; break;
        }
        const auto before = f.packet;
        Check(state, "stale or unsafe bridge cannot synthesize a deferral", f.Run() == Decision::Invalid &&
            f.resumes == 0 && SamePacket(before, f.packet));
    }
    for (u32 call = 1; call <= 7; ++call) {
        Fixture f;
        f.fail_identity = call;
        const auto before = f.packet;
        Check(state, "identity loss during transaction retains the sealed evidence", f.Run() == Decision::Invalid &&
            SamePacket(before, f.packet));
    }
    for (u32 call = 1; call <= 3; ++call) {
        Fixture f;
        f.fail_execution = call;
        const auto before = f.packet;
        Check(state, "execution proof loss cannot unseal the packet", f.Run() == Decision::Invalid &&
            SamePacket(before, f.packet));
    }
    Fixture revoked;
    revoked.fail_cancellation = 2;
    Check(state, "cancellation proof is checked again after snapshot restoration", revoked.Run() == Decision::Invalid &&
        revoked.restores == 1 && revoked.request == 0 && revoked.packet.phase == Phase::Sealed);
    Fixture cleared;
    cleared.clear_during_restore = true;
    Check(state, "VMCLEAR during restoration cannot become a deferred return", cleared.Run() == Decision::Invalid &&
        cleared.request == 0 && cleared.packet.phase == Phase::Sealed && cleared.packet.completed_attempt == 0);
    Fixture receipt;
    receipt.corrupt_packet_during_restore = true;
    Check(state, "new receipt evidence after restoration is retained and rejected", receipt.Run() == Decision::Invalid &&
        receipt.request == 0 && receipt.packet.phase == Phase::Sealed && receipt.packet.completed_attempt == receipt.id.attempt);
    for (const auto field : {kVmcsFieldGuestRip, kVmcsFieldGuestRsp, kVmcsFieldGuestRflags,
        kVmcsFieldGuestInterruptibilityInfo, kVmcsFieldGuestPendingDebugExceptions}) {
        Fixture f;
        f.continuation_write_failure = field;
        const auto before = f.packet;
        Check(state, "failed actual continuation write retains sealed evidence and request", f.Run() == Decision::Invalid &&
            f.restore_verified && f.request == 1 && f.resumes == 0 && SamePacket(before, f.packet));
    }
}

void CheckPendingNmi(TestState& state) {
    for (u32 arrival = 0; arrival < 4; ++arrival) {
        Fixture f;
        if (arrival == 0) f.capture->pending = 1;
        else if (arrival == 1) f.arrive_restore = true;
        else if (arrival == 2) f.arrive_request = true;
        else f.arrive_defer = true;
        Check(state, "NMI pending before or during cancellation survives deferral", f.Run() == Decision::Defer &&
            f.capture->pending == 1 && f.capture->received == 0 && f.delivery->event_id == 0 &&
            f.injection->origin_capture == 0 && f.kick->claimed_capture == 0 &&
            f.Readiness() == NativeTeardownReadiness::Pending);
    }
}
}  // namespace

void RunNativeSealedTeardownContract(TestState& state) {
    CheckSuccess(state);
    CheckForeignAndReceipt(state);
    CheckFailures(state);
    CheckPendingNmi(state);
}
}  // namespace knhv_tests
