#include "test_support.h"
#include "native_msr_transfer_fixture.h"
#include "knhv_native_cet_user_transfer.h"

namespace knhv_tests {
namespace {
using namespace knhv;
constexpr u64 kPrivateMask = 7 | 0x1900, kCetUserBit = 1ULL << 11;
constexpr u32 kUserOffset = 960;
constexpr u64 kOriginalPl3 = 0x1000000001004ULL, kLoadedPl3 = 0x1000000004004ULL;

struct Fixture : msr_transfer::Fixture {
    std::array<u8, 4096>& saved;
    XstateCapabilities caps{};
    CetUserImageSource source{};
    NativeMsrLiveIdentity expected{19, 7, 11, 1, 0x2000, 3, 9, NativeMsrLiveOrigin::Normal02};
    NativeMsrLiveInput observed{};
    NativeMsrLiveSnapshot live{};
    NativeMsrExitAssembly assembly{};
    NativeMsrHostRuntime runtime{};
    NativeHost12Snapshot host{};
    NativeMsrHostProfile profile{};
    NativeVmcsImage image{};
    bool owned = true;

    explicit Fixture(std::array<u8, 4096>& saved_image) : saved(saved_image) {
        caps.ready = true; caps.user_supported = 7; caps.supervisor_supported = 0x1900;
        caps.instruction_features = 8;
        caps.components[2] = {256, 576, 0}; caps.components[8] = {128, 0, 1};
        caps.components[11] = {16, 0, 3}; caps.components[12] = {24, 0, 1};
        source = {&caps, 7, 0x1900, 4096, {57, true, true, true}};
        saved.fill(0x5A);
        for (u32 offset = 512; offset < 576; ++offset) saved[offset] = 0;
        Put(512, kPrivateMask); Put(520, (1ULL << 63) | kPrivateMask);
        Put(kUserOffset, 7); Put(kUserOffset + 8, kOriginalPl3);
        host.ready = host.xss_available = true;
        host.generation = expected.capability_generation; host.logical_index = expected.cpu;
        host.capabilities.linear_bits = 57; host.capabilities.efer_allowed = 0xD01;
        host.capabilities.cet_ss = host.capabilities.cet_ibt = true;
        host.xss_arch_mask = 0x1900; profile = {&host, 0x1900, true, true};
        constexpr u32 fields[] = {kVmcsFieldGuestFsBase, kVmcsFieldGuestGsBase, kVmcsFieldGuestSysenterCs,
            kVmcsFieldGuestSysenterEsp, kVmcsFieldGuestSysenterEip, kVmcsFieldGuestDebugctl,
            kVmcsFieldGuestPat, kVmcsFieldGuestEfer};
        for (const auto field : fields) image.Put(field, 0);
        image.Put(kVmcsFieldGuestCr0, 0x80000021); image.Put(kVmcsFieldGuestEfer, 0xD01);
        observed.identity = expected; observed.context = this; observed.read_field = ReadField;
        observed.exit_controls = (1U << 2) | (1U << 18) | (1U << 20);
        observed.kernel_gs_known = observed.xss_known = true;
        observed.user_cet_known = observed.pl3_ssp_known = true;
        input.msrs = {this, ReadLive, WriteHost};
    }
    void Put(u32 offset, u64 value) { std::memcpy(saved.data() + offset, &value, 8); }
    u64 Get(u32 offset) const { u64 value = 0; std::memcpy(&value, saved.data() + offset, 8); return value; }
    static bool ReadField(void* opaque, u32 field, u64& value) {
        return static_cast<const Fixture*>(opaque)->image.Get(field, value);
    }
    static NativeMsrValueResult ReadLive(void* opaque, u32 msr) {
        const auto& f = *static_cast<const Fixture*>(opaque);
        return ReadNativeMsrLive(f.live, f.expected, msr);
    }
    static NativeMsrValueStatus WriteHost(void* opaque, u32 msr, u64 value) {
        auto& f = *static_cast<Fixture*>(opaque);
        return WriteNativeMsrHostRuntime(f.runtime, f.expected, f.profile, msr, value);
    }
    bool Identity() const { return owned; }
    bool Capture(bool failed = false) {
        CetUserState value{};
        if (!ReadPrivateCetUserState(source, saved.data(), value)) return false;
        observed.user_cet = value.control; observed.pl3_ssp = value.pl3_ssp;
        observed.normal_exit = !failed;
        const auto status = CaptureNativeMsrLive(observed, live);
        return status == (failed ? NativeMsrLiveStatus::NoNormalExit : NativeMsrLiveStatus::Success) &&
            CaptureNativeMsrExitAssembly(observed, true, assembly) &&
            SeedNativeMsrHostRuntime(image, assembly, expected, failed, runtime);
    }
    bool Store() {
        Table(NativeMsrListKind::ExitStore, 0x1000, 2);
        Entry(0x1000, 0x6A0, 0); Entry(0x1010, 0x6A7, 0);
        return ExecuteNativeMsrList(input, NativeMsrListKind::ExitStore, state);
    }
    bool Load(bool invalid = false) {
        state = {};
        Table(NativeMsrListKind::ExitLoad, 0x2000, 4);
        Entry(0x2000, 0x6A0, 1); Entry(0x2010, 0x6A7, invalid ? 3 : kLoadedPl3);
        Entry(0x2020, 0x6A0, 0x3005); Entry(0x2030, 0xDA0, 0);
        return ExecuteNativeMsrHostLoad(*this, input, runtime, state);
    }
    bool Apply() { return ApplyNativeCetUserHostImage(source, saved.data(), runtime, expected); }
};

void CheckOrderedTransfer(TestState& state) {
    alignas(64) std::array<u8, 4096> image{};
    Fixture f{image};
    const auto original = f.saved;
    const bool captured = f.Capture();
    Check(state, "CET exit-store reads the actual private image before host list loads",
        captured && f.Store() && f.Entry(0x1000).value == 7 && f.Entry(0x1010).value == kOriginalPl3);
    const bool loaded = f.Load();
    Check(state, "ordered duplicate host loads retain their last value without physical image writes",
        loaded && f.runtime.values[10] == 0x3005 && f.runtime.values[11] == kLoadedPl3 && f.saved == original);
    struct Context { u64 GuestKernelGsBase = 0, GuestXss = 0x900; } context;
    Check(state, "host XSS changes do not change the private compacted USER location",
        loaded && ApplyNativeMsrHostContext(f.runtime, f.expected, context) && context.GuestXss == 0 &&
            f.Apply() && f.Get(kUserOffset) == 0x3005 && f.Get(kUserOffset + 8) == kLoadedPl3 &&
            f.Get(520) == ((1ULL << 63) | kPrivateMask));
    bool unchanged = true;
    for (u32 offset = 0; offset < f.saved.size(); ++offset) {
        if (offset >= kUserOffset && offset < kUserOffset + 16) continue;
        unchanged = unchanged && f.saved[offset] == original[offset];
    }
    Check(state, "the actual host-image overlay preserves every unrelated image byte", loaded && unchanged);
}

void CheckFailedAndInitTransfer(TestState& state) {
    alignas(64) std::array<u8, 4096> late_image{}, init_image{}, failed_image{};
    Fixture late{late_image};
    late.Put(kUserOffset, 1);
    const bool captured = late.Capture(true);
    late.Table(NativeMsrListKind::ExitLoad, 0, 0);
    const bool sealed = captured && ExecuteNativeMsrHostLoad(late, late.input, late.runtime, late.state);
    Check(state, "late entry failure retains the actual successful USER prefix instead of an old L1 value",
        sealed && late.live.status == NativeMsrLiveStatus::NoNormalExit && late.Apply() &&
            late.Get(kUserOffset) == 1 && late.Get(kUserOffset + 8) == kOriginalPl3);
    Fixture init{init_image};
    init.Put(512, kPrivateMask & ~kCetUserBit);
    init.Put(kUserOffset, ~u64{0}); init.Put(kUserOffset + 8, ~u64{0});
    const bool zero = init.Capture();
    init.Table(NativeMsrListKind::ExitLoad, 0, 0);
    Check(state, "an inherited init USER component never revives stale payload bytes",
        zero && ExecuteNativeMsrHostLoad(init, init.input, init.runtime, init.state) && init.Apply() &&
            init.Get(kUserOffset) == 0 && init.Get(kUserOffset + 8) == 0 && (init.Get(512) & kCetUserBit) == 0);
    Fixture failed{failed_image};
    const auto before = failed.saved;
    Check(state, "a partially failed virtual host load cannot publish a resumable USER image",
        failed.Capture() && !failed.Load(true) && !failed.Apply() && failed.saved == before);
}

void CheckRejectedOverlay(TestState& state) {
    for (u32 fault = 0; fault < 8; ++fault) {
        alignas(64) std::array<u8, 4096> image{};
        Fixture f{image};
        const bool ready = f.Capture() && f.Load();
        if (fault == 0) ++f.expected.serial;
        if (fault == 1) f.runtime.status = NativeMsrHostStatus::Loading;
        if (fault == 2) f.Put(520, 1ULL << 63);
        if (fault == 3) f.source.capacity = kUserOffset + 15;
        if (fault == 4) f.source.contract.preserved = false;
        if (fault == 5) f.runtime.known |= 1U << 12;
        if (fault == 6) f.runtime.values[10] = 0x40;
        if (fault == 7) f.runtime.values[11] = 3;
        const auto before = f.saved;
        Check(state, "invalid authority or private-image metadata refuses the complete overlay without writes",
            ready && !f.Apply() && f.saved == before);
    }
}

void CheckIndependentKnownFields(TestState& state) {
    for (const u32 omitted : {10U, 11U}) {
        alignas(64) std::array<u8, 4096> image{};
        Fixture f{image};
        const bool loaded = f.Capture() && f.Load();
        f.runtime.known &= ~(1U << omitted); f.runtime.written &= ~(1U << omitted);
        Check(state, "an unknown USER field retains the actual inherited image while its known neighbor is applied",
            loaded && f.Apply() && f.Get(kUserOffset) == (omitted == 10 ? 7 : 0x3005) &&
                f.Get(kUserOffset + 8) == (omitted == 11 ? kOriginalPl3 : kLoadedPl3));
    }
    alignas(64) std::array<u8, 4096> ibt_image{}, absent_image{};
    Fixture ibt{ibt_image};
    ibt.host.capabilities.cet_ss = false; ibt.source.contract.shadow_stack = false;
    ibt.observed.pl3_ssp_known = false;
    ibt.Put(kUserOffset, 4); ibt.Put(kUserOffset + 8, 0);
    const bool captured = ibt.Capture();
    ibt.Table(NativeMsrListKind::ExitLoad, 0, 0);
    Check(state, "IBT-only hardware inherits USER control without inventing a PL3 MSR",
        captured && ExecuteNativeMsrHostLoad(ibt, ibt.input, ibt.runtime, ibt.state) &&
            (ibt.runtime.known & (1U << 11)) == 0 && ibt.Apply() &&
            ibt.Get(kUserOffset) == 4 && ibt.Get(kUserOffset + 8) == 0);
    Fixture absent{absent_image};
    const bool ready = absent.Capture() && absent.Load();
    absent.runtime.known &= ~0xC00U; absent.runtime.written &= ~0xC00U;
    Check(state, "a sealed legacy runtime with no USER fields does not require a CET image",
        ready && ApplyNativeCetUserHostImage({}, nullptr, absent.runtime, absent.expected));
}
}  // namespace

void RunNativeCetUserTransferContract(TestState& state) {
    CheckOrderedTransfer(state);
    CheckFailedAndInitTransfer(state);
    CheckRejectedOverlay(state);
    CheckIndependentKnownFields(state);
}
}  // namespace knhv_tests
