#include "test_support.h"
#include "knhv_native_ssp_bridge.h"

#include <array>
#include <cstring>

namespace {
using knhv::u64;
struct Backend {
    u64 current = 0x2000, current_reads = 0, current_fail = 0;
    u64 reads = 0, fail_field = ~u64{0}, clears = 0, clear_flags = 2;
    u64 before_rsp = 0, after_rsp = 0, saved_control = 0, saved_attempt = 0, saved_frame = 0;
    u64 reserved[4]{};
    knhv::NativeVmcsFieldValue fields[16]{};
    std::array<u64, 15> gprs{};
    u64 current_change_on_read = 0;
};
static_assert(offsetof(Backend, fields) == 0x80);
static_assert(offsetof(Backend, gprs) == 0x180);
static_assert(offsetof(Backend, current_change_on_read) == 0x1F8);
extern "C" u64 HvTestSspBridgeAction(knhv::NativeSspBridgeControl*, Backend*, u64, u64);
extern "C" u64 HvTestSspBridgeNmi(void*, u64*, Backend*);
extern "C" void HvTestSspBridgeRanges(u64*);

struct Fixture {
    alignas(4096) std::array<unsigned char, 0x2000> idt{};
    alignas(64) std::array<unsigned char, 64> frame{};
    Backend backend{};
    knhv::u32 state = 1, state_guard = 0xA5A51234;
    u64 clear_flags = ~u64{0};
    std::array<u64, 7> ranges{};
    knhv::NativeSspBridgeControl& Bridge() {
        return *reinterpret_cast<knhv::NativeSspBridgeControl*>(idt.data() + 0x1380);
    }
    void Put(std::size_t offset, u64 value) { std::memcpy(idt.data() + offset, &value, 8); }
    u64 Get(std::size_t offset) const { u64 value = 0; std::memcpy(&value, idt.data() + offset, 8); return value; }
    Fixture() {
        const u64 owner = 0x100000, base = reinterpret_cast<u64>(idt.data());
        const u64 fp = reinterpret_cast<u64>(frame.data());
        Put(0x1000, 0x4B4E4856454E5452ULL); Put(0x1008, 0x100000040ULL);
        Put(0x1020, owner); Put(0x1028, 0x2000); Put(0x1030, 0x2000); Put(0x1038, 9);
        Put(0x1040, 0x4B4E48564E4D4931ULL); Put(0x1048, 0x100000040ULL);
        Put(0x1050, owner); Put(0x1058, base); Put(0x1060, 3); Put(0x1068, 1);
        Put(0x1080, 0x4B4E48564E4D4944ULL); Put(0x1088, 0x100000080ULL);
        Put(0x1090, owner); Put(0x1098, base); Put(0x10A0, 0x2000); Put(0x10A8, fp); Put(0x10B0, 3);
        auto& b = Bridge();
        b.signature = knhv::kNativeSspBridgeSignature; b.size = sizeof(b); b.version = 1;
        b.owner = owner; b.idt = base; b.frame = fp; b.vmcs01 = 0x2000; b.cpu = 3;
        b.sequence = 9; b.attempt = 11; b.async_state = 1;
        b.status = 1; b.field_count = 28;
        b.captured = b.modified = b.verified = 0x0FFFFFFF;
        b.commit_rsp = 0x8000; b.exit_rsp = 0x9000;
        b.desired_ssp = 0x12345000; b.guest_rip = 0x55550000; b.guest_rsp = 0x9000;
        b.current_state_ptr = reinterpret_cast<u64>(&state);
        b.last_clear_flags_ptr = reinterpret_cast<u64>(&clear_flags);
        b.source.identity = {owner, 0x2000, fp, 9, 3, 18, 10};
        b.arm_exit_count = 10;
        backend.fields[0] = {0x4402, 18}; backend.fields[1] = {0x681E, b.guest_rip};
        backend.fields[2] = {0x681C, b.guest_rsp}; backend.fields[3] = {0x682A, b.desired_ssp};
        backend.fields[4] = {0x4824, 8}; backend.fields[5] = {0x4000, 8};
        backend.fields[6] = {0x4002, 0}; backend.fields[7] = {0x4012, 0x100000};
        backend.fields[8] = {0x400C, 0}; backend.fields[9] = {0x6828, 0};
        backend.fields[10] = {0x682C, 0}; backend.fields[11] = {0x4016, 0};
        backend.fields[12] = {0x4826, 0}; backend.fields[13] = {0x6822, 0};
        backend.fields[14] = {0x6820, 2}; backend.fields[15] = {0x4404, 0};
        HvTestSspBridgeRanges(ranges.data());
    }
    u64 Act(u64 action, u64 attempt = 11) { return HvTestSspBridgeAction(&Bridge(), &backend, action, attempt); }
    u64 Nmi(std::array<u64, 5>& hw) { return HvTestSspBridgeNmi(idt.data() + 0x1000, hw.data(), &backend); }
};
}

namespace knhv_tests {
void RunNativeSspBridgeAsmContract(TestState& state) {
    {
        Fixture f; f.Put(0x1068, 0);
        Check(state, "SSP arm commits preparing atomically", f.Act(0) == 1 && f.Bridge().async_state == 2);
        Check(state, "SSP arm preserves stack and bindings", f.backend.before_rsp == f.backend.after_rsp &&
            f.backend.saved_control == reinterpret_cast<u64>(&f.Bridge()) && f.backend.saved_attempt == 11 &&
            f.backend.saved_frame == f.Bridge().frame);
    }
    {
        Fixture f; f.Bridge().async_state = 2;
        const auto result = f.Act(1);
        Check(state, "SSP real normal exit confirms blocked receipt", result == 1 && f.Bridge().async_state == 6 &&
            f.Bridge().observed_reason == 18 && f.Bridge().observed_ssp == f.Bridge().desired_ssp &&
            f.Bridge().observed_blocking == 8, "phase=" + std::to_string(f.Bridge().async_state) +
            " reads=" + std::to_string(f.backend.reads) + " field=" + std::to_string(f.backend.reserved[0]) +
            " value=" + std::to_string(f.backend.reserved[1]));
        Check(state, "SSP confirmed clear consumes active current", f.Act(2) == 1 && f.state == 0 &&
            f.backend.clears == 1 && f.clear_flags == 2);
        Check(state, "SSP LONG ownership leaves the adjacent field intact", f.state_guard == 0xA5A51234);
    }
    {
        Fixture f;
        std::array<u64, 5> hw{f.ranges[0], 0x10, 2, f.Bridge().commit_rsp, 0x18};
        f.Bridge().async_state = 2;
        Check(state, "SSP NMI redirects commit to cancellation", f.Nmi(hw) == 2 && hw[0] == f.ranges[5] &&
            f.Bridge().Cancel() == 1 && f.Get(0x1068) == 1);
        Check(state, "SSP NMI preserves entry frame and RSP", f.backend.saved_control ==
            reinterpret_cast<u64>(f.idt.data() + 0x1000) && f.backend.saved_attempt == reinterpret_cast<u64>(hw.data()) &&
            f.backend.before_rsp == f.backend.after_rsp && hw[1] == 0x10 && hw[2] == 2 && hw[3] == 0x8000);
        const std::array<u64, 15> expected{
            reinterpret_cast<u64>(f.idt.data() + 0x1000), 0x1111, 0x2222, 0x3333,
            reinterpret_cast<u64>(&f.backend), 0x4444, 0x5555, 0x6666, 0x7777, 0x8888,
            0x9999, 0xAAAA, reinterpret_cast<u64>(hw.data()), 0xBBBB, 0xCCCC};
        Check(state, "SSP ISR shared save restores all fifteen GPRs", f.backend.gprs == expected &&
            f.backend.reserved[2] == 1);
    }
    for (const u64 pending : {0ULL, 1ULL}) {
        Fixture f; f.Put(0x1068, pending); f.Bridge().async_state = 0;
        f.Bridge().source = {}; f.Bridge().attempt = 0; f.Bridge().frame = 0;
        std::array<u64, 5> hw{0, 0x10, 2, 0, 0x18};
        Check(state, "SSP idle accepts virgin source without consuming pending", f.Nmi(hw) == 1 &&
            f.Bridge().async_state == 0 && f.Get(0x1068) == pending && f.backend.current_reads == 0);
    }
    for (const u64 phase : {1ULL, 3ULL, 4ULL}) {
        Fixture f; f.Bridge().async_state = phase;
        std::array<u64, 5> hw{0xDEAD, 0x10, 0x202, 0xBAD, 0x18};
        const auto before = hw;
        Check(state, "SSP preparing and rollback NMI only latch cancellation", f.Nmi(hw) == 2 &&
            f.Bridge().async_state == (phase | 0x100000000ULL) && hw == before && f.Get(0x1068) == 1);
    }
    for (const u64 phase : {5ULL, 6ULL, 7ULL, 8ULL, 9ULL, 0x200000001ULL}) {
        Fixture f; f.Bridge().async_state = phase;
        std::array<u64, 5> hw{f.ranges[3], 0x10, 2, f.Bridge().exit_rsp, 0x18};
        const auto before = hw;
        Check(state, "SSP unexpected root NMI phase fails closed", f.Nmi(hw) == 0 && hw == before &&
            f.Get(0x1068) == 1);
    }
    for (const u64 flags : {1ULL, 0x40ULL}) {
        Fixture f; f.Bridge().async_state = 2;
        std::array<u64, 5> hw{f.ranges[1], 0x10, flags | 2, f.Bridge().commit_rsp, 0x18};
        Check(state, "SSP early VMfail NMI records real CF or ZF", f.Nmi(hw) == 2 &&
            hw[0] == f.ranges[6] && hw[2] == (flags | 2) && f.Bridge().early_flags == flags &&
            f.Bridge().async_state == 0x100000002ULL);
    }
    for (const u64 flags : {0ULL, 0x41ULL}) {
        Fixture f; f.Bridge().async_state = 2;
        std::array<u64, 5> hw{f.ranges[1], 0x10, flags | 2, f.Bridge().commit_rsp, 0x18};
        Check(state, "SSP early range refuses absent or contradictory VMfail flags", f.Nmi(hw) == 0 &&
            hw[0] == f.ranges[1] && f.Bridge().early_flags == 0);
    }
    {
        Fixture f; f.Bridge().async_state = 2;
        std::array<u64, 5> hw{f.ranges[3], 0x10, 2, f.Bridge().exit_rsp, 0x18};
        const auto before = hw;
        Check(state, "SSP host receipt NMI waits for real host classification", f.Nmi(hw) == 2 &&
            hw == before && f.Bridge().Cancel() == 1);
    }
    for (const std::size_t range : {0U, 1U, 3U}) {
        Fixture f; f.Bridge().async_state = 2;
        std::array<u64, 5> hw{f.ranges[range], 0x10, 3, 0xBAD, 0x18};
        const auto before = hw;
        Check(state, "SSP protected ranges require exact old RSP", f.Nmi(hw) == 0 && hw == before);
    }
    for (const std::size_t range : {2U, 4U, 5U, 6U}) {
        Fixture f; f.Bridge().async_state = 2;
        std::array<u64, 5> hw{f.ranges[range], 0x10, 3, f.Bridge().commit_rsp, 0x18};
        Check(state, "SSP half open ranges reject unrelated RIP", f.Nmi(hw) == 0 && hw[0] == f.ranges[range]);
    }
    {
        Fixture f; f.Put(0x1068, 1);
        Check(state, "SSP pending before commit never permits entry", f.Act(0) == 2 && f.Get(0x1068) == 1);
        f.Bridge().async_state = 0x100000001ULL; f.Put(0x1068, 0);
        Check(state, "SSP full width CAS refuses sticky cancel", f.Act(0) == 2 &&
            f.Bridge().async_state == 0x100000001ULL);
    }
    {
        Fixture f; f.Put(0x1068, 0);
        const auto arm = f.Act(0);
        f.Put(0x1068, 1);
        std::array<u64, 5> hw{f.ranges[1] - 1, 0x10, 2, f.Bridge().commit_rsp, 0x18};
        const auto nmi = f.Nmi(hw);
        Check(state, "SSP NMI after CAS redirects the VMRESUME boundary", arm == 1 && nmi == 2 &&
            hw[0] == f.ranges[5] && f.Act(1) == 0 && f.backend.clears == 0 && f.Get(0x1068) == 1);
    }
    for (const u64 reason : {0x80000021ULL, 0x80000022ULL, 0x80000029ULL}) {
        Fixture f; f.Bridge().async_state = 2; f.backend.fields[0].value = reason;
        Check(state, "SSP late failure never authenticates saved guest fields", f.Act(1) == 3 &&
            f.backend.reads == 1 && f.backend.current_reads == 0 && f.Bridge().async_state == 2 &&
            f.Bridge().observed_rip == 0 && f.backend.clears == 0);
    }
    for (const u64 reason : {0ULL, 10ULL, 0x100000012ULL}) {
        Fixture f; f.Bridge().async_state = 2; f.backend.fields[0].value = reason;
        Check(state, "SSP receipt requires the exact normal VMCALL reason", f.Act(1) == 0 &&
            f.backend.reads == 1 && f.Bridge().async_state == 2);
    }
    for (std::size_t index = 1; index < 15; ++index) {
        Fixture f; f.Bridge().async_state = 2;
        f.backend.fields[index].value ^= index == 5 ? 0x20ULL : index == 6 ? 0x400000ULL :
            index == 7 ? 0x100000ULL : index == 8 ? 0x10000000ULL : 1ULL;
        Check(state, "SSP changed hardware receipt cannot authorize clear", f.Act(1) == 0 &&
            f.Act(2) == 0 && f.backend.clears == 0 && f.state == 1);
    }
    {
        Fixture f; f.Bridge().async_state = 2; f.backend.fields[15].value = 0x1234;
        Check(state, "SSP exit info ignored bits cannot reject a valid VMCALL", f.Act(1) == 1);
    }
    {
        Fixture f; f.Bridge().async_state = 2; f.backend.fields[15].value = 0x80000000;
        Check(state, "SSP contradictory valid exit interruption fails closed", f.Act(1) == 0 && f.Act(2) == 0);
    }
    for (std::size_t index = 0; index < 16; ++index) {
        Fixture f; f.Bridge().async_state = 2; f.backend.fail_field = f.backend.fields[index].field;
        Check(state, "SSP VMREAD failure never authorizes unload", f.Act(1) == 0 && f.Act(2) == 0 &&
            f.backend.clears == 0 && f.state == 1);
    }
    for (const u64 bad_state : {0ULL, 2ULL, 3ULL}) {
        Fixture f; f.Bridge().async_state = 2;
        const auto confirm = f.Act(1); f.state = static_cast<knhv::u32>(bad_state);
        Check(state, "SSP VMCLEAR requires active ownership", confirm == 1 && f.Act(2) == 0 &&
            f.state == bad_state && f.state_guard == 0xA5A51234 && f.backend.clears == 0);
    }
    for (const u64 failure : {1ULL, 2ULL}) {
        Fixture f; f.Bridge().async_state = 2;
        const auto confirm = f.Act(1); f.backend.current_reads = 0; f.backend.current_fail = failure; f.clear_flags = 0;
        Check(state, "SSP VMPTRST failure before or after ownership CAS blocks clear", confirm == 1 && f.Act(2) == 0 &&
            f.state == (failure == 1 ? 1U : 3U) && f.backend.clears == 0 && f.state_guard == 0xA5A51234 &&
            f.clear_flags == (failure == 1 ? 0ULL : 1ULL));
    }
    {
        Fixture f; f.Bridge().async_state = 2;
        const auto confirm = f.Act(1); f.backend.current_reads = 0;
        f.backend.current_change_on_read = 2; f.clear_flags = 0;
        Check(state, "SSP changed current after ownership CAS records explicit failure", confirm == 1 && f.Act(2) == 0 &&
            f.state == 3 && f.clear_flags == 1 && f.backend.clears == 0);
    }
    for (const u64 action : {0ULL, 1ULL}) {
        Fixture f; f.Bridge().async_state = action == 0 ? 1 : 2;
        f.backend.reserved[2] = action + 1;
        Check(state, "SSP actual commit and exit RSP must match the sealed stack", f.Act(action) != 1 &&
            f.Bridge().async_state == (action == 0 ? 1 : 2));
    }
    {
        Fixture f; f.backend.reserved[3] = f.Bridge().frame + 64;
        Check(state, "SSP supplied context must match the immutable frame", f.Act(0) == 2 && f.Bridge().async_state == 1);
    }
    for (const u64 flags : {1ULL, 0x40ULL, 0x41ULL}) {
        Fixture f; f.Bridge().async_state = 2;
        const auto confirm = f.Act(1); f.backend.clear_flags = flags | 2;
        Check(state, "SSP failed VMCLEAR preserves flags and prevents unload", confirm == 1 && f.Act(2) == 0 &&
            f.state == 3 && f.backend.clears == 1 && f.clear_flags == (flags | 2));
    }
    {
        Fixture f; f.Bridge().async_state = 2;
        f.frame.fill(0x5A);
        const auto saved_frame = f.frame;
        std::array<unsigned char, sizeof(f.Bridge().source)> source{};
        std::memcpy(source.data(), &f.Bridge().source, source.size());
        const auto confirm = f.Act(1); f.backend.clear_flags = 0x1234000000000002ULL;
        Check(state, "SSP clear preserves full flags and immutable unload source", confirm == 1 && f.Act(2) == 1 &&
            f.clear_flags == 0x1234000000000002ULL && f.frame == saved_frame &&
            std::memcmp(source.data(), &f.Bridge().source, source.size()) == 0 && f.Get(0x1068) == 1);
    }
    for (const u64 phase : {0ULL, 1ULL, 2ULL, 3ULL, 4ULL, 5ULL, 7ULL, 8ULL, 0x100000006ULL}) {
        Fixture f; f.Bridge().async_state = phase;
        Check(state, "SSP only a confirmed uncancelled receipt may clear", f.Act(2) == 0 &&
            f.backend.clears == 0 && f.state == 1);
    }
    for (const u64 action : {0ULL, 1ULL, 2ULL}) {
        Fixture f; f.Bridge().async_state = action == 0 ? 1 : action == 1 ? 2 : 6;
        Check(state, "SSP supplied attempt cannot cross transactions", f.Act(action, 12) != 1 &&
            f.backend.clears == 0 && f.state == 1);
    }
    for (std::size_t index = 0; index < 9; ++index) {
        Fixture f; f.Bridge().async_state = 2;
        switch (index) {
        case 0: f.Bridge().owner ^= 8; break;
        case 1: f.Bridge().vmcs01 ^= 0x1000; break;
        case 2: ++f.Bridge().sequence; break;
        case 3: ++f.Bridge().source.identity.sequence; break;
        case 4: ++f.Bridge().source.identity.cpu; break;
        case 5: ++f.Bridge().source.identity.exit_count; break;
        case 6: f.backend.current ^= 0x1000; break;
        case 7: f.Put(0x10A8, f.Bridge().frame + 64); break;
        default: f.Bridge().attempt = 0; break;
        }
        std::array<u64, 5> hw{f.ranges[0], 0x10, 2, f.Bridge().commit_rsp, 0x18};
        Check(state, "SSP forged identity cannot handle NMI or confirm exit", f.Nmi(hw) == 0 && f.Act(1) == 0 &&
            hw[0] == f.ranges[0] && f.backend.clears == 0);
    }
    for (const u64 action : {0ULL, 1ULL}) {
        for (std::size_t index = 0; index < 5; ++index) {
            Fixture f; f.Put(0x1068, 0); f.Bridge().async_state = action == 0 ? 1 : 2;
            switch (index) {
            case 0: f.Bridge().status = 0; break;
            case 1: f.Bridge().field_count = 27; break;
            case 2: f.Bridge().captured ^= 1; break;
            case 3: f.Bridge().modified ^= 0x08000000; break;
            default: f.Bridge().verified ^= 0x10000000; break;
            }
            Check(state, "SSP incomplete programming proof cannot commit", f.Act(action) != 1 &&
                f.Bridge().async_state == (action == 0 ? 1 : 2) && f.backend.clears == 0);
        }
    }
}
}
