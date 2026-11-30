#include "test_support.h"

#include <array>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <vector>

namespace knhv_tests {
namespace {
using Word = std::uint64_t;
struct Event { Word operation, value, xcr0, xss; };
struct Model {
    Word mode = 0, xsaves = 0, fixed_xss = 0, xcr0 = 0, xss = 0;
    Word errors = 0, event_count = 0, native = 0;
    Word fixed_user = 0;
    std::array<Word, 3> cet_s{};
    Word live_ssp = 0;
    std::array<Word, 3> reserved{};
    std::array<Word, 64> live{};
    Word root_xcr0 = 0, root_xss = 0, r8 = 0, r9 = 0, r10 = 0;
    std::array<Word, 11> padding{};
    std::array<Event, 32> events{};
};
static_assert(offsetof(Model, fixed_user) == 0x40);
static_assert(offsetof(Model, cet_s) == 0x48);
static_assert(offsetof(Model, live_ssp) == 0x60);
static_assert(offsetof(Model, live) == 0x80);
static_assert(offsetof(Model, root_xcr0) == 0x280);
static_assert(offsetof(Model, events) == 0x300);
struct alignas(64) Frame {
    std::array<unsigned char, 64> before{};
    alignas(64) std::array<unsigned char, 0x1200> bytes{};
    std::array<unsigned char, 64> after{};
};
constexpr std::size_t kGuestXcr0 = 0x1108, kGuestXss = 0x1110;
constexpr std::size_t kHostXcr0 = 0x1168, kHostXss = 0x1170;
// this payload location belongs to the model, not the hardware XSAVE layout
constexpr std::size_t kModelCetS = 0x220;
constexpr Word kLiveSsp = 0xFFFFF00055555000ULL;
constexpr std::array<Word, 3> kClobberedCetS = {
    0x1111111111111111ULL, 0x2222222222222222ULL, 0x3333333333333333ULL};
extern "C" Word HvTestNativeXstateTransferAbi(void* frame, Model* model);

void Put(Frame& frame, std::size_t offset, Word value) {
    std::memcpy(frame.bytes.data() + offset, &value, sizeof(value));
}
Word Get(const Frame& frame, std::size_t offset) {
    Word value = 0;
    std::memcpy(&value, frame.bytes.data() + offset, sizeof(value));
    return value;
}

void CheckTransfer(TestState& state, Word mode, Word host, Word private_user, Word guest,
                   Word fixed_xss, Word host_xss, Word guest_xss, bool native,
                   const std::array<Word, 3>& cet_s = {}) {
    Model model{};
    model.mode = mode; model.xsaves = mode == 2 ? 1 : 0;
    model.fixed_xss = fixed_xss; model.xcr0 = guest; model.xss = guest_xss;
    model.fixed_user = private_user;
    model.cet_s = cet_s;
    model.live_ssp = kLiveSsp;
    model.native = native ? 1 : 0;
    for (std::size_t i = 0; i < model.live.size(); ++i)
        model.live[i] = i % 3 == 0 ? 0 : 0x1234000000000000ULL + i;
    model.live[9] = 0x55555554;
    const auto original = model.live;
    Frame frame{};
    frame.before.fill(0xAC); frame.bytes.fill(0x5A); frame.after.fill(0xCA);
    Put(frame, 0x200, 0); Put(frame, 0x208, 0);
    Put(frame, kHostXcr0, host); Put(frame, kHostXss, host_xss);
    const auto before = frame;
    const auto abi = HvTestNativeXstateTransferAbi(frame.bytes.data(), &model);
    const auto detail = std::to_string(mode) + "/H=" + std::to_string(host) +
        "/P=" + std::to_string(private_user) + "/G=" + std::to_string(guest) +
        "/S=" + std::to_string(guest_xss) +
        (native ? "/native" : "/normal");
    const Word mask = mode == 0 ? 3 : private_user | (mode == 2 ? fixed_xss : 0);
    Check(state, "the executable XSTATE fixture preserves all Windows x64 nonvolatile GPRs",
          abi == 1, detail);
    bool components = true;
    for (std::size_t i = 0; i < original.size(); ++i) {
        const Word expected = i != 12 && (mask & (Word{1} << i)) != 0
            ? original[i] : 0xBAD0000000000000ULL + i;
        components = components && model.live[i] == expected;
    }
    Check(state, "shared XSTATE transfer restores fixed components after root clobber with smaller guest selectors",
          components, detail);
    const bool cet_selected = mode == 2 && (fixed_xss & 0x1000) != 0;
    const bool cet_initial = cet_s == std::array<Word, 3>{};
    Check(state, "CET_S restores all PL0 PL1 PL2 values only when private component12 is selected",
          model.cet_s == (cet_selected ? cet_s : kClobberedCetS), detail);
    Check(state, "CET_S transfer preserves the independent live SSP marker",
          model.live_ssp == kLiveSsp, detail);
    if (cet_selected) {
        bool image = ((Get(frame, 0x200) & 0x1000) != 0) == !cet_initial;
        for (std::size_t i = 0; i < cet_s.size(); ++i) {
            const auto offset = kModelCetS + i * sizeof(Word);
            image = image && Get(frame, offset) ==
                (cet_initial ? Get(before, offset) : cet_s[i]);
        }
        Check(state, "CET_S init tracking uses all three PL values and ignores stale payload for initial state",
              image, detail);
    }
    if (host == 1 && mode != 0)
        Check(state, "private SSE survives root clobber while the root selector remains x87-only",
              model.root_xcr0 == 1 && original[1] != 0 &&
              model.live[1] == original[1], detail);
    if (mode != 0 && (private_user & 0x200) != 0 && (guest & 0x200) == 0)
        Check(state, "private PKRU survives root clobber while guest XCR0 bit9 is clear",
              model.live[9] == 0x55555554, detail);
    Check(state, "shared XSTATE transfer preserves logical selectors and installs host selectors before root work",
          model.xcr0 == guest && model.xss == guest_xss &&
          model.root_xcr0 == (mode == 0 ? guest : host) &&
          model.root_xss == (mode == 2 ? host_xss : guest_xss) &&
          Get(frame, kGuestXcr0) == (mode == 0 ? 0 : guest) &&
          Get(frame, kGuestXss) == (mode == 2 ? guest_xss : 0), detail);
    std::vector<std::pair<Word, Word>> expected;
    if (mode == 2) expected = {{1, guest}, {2, private_user}, {3, guest_xss},
        {4, fixed_xss}, {5, mask}, {2, host}, {4, host_xss}, {2, private_user},
        {4, fixed_xss}, {8, mask}, {4, guest_xss}, {2, guest}};
    if (mode == 1) expected = {{1, guest}, {2, private_user}, {6, private_user},
        {2, host}, {2, private_user}, {9, private_user}, {2, guest}};
    if (mode == 0) expected = {{7, 3}, {10, 3}};
    bool order = model.errors == 0 && model.event_count == expected.size();
    for (std::size_t i = 0; i < expected.size(); ++i) {
        const auto& event = model.events[i];
        order = order && event.operation == expected[i].first &&
            event.value == expected[i].second;
        if (event.operation == 5 || event.operation == 8)
            order = order && event.xcr0 == private_user && event.xss == fixed_xss;
        if (event.operation == 6 || event.operation == 9)
            order = order && event.xcr0 == private_user;
    }
    Check(state, "shared XSTATE operations use fixed masks before save and restore then install guest selectors",
          order, detail);
    bool metadata = frame.before == before.before && frame.after == before.after;
    for (std::size_t i = 0; i < frame.bytes.size(); ++i) {
        const bool component = i < 0x200 && i / 8 != 12 &&
            (mask & (Word{1} << (i / 8))) != 0;
        const bool cet_payload = cet_selected && i >= kModelCetS &&
            i < kModelCetS + sizeof(cet_s);
        const bool header = mode != 0 && i >= 0x200 && i < 0x208;
        const bool compacted = mode == 2 && i >= 0x208 && i < 0x210;
        const bool selector = (i >= kGuestXcr0 && i < kGuestXcr0 + 8) ||
            (i >= kGuestXss && i < kGuestXss + 8);
        if (!component && !cet_payload && !header && !compacted && !selector)
            metadata = metadata && frame.bytes[i] == before.bytes[i];
    }
    Check(state, "shared XSTATE transfer leaves frame metadata host selectors and adjacent guards intact",
          metadata && Get(frame, kHostXcr0) == host &&
          Get(frame, kHostXss) == host_xss, detail);
    Check(state, "normal and native XSTATE restore preserve live R8 R9 and frame R10 pointers",
          model.r8 == 0x1122334455667788ULL &&
          model.r9 == 0x8877665544332211ULL &&
          model.r10 == reinterpret_cast<std::uintptr_t>(frame.bytes.data()), detail);
    Check(state, "XSAVES publishes the fixed compacted mask including its high half",
          mode != 2 || Get(frame, 0x208) == (mask | (Word{1} << 63)), detail);
    if (cet_selected) {
        model.event_count = 0;
        model.errors = 0;
        model.events.fill({});
        model.xss = 0x1900;
        const auto reenabled = HvTestNativeXstateTransferAbi(frame.bytes.data(), &model);
        Check(state, "guest reenable of XSS12 retains PL values after another full shared transfer",
              reenabled == 1 && model.errors == 0 && model.cet_s == cet_s &&
              model.live_ssp == kLiveSsp, detail);
        Check(state, "guest reenable installs Gss1900 while root retains Hss900",
              model.xss == 0x1900 && model.root_xss == 0x900 &&
              Get(frame, kGuestXss) == 0x1900, detail);
    }
}

void CheckCetSupervisor(TestState& state) {
    constexpr std::array<std::array<Word, 3>, 5> values = {{
        {0, 0, 0},
        {0x70001000, 0xFFFF800000002004ULL, 0x7FFFFFFFE004ULL},
        {0xFFFF800000001004ULL, 0, 0},
        {0, 0xFFFF800000002004ULL, 0},
        {0, 0, 0x70003004}
    }};
    for (const bool native : {false, true}) {
        for (const Word host : {Word{1}, Word{7}, Word{0x207}}) {
            for (const Word private_user : {Word{7}, Word{0x207}}) {
                if ((host & ~private_user) != 0) continue;
                for (const Word guest : {Word{1}, Word{3}, Word{7}, Word{0x207}}) {
                    if ((guest & ~private_user) != 0) continue;
                    for (const Word guest_xss : {Word{0}, Word{0x900}, Word{0x1000}, Word{0x1900}})
                        for (const auto& pl : values)
                            CheckTransfer(state, 2, host, private_user, guest,
                                          0x1900, 0x900, guest_xss, native, pl);
                }
            }
        }
        for (const auto& pl : values)
            for (const Word guest_xss : {Word{0}, Word{0x900}})
                CheckTransfer(state, 2, 7, 0x207, 1, 0x900, 0x900,
                              guest_xss, native, pl);
    }
}
}  // namespace

void RunNativeXstateTransferContract(TestState& state) {
    CheckCetSupervisor(state);
    for (const bool native : {false, true}) {
        for (const Word mode : {Word{1}, Word{2}}) {
            for (const Word host : {Word{7}, Word{0x207}}) {
                for (const Word guest : {Word{1}, Word{3}, Word{7}, Word{0x207}}) {
                    if ((guest & ~host) != 0) continue;
                    for (const Word guest_xss : {Word{0}, Word{0x100}, Word{0x800}, Word{0x900}}) {
                        if (mode == 1 && guest_xss != 0) continue;
                        CheckTransfer(state, mode, host, host, guest, mode == 2 ? 0x900 : 0,
                                      mode == 2 ? 0x800 : 0, guest_xss, native);
                    }
                }
            }
        }
        for (const Word host : {Word{1}, Word{7}}) {
            for (const Word mode : {Word{1}, Word{2}}) {
                for (const Word guest : {Word{1}, Word{3}, Word{7}, Word{0x207}}) {
                    for (const Word guest_xss : {Word{0}, Word{0x100}, Word{0x800}, Word{0x900}}) {
                        if (mode == 1 && guest_xss != 0) continue;
                        CheckTransfer(state, mode, host, 0x207, guest,
                                      mode == 2 ? 0x900 : 0,
                                      mode == 2 ? 0x800 : 0, guest_xss, native);
                    }
                }
            }
        }
        CheckTransfer(state, 2, 0x200000007ULL, 0x200000007ULL, 1, 0x10000000900ULL,
                      0x10000000800ULL, 0x10000000100ULL, native);
        CheckTransfer(state, 2, 0x200000007ULL, 0x200000007ULL, 0x200000007ULL,
                      0x10000000900ULL, 0x10000000800ULL,
                      0x10000000900ULL, native);
        CheckTransfer(state, 1, 7, 0x200000207ULL, 0x200000007ULL,
                      0, 0, 0, native);
        CheckTransfer(state, 2, 7, 0x200000207ULL, 0x207,
                      0x10000000900ULL, 0x800, 0, native);
        CheckTransfer(state, 0, 7, 0x200000207ULL, 0x55,
                      0x900, 0x800, 0x123, native);
    }
}
}  // namespace knhv_tests
