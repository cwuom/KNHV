#include "test_support.h"
#include "knhv_cet_user_state.h"

#include <array>
#include <cstring>
#include <memory>

namespace knhv_tests {
namespace {
using namespace knhv;
constexpr u64 kCetU = 1ULL << 11, kCompacted = 1ULL << 63;
constexpr CetUserState kActive{0xFFFF800040000007ULL, 0xFFFF800012340004ULL};
constexpr CetUserState kSentinel{0xAA, 0xBB};
bool Equal(const CetUserState& a, const CetUserState& b) {
    return a.control == b.control && a.pl3_ssp == b.pl3_ssp;
}
struct alignas(64) Image { std::array<u8, 4096> bytes{}; };
struct Fixture {
    XstateCapabilities caps{};
    CetUserImageSource source{};
    std::unique_ptr<Image> storage = std::make_unique<Image>();
    Fixture() {
        caps.ready = true; caps.user_supported = 0x207; caps.supervisor_supported = 0x1900;
        caps.instruction_features = 0xF;
        caps.components[2] = {256, 576, 0}; caps.components[8] = {128, 0, 1};
        caps.components[9] = {8, 2688, 0}; caps.components[11] = {16, 0, 1};
        caps.components[12] = {24, 0, 1};
        source = {&caps, 0x207, 0x1900, 4096, {48, true, true, true}};
        Reset();
    }
    void* Data() { return storage->bytes.data(); }
    void Put(u32 offset, u64 value) { std::memcpy(storage->bytes.data() + offset, &value, sizeof(value)); }
    u64 Get(u32 offset) const {
        u64 value = 0;
        std::memcpy(&value, storage->bytes.data() + offset, sizeof(value));
        return value;
    }
    void Reset(u32 offset = 968) {
        storage->bytes.fill(0);
        storage->bytes[128] = 0xA5;
        Put(512, 3 | kCetU);
        Put(520, kCompacted | source.user | source.supervisor);
        Put(offset, kActive.control); Put(offset + 8, kActive.pl3_ssp);
    }
    bool Read(CetUserState& out) { return ReadPrivateCetUserState(source, Data(), out); }
    bool Write(const CetUserState& value) { return WritePrivateCetUserState(source, Data(), value); }
};

void CheckValidators(TestState& state) {
    const CetUserContract full{48, true, true, true};
    for (const u64 value : {0ULL, 1ULL, 2ULL, 3ULL, 4ULL, 7ULL, 0x38ULL, 0x400ULL, 0x800ULL,
        0x1000ULL, 0x3000ULL, kActive.control})
        Check(state, "valid user CET control does not inherit supervisor VMCS restrictions", IsCetUserControlValid(value, full));
    for (u32 bit = 6; bit <= 9; ++bit)
        Check(state, "user CET rejects every reserved control bit", !IsCetUserControlValid(1ULL << bit, full));
    for (const u64 value : {0xC00ULL, 0x800000000000ULL, 0x1000000000000ULL})
        Check(state, "user CET rejects invalid tracker pairs and CPU48 canonicality", !IsCetUserControlValid(value, full));
    auto restricted = full; restricted.shadow_stack = false;
    for (const u64 value : {1ULL, 2ULL, 3ULL})
        Check(state, "shadow stack control bits require physical support", !IsCetUserControlValid(value, restricted));
    Check(state, "IBT-only CPU can preserve valid user IBT", IsCetUserControlValid(0x3004, restricted));
    restricted = full; restricted.ibt = false;
    for (const u64 value : {4ULL, 8ULL, 0x10ULL, 0x20ULL, 0x400ULL, 0x800ULL, 0x1000ULL})
        Check(state, "IBT control fields require physical support", !IsCetUserControlValid(value, restricted));
    Check(state, "shadow-only CPU admits shadow stack controls", IsCetUserControlValid(3, restricted));
    for (const u32 bits : {48U, 57U}) {
        for (const u64 value : {0ULL, 4ULL, 0x12340004ULL, 0xFFFF800012340004ULL})
            Check(state, "PL3 accepts canonical nonzero pointers and bit2", IsCetPl3SspValid(value, bits));
        for (const u64 value : {1ULL, 2ULL, 3ULL, 5ULL, 0xFFFFFFFFFFFFFFFEULL})
            Check(state, "PL3 rejects either reserved low bit", !IsCetPl3SspValid(value, bits));
    }
    for (const u64 value : {0x800000000004ULL, 0xFFFF000000000004ULL})
        Check(state, "PL3 requires canonicality rather than the guest live-SSP rule", !IsCetPl3SspValid(value, 48));
    restricted = full; restricted.linear_bits = 57;
    Check(state, "CPU57 permits values outside paging48 canonicality", IsCetPl3SspValid(0x1000000000004ULL, 57) &&
        IsCetUserControlValid(0x1000000001004ULL, restricted));
    for (const u32 bits : {0U, 47U, 49U, 58U, 64U, ~u32{0}}) {
        restricted.linear_bits = bits;
        Check(state, "invalid widths reject control and PL3 before shifting", !IsCetUserControlValid(0, restricted) &&
            !IsCetPl3SspValid(0, bits));
    }
    restricted = full; restricted.preserved = false;
    Check(state, "initial zero user CET state needs no private preservation", IsCetUserStateSafe({}, restricted));
    for (const CetUserState value : {CetUserState{1, 0}, CetUserState{0, 4}, kActive})
        Check(state, "nonzero user CET requires private preservation independently of H and G", !IsCetUserStateSafe(value, restricted));
    Check(state, "active user CET can be safe independently of supervisor enforcement", IsCetUserStateSafe(kActive, full));
    restricted = full; restricted.shadow_stack = false;
    Check(state, "nonzero PL3 also requires physical shadow stack support", !IsCetUserStateSafe({4, 4}, restricted) &&
        IsCetUserStateSafe({4, 0}, restricted));
}

void CheckCodec(TestState& state) {
    Fixture f;
    CetUserState value = kSentinel;
    const auto original = f.storage->bytes;
    Check(state, "private codec reads actual CET_U fields at the P compacted offset", f.Read(value) && Equal(value, kActive) &&
        f.storage->bytes == original);
    auto expected = original;
    const CetUserState changed{0x1004, 0x45670004};
    std::memcpy(expected.data() + 968, &changed.control, 8);
    std::memcpy(expected.data() + 976, &changed.pl3_ssp, 8);
    Check(state, "private write changes only the two CET_U words", f.Write(changed) && f.storage->bytes == expected);
    value = kSentinel;
    Check(state, "private user CET write is consumed by the same reader", f.Read(value) && Equal(value, changed));
    expected = f.storage->bytes;
    const u64 zero = 0, initialized = 3;
    std::memcpy(expected.data() + 512, &initialized, 8);
    std::memcpy(expected.data() + 968, &zero, 8); std::memcpy(expected.data() + 976, &zero, 8);
    Check(state, "zero user state clears only BV11 and its payload", f.Write({}) && f.storage->bytes == expected);
    value = kSentinel;
    Check(state, "cleared BV11 reads architectural init state", f.Read(value) && Equal(value, {}));
    f.Put(968, 0xFFFFFFFFFFFFFFFFULL); f.Put(976, 3);
    value = kSentinel;
    Check(state, "init BV11 ignores stale invalid payload", f.Read(value) && Equal(value, {}));
    Check(state, "writing active state materializes an init component and sets BV11", f.Write(kActive) &&
        f.Get(512) == (3 | kCetU) && f.Get(520) == (kCompacted | 0x1B07));
    Fixture exact;
    exact.source.capacity = 1008;
    value = {};
    Check(state, "the exact full private image capacity is sufficient", exact.Read(value) && Equal(value, kActive));
    Fixture aligned;
    aligned.caps.components[11].flags = 3; aligned.Reset(1024);
    value = {};
    Check(state, "CET_U ECX1 alignment determines its dynamic compacted offset", aligned.Read(value) && Equal(value, kActive));
    const CetUserState other{3, 0x77770004};
    Check(state, "aligned component writes use its computed offset", aligned.Write(other) &&
        aligned.Get(1024) == other.control && aligned.Get(1032) == other.pl3_ssp);
    Fixture preceding;
    preceding.caps.components[8].size = 136; preceding.Reset(976);
    value = {};
    Check(state, "preceding component sizes determine CET_U location", preceding.Read(value) && Equal(value, kActive));
    Fixture minimal;
    minimal.caps.user_supported = minimal.source.user = 7;
    minimal.caps.supervisor_supported = minimal.source.supervisor = kCetU;
    minimal.Reset(832);
    value = {};
    Check(state, "a different fixed private selector changes the offset without H or G inputs", minimal.Read(value) && Equal(value, kActive));
    Fixture high;
    high.caps.user_supported |= 1ULL << 40; high.source.user = high.caps.user_supported;
    high.caps.components[40] = {48, 4096, 2}; high.Reset();
    value = {};
    Check(state, "high selected mask bits remain intact across CET_U writes", high.Read(value) && high.Write(other) &&
        (high.Get(520) & (1ULL << 40)) != 0);
    high.source.capacity = 1008;
    value = kSentinel;
    Check(state, "capacity must cover the whole image including later components", !high.Read(value) && Equal(value, kSentinel));
    Fixture ibt;
    ibt.source.contract.shadow_stack = false;
    ibt.Put(968, 4); ibt.Put(976, 0);
    value = {};
    Check(state, "IBT-only private state does not require a PL3 shadow pointer", ibt.Read(value) && Equal(value, {4, 0}));
}

void CheckRejectedImages(TestState& state) {
    for (u32 fault = 0; fault < 29; ++fault) {
        Fixture f;
        switch (fault) {
        case 0: f.source.capabilities = nullptr; break;
        case 1: f.caps.ready = false; break;
        case 2: f.caps.instruction_features &= ~8U; break;
        case 3: f.source.user = 0; break;
        case 4: f.source.supervisor &= ~kCetU; break;
        case 5: f.caps.supervisor_supported &= ~kCetU; break;
        case 6: f.source.supervisor |= 1ULL << 40; break;
        case 7: f.source.contract.preserved = false; break;
        case 8: f.source.contract.linear_bits = 49; break;
        case 9: f.source.capacity = 575; break;
        case 10: f.source.capacity = 1007; break;
        case 11: f.caps.components[11].size = 8; break;
        case 12: f.caps.components[11].size = 24; break;
        case 13: f.caps.components[11].standard_offset = 576; break;
        case 14: f.caps.components[11].flags = 0; break;
        case 15: f.caps.components[11].flags = 5; break;
        case 16: f.caps.components[11].flags |= 8; break;
        case 17: f.caps.components[8].size = 0; break;
        case 18: f.caps.components[8].flags = 0; break;
        case 19: f.caps.components[8].size = ~u32{0}; break;
        case 20: f.Put(520, f.Get(520) & ~kCompacted); break;
        case 21: f.Put(520, f.Get(520) & ~(1ULL << 8)); break;
        case 22: f.Put(520, f.Get(520) | (1ULL << 40)); break;
        case 23: f.Put(512, f.Get(512) | (1ULL << 40)); break;
        case 24: f.Put(512, f.Get(512) | kCompacted); break;
        case 25: f.Put(968, 0x40); break;
        case 26: f.Put(976, 3); break;
        case 27: f.source.contract.shadow_stack = false; break;
        default: f.caps.user_supported |= 1ULL << 63; break;
        }
        const auto before = f.storage->bytes;
        CetUserState out = kSentinel;
        Check(state, "malformed private image rejects without changing output or source", !f.Read(out) &&
            Equal(out, kSentinel) && f.storage->bytes == before);
        Check(state, "malformed private image cannot be partially repaired by a write", !f.Write({}) && f.storage->bytes == before);
    }
    for (u32 byte = 528; byte < 576; ++byte) {
        Fixture f;
        f.storage->bytes[byte] = 1;
        const auto before = f.storage->bytes;
        CetUserState out = kSentinel;
        Check(state, "every reserved header byte is checked without side effects", !f.Read(out) &&
            Equal(out, kSentinel) && !f.Write(kActive) && f.storage->bytes == before);
    }
    Fixture f;
    CetUserState out = kSentinel;
    Check(state, "null and unaligned image addresses are rejected", !ReadPrivateCetUserState(f.source, nullptr, out) &&
        !WritePrivateCetUserState(f.source, nullptr, {}) &&
        !ReadPrivateCetUserState(f.source, f.storage->bytes.data() + 1, out) &&
        !WritePrivateCetUserState(f.source, f.storage->bytes.data() + 1, {}) && Equal(out, kSentinel));
    f.source.capacity = 0;
    Check(state, "invalid capacity is checked before inaccessible image memory", !ReadPrivateCetUserState(f.source,
        reinterpret_cast<const void*>(64), out) && !WritePrivateCetUserState(f.source, reinterpret_cast<void*>(64), {}));
    f.source.capacity = 4096;
    for (const CetUserState value : {CetUserState{0x40, 0}, CetUserState{0xC00, 0}, CetUserState{0, 1},
        CetUserState{0, 0x800000000004ULL}}) {
        const auto before = f.storage->bytes;
        Check(state, "invalid replacement state leaves the entire image unchanged", !f.Write(value) && f.storage->bytes == before);
    }
}
}  // namespace

void RunNativeCetUserStateContract(TestState& state) {
    CheckValidators(state);
    CheckCodec(state);
    CheckRejectedImages(state);
}
}  // namespace knhv_tests
