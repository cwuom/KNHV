#include "test_support.h"

#include <array>
#include <cstring>

namespace knhv_tests {
namespace {
using Word = unsigned long long;
constexpr Word kMarker = 0x0BAD0000000000002ULL;
struct alignas(64) Model {
    std::array<Word, 40> prefix{};
    std::array<unsigned char, 0x1180> image{};
    std::array<Word, 8> guard{};
};
static_assert(offsetof(Model, image) == 0x140);
struct alignas(16) Observed { std::array<Word, 32> words{}; };
extern "C" Word HvTestNativeLaunchAttempt(void*, Word, Observed*);
extern "C" unsigned char HvTestAttemptFarEntry, HvTestAttemptFarReturn;
extern "C" unsigned char testMode, testXsaves;
extern "C" Word testUser, testSupervisor;
constexpr std::size_t Slot(std::size_t offset) { return offset / sizeof(Word); }
Model Ready() {
    Model model;
    model.prefix[0] = 1; model.prefix[1] = 0xFFFF800000001000ULL;
    model.prefix[2] = 0x2000; model.prefix[3] = 7; model.prefix[4] = 9;
    model.prefix[7] = 512;
    model.image.fill(0xA5); model.guard.fill(0xCAFEBABE12345678ULL);
    return model;
}
void BindImage(Model& model) {
    model.prefix[Slot(0x30)] = reinterpret_cast<Word>(model.image.data());
}
DWORD Execute(void* capture, Word flags, Observed& observed) {
    __try { (void)HvTestNativeLaunchAttempt(capture, flags, &observed); return 0; }
    __except (EXCEPTION_EXECUTE_HANDLER) { return GetExceptionCode(); }
}
Word Load(const Model& model, std::size_t offset) {
    Word result = 0; std::memcpy(&result, model.image.data() + offset, sizeof(result)); return result;
}
void CheckAbi(TestState& state, const Observed& observed) {
    Check(state, "capture preserves all nonvolatile integer registers",
        observed.words[1] == 0x1111 && observed.words[3] == 0x3333 &&
        observed.words[4] == 0x4444 && observed.words[5] == 0x5555 &&
        observed.words[6] == 0x6666 && observed.words[7] == 0x7777 && observed.words[8] == 0x8888);
    bool vectors = true;
    for (std::size_t word = 10; word < 30; ++word) vectors = vectors && observed.words[word] == ~Word{0};
    Check(state, "capture preserves all ten nonvolatile vector registers", vectors);
}
void Positive(TestState& state) {
    testMode = 0; testXsaves = 0; testUser = 0; testSupervisor = 0;
    for (const Word flags : {Word{1}, Word{0x40}}) for (const Word cet : {Word{0}, Word{1}}) {
        auto model = Ready(); BindImage(model); model.prefix[Slot(0x68)] = cet;
        Observed observed;
        Check(state, "the shared capture executes an actual same-CS far call and return",
            Execute(&model, flags, observed) == 0);
        Check(state, "real capture publishes the early failure only after the saved image",
            observed.words[0] == flags && model.prefix[0] == 3 && model.prefix[Slot(0xB8)] == flags &&
            model.prefix[Slot(0x100)] == 1);
        const auto b = model.prefix[Slot(0x80)], e = model.prefix[Slot(0x78)];
        Check(state, "the captured five-word frame binds real near far and post-far stacks",
            e == b + 0x200 && model.prefix[Slot(0xA0)] == b + 0x10 &&
            model.prefix[Slot(0x28)] == e + 0x28 &&
            model.prefix[Slot(0x88)] == reinterpret_cast<Word>(&HvTestAttemptFarReturn) &&
            model.prefix[Slot(0x90)] != 0 && model.prefix[Slot(0xA8)] != 0 &&
            (model.prefix[Slot(0x98)] & 2) != 0 && model.prefix[Slot(0xB0)] == observed.words[2]);
        bool vectors = Load(model, 0xA0) == ~Word{0};
        for (std::size_t reg = 6; reg < 16; ++reg)
            vectors = vectors && Load(model, 0xA0 + reg * 16) == ~Word{0} &&
                Load(model, 0xA8 + reg * 16) == ~Word{0};
        Check(state, "FXSAVE records live XMM contents in the independent aligned image", vectors);
        Check(state, "FX capture overwrites stale selector seeds with the actual legacy convention",
            model.prefix[Slot(0x50)] == 0 && model.prefix[Slot(0x58)] == 0 &&
            Load(model, 0x1108) == 0 && Load(model, 0x1110) == 0);
        Check(state, "capture leaves image metadata and adjacent allocations intact",
            Load(model, 0x200) == 0xA5A5A5A5A5A5A5A5ULL &&
            Load(model, 0x208) == 0xA5A5A5A5A5A5A5A5ULL &&
            model.guard == std::array<Word, 8>{0xCAFEBABE12345678ULL,0xCAFEBABE12345678ULL,
                0xCAFEBABE12345678ULL,0xCAFEBABE12345678ULL,0xCAFEBABE12345678ULL,
                0xCAFEBABE12345678ULL,0xCAFEBABE12345678ULL,0xCAFEBABE12345678ULL});
        CheckAbi(state, observed);
    }
}
void ModeledXsave(TestState& state) {
    for (const Word mode : {Word{1}, Word{2}}) {
        for (const Word high : {Word{0}, Word{1} << 32}) {
            auto model = Ready(); BindImage(model);
            testMode = static_cast<unsigned char>(mode);
            testXsaves = mode == 2 ? 1 : 0;
            testUser = 0x207 | high; testSupervisor = mode == 2 ? 0x1900 | (high << 8) : 0;
            model.prefix[Slot(0x40)] = testUser; model.prefix[Slot(0x48)] = testSupervisor;
            model.prefix[Slot(0x60)] = mode; model.prefix[Slot(0xC0)] = testXsaves;
            model.prefix[Slot(0x38)] = 0x1000;
            model.prefix[Slot(0xC8)] = 3; model.prefix[Slot(0xD0)] = mode == 2 ? 0x900 : 0;
            model.prefix[Slot(0x50)] = 3; model.prefix[Slot(0x58)] = mode == 2 ? 0x900 : 0;
            model.prefix[Slot(0xE8)] = 0x123456789ABCDEF0ULL;
            Observed observed;
            Check(state, "modeled XSAVE paths execute the same real far capture macro",
                Execute(&model, 0x40, observed) == 0 && observed.words[0] == 0x40 && model.prefix[0] == 3);
            Check(state, "the fixed private masks reach the save including their high halves",
                model.prefix[Slot(0xF0)] == (testUser | testSupervisor) &&
                Load(model, 0x240) == 0x123456789ABCDEF0ULL);
            Check(state, "actual sampled native selectors replace seeds and are restored before return",
                model.prefix[Slot(0x50)] == 3 && model.prefix[Slot(0x58)] == (mode == 2 ? 0x900 : 0) &&
                model.prefix[Slot(0xC8)] == 3 && model.prefix[Slot(0xD0)] == (mode == 2 ? 0x900 : 0) &&
                Load(model, 0x1108) == 3 && Load(model, 0x1110) == (mode == 2 ? 0x900 : 0));
            Check(state, "XSAVES uses the zero-mask standard-header barrier before its compacted save",
                model.prefix[Slot(0xD8)] == 0 && model.prefix[Slot(0xE0)] == (mode == 2 ? 1 : 0) &&
                Load(model, 0x208) == (mode == 2 ? (Word{1} << 63) | testUser | testSupervisor : 0));
            CheckAbi(state, observed);
        }
    }
}
void SelectorDrift(TestState& state) {
    for (const Word mode : {Word{0}, Word{1}, Word{2}}) {
        auto model = Ready(); BindImage(model);
        testMode = static_cast<unsigned char>(mode); testXsaves = mode == 2 ? 1 : 0;
        testUser = mode == 0 ? 0 : 0x207; testSupervisor = mode == 2 ? 0x1900 : 0;
        model.prefix[Slot(0x40)] = testUser; model.prefix[Slot(0x48)] = testSupervisor;
        model.prefix[Slot(0x60)] = mode; model.prefix[Slot(0xC0)] = testXsaves;
        model.prefix[Slot(0x38)] = mode == 0 ? 512 : 0x1000;
        model.prefix[Slot(0x50)] = 7;
        model.prefix[Slot(0x58)] = mode == 2 ? 0x100 : 0;
        model.prefix[Slot(0xC8)] = 3; model.prefix[Slot(0xD0)] = mode == 2 ? 0x900 : 0;
        Observed observed;
        Check(state, "last-window selector drift rejects before the modeled VM-entry",
            Execute(&model, 1, observed) == 0 && observed.words[0] == kMarker &&
            model.prefix[0] == 4 && model.prefix[Slot(0xB8)] == 0);
        Check(state, "drift rejection preserves actual sampled selectors and restores them",
            model.prefix[Slot(0x50)] == (mode == 0 ? 0 : 3) &&
            model.prefix[Slot(0x58)] == (mode == 2 ? 0x900 : 0) &&
            model.prefix[Slot(0xC8)] == 3 && model.prefix[Slot(0xD0)] == (mode == 2 ? 0x900 : 0));
        CheckAbi(state, observed);
    }
}
void Rejections(TestState& state) {
    testMode = 0; testXsaves = 0; testUser = 0; testSupervisor = 0;
    for (unsigned int fault = 0; fault < 15; ++fault) {
        auto model = Ready(); BindImage(model);
        if (fault == 0) model.prefix[0] = 2;
        if (fault == 1) model.prefix[1] = 0;
        if (fault == 2) model.prefix[2] = 0;
        if (fault == 3) model.prefix[2] |= 1;
        if (fault == 4) model.prefix[3] = 0;
        if (fault == 5) model.prefix[4] = 0;
        if (fault == 6) model.prefix[5] = 0x1234;
        if (fault == 7) model.prefix[6] += 64;
        if (fault == 8) model.prefix[7] -= 64;
        if (fault == 9) model.prefix[8] = 1;
        if (fault == 10) model.prefix[9] = 1;
        if (fault == 11) model.prefix[12] = 3;
        if (fault == 12) model.prefix[13] = 2;
        if (fault == 13) model.prefix[14] = 0x1234;
        if (fault == 14) model.prefix[24] = 1;
        Observed observed;
        Check(state, "invalid prepared identity layout mode and source reject before saving",
            Execute(&model, 1, observed) == 0 && observed.words[0] == kMarker &&
            Load(model, 0) == 0xA5A5A5A5A5A5A5A5ULL && model.prefix[Slot(0xB8)] == 0);
        Check(state, "a rejected prepared record is marked without overwriting a consumed phase",
            model.prefix[0] == (fault == 0 ? 2 : 4));
        CheckAbi(state, observed);
    }
    Observed observed;
    Check(state, "a null capture rejects without reading the prefix",
        Execute(nullptr, 1, observed) == 0 && observed.words[0] == kMarker);
    auto model = Ready(); BindImage(model);
    Check(state, "a misaligned capture rejects without reading its fields",
        Execute(reinterpret_cast<unsigned char*>(&model) + 8, 1, observed) == 0 && observed.words[0] == kMarker);
    Check(state, "a noncanonical capture rejects without dereferencing it",
        Execute(reinterpret_cast<void*>(0x0000800000000000ULL), 1, observed) == 0 && observed.words[0] == kMarker);
    testUser = 7; testSupervisor = 0x900;
    auto legacy = Ready(); BindImage(legacy);
    Check(state, "legacy capture uses zero request masks independently of global save masks",
        Execute(&legacy, 1, observed) == 0 && observed.words[0] == 1 && legacy.prefix[0] == 3);
    testUser = 0; testSupervisor = 0;
}
}
void RunNativeLaunchAttemptAsmContract(TestState& state) {
    Positive(state); ModeledXsave(state); Rejections(state); SelectorDrift(state);
}
}  // namespace knhv_tests
