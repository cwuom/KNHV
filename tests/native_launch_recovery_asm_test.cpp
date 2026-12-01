#include "test_support.h"
#include <array>
#include <cstring>

namespace knhv_tests {
namespace {
using Word = unsigned long long;
struct alignas(64) Model {
    std::array<Word, 64> header{};
    std::array<unsigned char, 0x2000> idt{};
    std::array<Word, 64> native{};
    std::array<unsigned char, 0x12C0> capture{};
    std::array<unsigned char, 0x1000> stack{};
    std::array<Word, 256> fields{};
};
static_assert(offsetof(Model, idt) == 0x200);
static_assert(offsetof(Model, native) == 0x2200);
static_assert(offsetof(Model, capture) == 0x2400);
static_assert(offsetof(Model, stack) == 0x36C0);
static_assert(offsetof(Model, fields) == 0x46C0);
extern "C" void HvTestNativeLaunchRecoveryAsm(Model* model);
void Put(void* base, std::size_t offset, Word value) {
    std::memcpy(static_cast<unsigned char*>(base) + offset, &value, 8);
}
Word Get(const void* base, std::size_t offset) {
    Word value = 0;
    std::memcpy(&value, static_cast<const unsigned char*>(base) + offset, 8);
    return value;
}
void Field(Model& m, Word field, Word value) {
    const auto index = static_cast<std::size_t>(m.header[20]++);
    m.fields[index * 2] = field;
    m.fields[index * 2 + 1] = value;
}
void ReplaceField(Model& m, Word field, Word value) {
    for (std::size_t i = 0; i != static_cast<std::size_t>(m.header[20]); ++i)
        if (m.fields[i * 2] == field) { m.fields[i * 2 + 1] = value; return; }
}
Word ReadField(const Model& m, Word field) {
    for (std::size_t i = 0; i != static_cast<std::size_t>(m.header[20]); ++i)
        if (m.fields[i * 2] == field) return m.fields[i * 2 + 1];
    return ~Word{0};
}
void Features(Model& m, Word features) {
    Put(m.native.data(), 0x90, features); Put(m.idt.data(), 0x1C30, features);
    const auto add = [&](Word index, std::size_t offset, Word value) {
        Put(m.native.data(), offset, value); Field(m, index, value);
    };
    if ((features & 4) != 0) add(0x6A2, 0x98, 0);
    if ((features & 8) != 0) {
        add(0x6A8, 0xA0, 0xFFFF800000004000ULL);
        add(0x6A4, 0xB0, 0xFFFF800000005004ULL);
        add(0x6A5, 0xB8, 0); add(0x6A6, 0xC0, 0xFFFF800000006004ULL);
        add(0x6A7, 0xC8, 0x00007FFF12345004ULL);
    }
    if ((features & 0x18) != 0) add(0x6A0, 0xA8, (features & 8 ? 1 : 0) | (features & 0x10 ? 4 : 0));
    if ((features & 0x20) != 0) { add(0x1C4, 0x1D8, 0); add(0x1C5, 0x1E0, 4); }
    if ((features & 0x40) != 0) add(0x570, 0x1D0, 0x200);
}
void Initialize(Model& m, Word operation) {
    m = {};
    m.header[0] = operation;
    m.header[12] = reinterpret_cast<Word>(m.idt.data() + 0x1B00);
    m.header[13] = reinterpret_cast<Word>(m.idt.data() + 0x1000);
    m.header[14] = reinterpret_cast<Word>(m.native.data());
    m.header[15] = reinterpret_cast<Word>(m.capture.data());
    m.header[16] = reinterpret_cast<Word>(m.idt.data());
    m.header[17] = reinterpret_cast<Word>(m.stack.data() + 0xE00);
    m.header[18] = reinterpret_cast<Word>(m.stack.data() + 0x800);
    m.header[4] = operation == 0 || operation == 4 || operation == 5 ? 0x2000 : 0x3000;
    m.header[5] = 0x80050033; m.header[6] = 0x9000; m.header[7] = 0x2020;
    m.header[8] = 0x400; m.header[9] = 0x12340067; m.header[10] = 0x56780FFF;
    auto* c = m.idt.data() + 0x1B00;
    Put(c, 0, 0x4B4E48564C524331ULL); Put(c, 8, 0x100000280ULL);
    Put(c, 0x58, operation == 0 ? 3 : operation == 1 ? 8 : operation == 2 ? 9 : operation == 3 ? 11 : 5);
    const Word owner = 0xFFFF800000001000ULL;
    Put(c, 0x10, owner); Put(c, 0x18, m.header[16]);
    Put(c, 0x20, reinterpret_cast<Word>(m.stack.data() + 0xC00));
    Put(c, 0x28, 0x2000); Put(c, 0x30, 0x3000);
    Put(c, 0x40, 7); Put(c, 0x48, 9); Put(c, 0x50, 1);
    Put(c, 0x60, 0xFFFF800000002000ULL);
    Put(c, 0x68, reinterpret_cast<Word>(m.stack.data() + 0xA00));
    Put(c, 0x78, reinterpret_cast<Word>(m.stack.data() + 0xB00));
    Put(c, 0x80, m.header[15] + 0x140); Put(c, 0x88, m.header[16] + 0x1980); Put(c, 0x90, m.header[15]);
    Put(c, 0x98, m.header[14]); Put(c, 0xA8, 0xFFFF800000002004ULL);
    Put(c, 0xF8, operation == 0 ? 1 : operation == 1 ? 7 : operation == 2 ? 15 : operation == 3 ? 127 : 3);
    Put(c, 0x100, m.header[6]); Put(c, 0x108, m.header[7]);
    Put(c, 0x118, m.header[5]); Put(c, 0x120, 0x20);
    Put(c, 0xD8, operation == 2 || operation == 3 ? 9 : 0);
    Put(c, 0x110, reinterpret_cast<Word>(m.stack.data()));
    Put(c, 0x128, 0x9000); Put(c, 0x170, m.header[16] + 0x1040);
    Put(c, 0x178, 0x200); Put(c, 0x190, reinterpret_cast<Word>(m.stack.data() + 0xA00));
    m.header[52] = 3; m.header[53] = 1; m.header[58] = 1;
    Put(c, 0x150, reinterpret_cast<Word>(&m.header[52]));
    Put(c, 0x158, reinterpret_cast<Word>(&m.header[53]));
    Put(m.idt.data(), 0x1000, 0x4B4E4856454E5452ULL);
    Put(m.idt.data(), 0x1008, 0x100000040ULL);
    Put(m.idt.data(), 0x1020, owner); Put(m.idt.data(), 0x1030, 0x2000); Put(m.idt.data(), 0x1038, 1);
    Put(m.idt.data(), 0x1040, 0x4B4E48564E4D4931ULL);
    Put(m.idt.data(), 0x1048, 0x100000040ULL);
    Put(m.idt.data(), 0x1050, owner); Put(m.idt.data(), 0x1058, m.header[16]);
    const std::array<std::size_t, 6> shared{0x10, 0x20, 0x30, 0x38, 0x40, 0x48};
    for (const auto offset : shared)
        Put(m.idt.data(), 0x1980 + offset, Get(c, offset == 0x30 ? 0x28 : offset == 0x38 ? 0x50 : offset));
    Put(m.capture.data(), 0, 2); Put(m.capture.data(), 0x100, 1);
    Put(m.capture.data(), 0xC8, owner); Put(m.capture.data(), 0xD0, 0x2000);
    Put(m.capture.data(), 0xD8, Get(c, 0x20));
    Put(m.capture.data(), 0xE0, 7); Put(m.capture.data(), 0xE8, 9);
    Put(m.capture.data(), 8, owner); Put(m.capture.data(), 0x10, 0x2000);
    Put(m.capture.data(), 0x18, 7); Put(m.capture.data(), 0x20, 9);
    Put(m.capture.data(), 0x30, m.header[15] + 0x140);
    Put(m.capture.data(), 0x80, m.header[18]); Put(m.capture.data(), 0x118, m.header[12]);
    Put(m.capture.data(), 0x240, 0x123456789ABCDEF0ULL);
    auto* n = m.native.data();
    Put(n, 0, m.header[5]); Put(n, 8, m.header[6]); Put(n, 0x10, 0x20);
    Put(n, 0x40, m.header[8]); Put(n, 0x68, m.header[9]); Put(n, 0x78, m.header[10]);
    Put(n, 0x88, 0x002B0053002B002BULL); Put(n, 0x178, 0x40);
    m.header[60] = 0x2B; m.header[61] = 0x2B; m.header[62] = 0x53; m.header[63] = 0x2B;
    Put(n, 0x148, m.header[15] + 0x140); Put(n, 0x1A8, m.header[5]); Put(n, 0x1B0, m.header[7]);
    const std::array<Word, 9> msrs{0xC0000080, 0x277, 0xC0000100,
        0xC0000101, 0xC0000102, 0x1D9, 0x174, 0x175, 0x176};
    for (const auto index : msrs) Field(m, index, 0);
    for (const auto field : {0x4012, 0x400C, 0x400E, 0x4010, 0x4014}) Field(m, field, 0);
    Field(m, 0x4402, 18); Field(m, 0x440C, 3); Field(m, 0x681E, Get(c, 0xA8));
    Field(m, 0x681C, Get(c, 0x68)); Field(m, 0x6820, 2); Field(m, 0x4824, 8);
    Field(m, 0x4826, 0); Field(m, 0x6822, 0); Field(m, 0x4016, 0);
    Field(m, 0x4404, 0); Field(m, 0x4000, 8); Field(m, 0x4002, 0);
    for (std::size_t i = 0; i != 8; ++i) Put(n, 0x108 + i * 8, 0xAB00 + i);
    Put(m.stack.data(), 0xE00, 0xFFFF800000003000ULL);
    Put(m.stack.data(), 0xE08, 0x10);
    Put(m.stack.data(), 0xE18, reinterpret_cast<Word>(m.stack.data() + 0x800));
}
}
void RunNativeLaunchRecoveryAsmContract(TestState& state) {
    const std::array<const char*, 5> names{
        "initial commit authorizes only the sealed native source",
        "recovery exit accepts the exact normal mini-guest boundary",
        "checked clear01 and recovery clear precede a single VMXOFF",
        "native tail publishes receipt after exact source CR3 restore",
        "recovery NMI retains its owner and pending state"
    };
    for (Word operation = 0; operation != names.size(); ++operation) {
        Model m; Initialize(m, operation); HvTestNativeLaunchRecoveryAsm(&m);
        Check(state, names[static_cast<std::size_t>(operation)], m.header[1] == 1);
    }
    Model m; Initialize(m, 0);
    Check(state, "the fixture layout retains the frozen control signature",
        Get(m.idt.data(), 0x1B00) == 0x4B4E48564C524331ULL);
    Initialize(m, 2); Put(m.idt.data(), 0x1BF8, 7);
    HvTestNativeLaunchRecoveryAsm(&m);
    Check(state, "missing normal-exit evidence prevents every clear and OFF",
        m.header[1] == 0 && m.header[24] == 0 && m.header[25] == 0);
    Initialize(m, 2); Put(m.idt.data(), 0x1BD8, 0);
    HvTestNativeLaunchRecoveryAsm(&m);
    Check(state, "missing normal receipt prevents every clear and OFF",
        m.header[1] == 0 && m.header[24] == 0 && m.header[25] == 0);
    Initialize(m, 3); Put(m.idt.data(), 0x1BF8, 0x40);
    HvTestNativeLaunchRecoveryAsm(&m);
    Check(state, "OFF bit alone cannot authorize native return",
        m.header[1] == 0 && Get(m.idt.data(), 0x1C60) == 0);
    for (const auto offset : {0x10, 0x28, 0x40, 0x48, 0x50, 0x80, 0x88, 0x90, 0x170}) {
        Initialize(m, 0); Put(m.idt.data(), 0x1B00 + offset, 0);
        HvTestNativeLaunchRecoveryAsm(&m);
        Check(state, "a mismatched initial owner cannot commit or clear",
            m.header[1] == 0 && Get(m.idt.data(), 0x1BF8) == 1 && m.header[24] == 0);
    }
    for (const auto index : {4, 5, 6, 7, 9, 10}) {
        Initialize(m, 0); m.header[static_cast<std::size_t>(index)] ^= 0x100;
        HvTestNativeLaunchRecoveryAsm(&m);
        Check(state, "actual native control or table drift blocks initial entry", m.header[1] == 0);
    }
    for (const auto field : {0x4012, 0x400C, 0x400E, 0x4010, 0x4014}) {
        Initialize(m, 0); ReplaceField(m, field, 1); HvTestNativeLaunchRecoveryAsm(&m);
        Check(state, "entry controls and each physical MSR count are checked", m.header[1] == 0);
    }
    for (const auto field : {0x4402, 0x440C, 0x681E, 0x681C, 0x6820, 0x4824,
        0x4826, 0x6822, 0x4016, 0x4404, 0x4000, 0x400E, 0x4010, 0x4014}) {
        Initialize(m, 1); ReplaceField(m, field, 0x80000021); HvTestNativeLaunchRecoveryAsm(&m);
        Check(state, "a wrong normal-exit observation never permits clear or OFF",
            m.header[1] == 0 && m.header[24] == 0 && m.header[25] == 0);
    }
    for (const Word status : {1ULL, 0x40ULL}) {
        for (std::size_t which = 0; which != 3; ++which) {
            Initialize(m, 2); m.header[21 + which] = status;
            HvTestNativeLaunchRecoveryAsm(&m);
            const auto offset = 0x1BE0 + which * 8;
            Check(state, "CF or ZF is recorded before rejecting clear or OFF",
                m.header[1] == 0 && Get(m.idt.data(), offset) == status &&
                m.header[24] == (which == 0 ? 1ULL : 2ULL) && m.header[25] == (which == 2 ? 1ULL : 0ULL));
        }
    }
    Initialize(m, 3); m.header[2] = 2; HvTestNativeLaunchRecoveryAsm(&m);
    Check(state, "source CR3 readback failure cannot publish native receipt",
        m.header[1] == 0 && Get(m.idt.data(), 0x1C60) == 0);
    for (const Word phase : {0ULL, 2ULL, 3ULL, 4ULL}) {
        Initialize(m, 4); Put(m.idt.data(), 0x1B58, phase); HvTestNativeLaunchRecoveryAsm(&m);
        Check(state, "prepared and committed launches leave NMI to the first hook",
            m.header[1] == 2 && m.header[26] == 0 && Get(m.idt.data(), 0x1068) == 1);
    }
    for (const Word phase : {5ULL, 6ULL, 7ULL, 8ULL, 9ULL, 10ULL}) {
        Initialize(m, 4); Put(m.idt.data(), 0x1B58, phase);
        m.header[4] = phase < 7 ? 0x2000 : 0x3000;
        HvTestNativeLaunchRecoveryAsm(&m);
        Check(state, "the dedicated recovery NMI owner retains pending and cancellation",
            m.header[1] == 1 && Get(m.idt.data(), 0x1068) == 1 &&
            Get(m.idt.data(), 0x1B58) == (phase | (1ULL << 32)));
    }
    for (const Word phase : {11ULL, 12ULL, 13ULL, 14ULL}) {
        Initialize(m, 4); Put(m.idt.data(), 0x1B58, phase); HvTestNativeLaunchRecoveryAsm(&m);
        Check(state, "post-OFF or failed NMI paths perform no VMX query",
            m.header[1] == 0 && m.header[26] == 0);
    }
    Initialize(m, 0); Put(m.native.data(), 0, 0xDEAD);
    HvTestNativeLaunchRecoveryAsm(&m);
    Check(state, "the original CR0 packet must match its sealed control source", m.header[1] == 0);
    Initialize(m, 0); Put(m.idt.data(), 0x1C30, 0x20);
    HvTestNativeLaunchRecoveryAsm(&m);
    Check(state, "physical feature gates cannot be changed independently of the packet", m.header[1] == 0);
    Initialize(m, 5); HvTestNativeLaunchRecoveryAsm(&m);
    Check(state, "the actual shared enter-to-native chain returns its exact one-shot token",
        m.header[1] == 1 && m.header[54] == 1 && m.header[55] == 1 &&
        m.header[24] == 2 && m.header[25] == 1 && Get(m.idt.data(), 0x1BF8) == 0x1FF &&
        Get(m.idt.data(), 0x1B58) == 12 && Get(m.idt.data(), 0x1C60) == 0xBAD0000000000003ULL);
    Check(state, "only the real returned caller may update software lifecycle state",
        m.header[52] == 3 && m.header[53] == 1);
    for (const Word status : {1ULL, 0x40ULL}) {
        Initialize(m, 5); m.header[56] = status; HvTestNativeLaunchRecoveryAsm(&m);
        Check(state, "recovery VMLAUNCH failure records immediate CF/ZF and keeps VMX ownership",
            m.header[1] == 0 && Get(m.idt.data(), 0x1BB8) == status &&
            m.header[24] == 0 && m.header[25] == 0 && Get(m.idt.data(), 0x1C60) == 0);
    }
    for (const Word failure : {1ULL, 3ULL, 4ULL, 5ULL}) {
        Initialize(m, 5); m.header[2] = failure; HvTestNativeLaunchRecoveryAsm(&m);
        Check(state, "load, ownership or a concurrent cancellation prevents recovery entry",
            m.header[1] == 0 && m.header[55] == 0 && m.header[25] == 0);
    }
    Initialize(m, 5); m.header[2] = 6; HvTestNativeLaunchRecoveryAsm(&m);
    Check(state, "NMI racing after the last entry check cannot authorize native return",
        m.header[1] == 0 && m.header[55] == 1 && m.header[25] == 0 &&
        m.header[3] == 0 && Get(m.idt.data(), 0x1068) == 1);
    for (const Word features : {0ULL, 4ULL, 0x14ULL, 0xCULL, 0x1CULL, 0x7CULL}) {
        Initialize(m, 0); Features(m, features); HvTestNativeLaunchRecoveryAsm(&m);
        Check(state, "initial optional MSRs are read only under actual physical feature gates",
            m.header[1] == 1 && m.header[27] == 0);
        Initialize(m, 3); Features(m, features);
        const auto originalNative = m.native;
        const auto originalImage = m.capture;
        m.header[5] = 0; m.header[6] = 0; m.header[7] = 0x2020;
        m.header[8] = 0xBAD; m.header[9] = 0xBAD; m.header[10] = 0xBAD;
        m.header[60] = 0; m.header[61] = 0; m.header[62] = 0; m.header[63] = 0;
        HvTestNativeLaunchRecoveryAsm(&m);
        Check(state, "native optional MSRs and exact tables/selectors restore through the shared tail",
            m.header[1] == 1 && m.header[27] == 0 && m.header[5] == originalNative[0] &&
            m.header[6] == originalNative[1] && m.header[7] == originalNative[2] &&
            m.header[8] == originalNative[8] && m.header[9] == originalNative[13] &&
            m.header[10] == originalNative[15] && m.header[60] == 0x2B &&
            m.header[61] == 0x2B && m.header[62] == 0x53 && m.header[63] == 0x2B);
        Check(state, "native restore consumes the independent image without modifying either packet",
            m.capture == originalImage && m.native == originalNative &&
            m.header[28] == 0x123456789ABCDEF0ULL && m.header[40] == 0xBAD0000000000003ULL);
        if ((features & 8) != 0)
            Check(state, "PL3 is restored independently from the live SSP mechanism",
                ReadField(m, 0x6A7) == 0x00007FFF12345004ULL);
        Check(state, "ABI nonvolatile registers are restored from the independent native packet",
            m.header[32] == originalNative[0x110 / 8] && m.header[33] == originalNative[0x108 / 8] &&
            m.header[34] == originalNative[0x118 / 8] && m.header[35] == originalNative[0x120 / 8] &&
            m.header[36] == originalNative[0x128 / 8] && m.header[37] == originalNative[0x130 / 8] &&
            m.header[38] == originalNative[0x138 / 8] && m.header[39] == originalNative[0x140 / 8]);
    }
    for (const Word mode : {1ULL, 2ULL}) {
        Initialize(m, 3);
        Put(m.native.data(), 0x150, mode); Put(m.native.data(), 0x158, mode == 2 ? 1 : 0);
        Put(m.native.data(), 0x160, 0x207); Put(m.native.data(), 0x168, mode == 2 ? 0x1900 : 0);
        Put(m.capture.data(), 0x1248, 1); Put(m.capture.data(), 0x1250, mode == 2 ? 0x900 : 0);
        if (mode == 2) Field(m, 0xDA0, 0);
        HvTestNativeLaunchRecoveryAsm(&m);
        Check(state, "shared XRSTOR paths reinstall actual native XCR0 and XSS selectors",
            m.header[1] == 1 && m.header[31] == 1 &&
            m.header[30] == 2 && (mode != 2 || m.header[42] == 0x900));
    }
    for (const Word intr : {1ULL, 0x1000ULL, 0x7FFFFFFFULL}) {
        Initialize(m, 5); ReplaceField(m, 0x4404, intr); HvTestNativeLaunchRecoveryAsm(&m);
        Check(state, "undefined invalid exit-interruption payload does not reject a real VMCALL",
            m.header[1] == 1 && Get(m.idt.data(), 0x1BF8) == 0x1FF);
    }
    for (const Word intr : {0x80000000ULL, 0x80000002ULL, 0xFFFFFFFFULL}) {
        Initialize(m, 5); ReplaceField(m, 0x4404, intr); HvTestNativeLaunchRecoveryAsm(&m);
        Check(state, "a valid exit-interruption event is rejected before clearing VMCS",
            m.header[1] == 0 && m.header[24] == 0 && m.header[25] == 0);
    }
}
}
