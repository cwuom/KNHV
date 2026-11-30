#include "test_support.h"

namespace knhv_tests {
void RunNativeSspBridgeWiringContract(const fs::path& root, TestState& state) {
    const auto text = ReadText(root / "src/asm/vmx_entry.asm", state);
    const auto declarations = ReadText(root / "src/asm/vmx_asm.inc", state);
    Check(state, "SSP production includes the executable shared macro", Contains(text, "include native_ssp_bridge.inc"));
    Check(state, "SSP NMI observes after latch and before ordinary arming", ContainsInOrder(text, {
        "NATIVE_LATCH_ROOT_NMI", "lea r13, [rsp + 88h]", "NATIVE_OBSERVE_SSP_BRIDGE_NMI",
        "NATIVE_OBSERVE_GUARD_NMI", "NATIVE_ARM_NMI_ENTRY"}));
    Check(state, "SSP production commits directly into VMRESUME", Matches(text,
        "NATIVE_SSP_ARM_COMMIT[^\\r\\n]*[\\r\\n]+[ \\t]*vmresume"));
    Check(state, "SSP exported guest bridge has no CALL or return", Matches(text,
        "HvNativeSspBridgeGuest::[\\r\\n]+[ \\t]*vmcall[\\r\\n]+[ \\t]*ud2"));
    Check(state, "SSP host receipt precedes clear and VMXOFF", ContainsInOrder(text, {
        "HvNativeSspBridgeExit::", "NATIVE_SSP_CONFIRM_EXIT", "NATIVE_SSP_CLEAR_CURRENT",
        "NATIVE_LOAD_SEALED_HANDOFF r12, r13, r15", "vmxoff", "NATIVE_RECORD_VMXOFF r12, r13",
        "jmp teardownNativeStateReady"}));
    Check(state, "SSP early flags prefix leaves RSP and flags unchanged", Matches(text,
        "rootSspEarlyFailBegin::[\\r\\n]+[ \\t]*setc dl[\\r\\n]+[ \\t]*setz al[\\r\\n]+"
        "[ \\t]*movzx edx, dl[\\r\\n]+[ \\t]*movzx eax, al[\\r\\n]+"
        "[ \\t]*mov dword ptr \\[r12 \\+ 30h\\], 3[\\r\\n]+rootSspEarlyFailEnd::"));
    Check(state, "SSP cancellation restores host selectors before C++", ContainsInOrder(text, {
        "teardownSspCancel:", "NATIVE_RESTORE_HOST_XSTATE_SELECTORS r15", "HOST_KGS_FRAME_SLOT]",
        "wrmsr", "call CancelNativeSspHandoff", "jmp HvResumeDeferredTeardown"}));
    Check(state, "SSP unexpected exits diagnose and park without ordinary teardown", Matches(text,
        "teardownSspFailed:[\\s\\S]*?call FailNativeSspHandoff[\\r\\n]+"
        "[ \\t]*add rsp, 20h[\\r\\n]+teardownSspFailedLoop:[\\r\\n]+"
        "[ \\t]*cli[\\r\\n]+[ \\t]*hlt[\\r\\n]+[ \\t]*jmp teardownSspFailedLoop"));
    Check(state, "SSP hardware callbacks are declared for runtime linkage", ContainsInOrder(declarations, {
        "extern PrepareNativeSspHandoff:proc", "extern CancelNativeSspHandoff:proc", "extern FailNativeSspHandoff:proc"}));
    Check(state, "SSP pre-entry cancellation supplies the adapter receipt", Matches(text,
        "teardownSspCancelPre::[\\r\\n]+[ \\t]*mov dword ptr \\[r12 \\+ 3Ch\\], 2[\\r\\n]+"
        "[ \\t]*mov rax, 100000000h[\\r\\n]+[ \\t]*lock or qword ptr \\[r12 \\+ 30h\\], rax"));
    Check(state, "SSP completion follows the real native CR4 receipt", ContainsInOrder(text, {
        "NATIVE_RECORD_CR4_RESTORE", "cmp qword ptr [rdi + 30h], 6", "cmp [rdi + 20h], r10",
        "cmp [rdi + 48h], r13", "mov dword ptr [rdi + 30h], 7", "mov cr3, rax"}));
    const auto region = [&](std::string_view begin, std::string_view end) {
        const auto first = text.find(begin);
        const auto last = first == std::string::npos ? std::string::npos : text.find(end, first + begin.size());
        return first == std::string::npos || last == std::string::npos ? std::string{} : text.substr(first, last - first);
    };
    const auto host = region("HvNativeSspBridgeExit::", "rootSspHostEnd::");
    const auto native = region("teardownNativeStateReady:", "    iretq");
    const auto park = region("teardownReceiptFailed:", "teardownVmxoffFailed:");
    Check(state, "SSP successful HOST path contains no compiler call", !host.empty() &&
        !Matches(host, "(?m)^[ \\t]*call[ \\t]"));
    Check(state, "SSP common native restore tail contains no compiler call", !native.empty() &&
        !Matches(native, "(?m)^[ \\t]*call[ \\t]"));
    Check(state, "SSP post VMXOFF receipt failure only parks", !park.empty() &&
        Contains(park, "    hlt") && !Matches(park, "(?m)^[ \\t]*(call|vmread|vmwrite|vmxoff)[ \\t]"));
}
}
