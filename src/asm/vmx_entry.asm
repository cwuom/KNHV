; VMX entry, root exception and restore paths
include vmx_asm.inc
include native_vm_entry.inc
include native_root_msr.inc
include native_root_nmi.inc
include native_nmi_kick.inc
include native_teardown.inc
include native_cet_handoff.inc
include native_xstate_transfer.inc
include native_call.inc
include native_handoff.inc
include native_nmi_guard.inc
include native_ssp_bridge.inc
include native_first_exit.inc
include native_launch_recovery.inc

extern g_HvVmxOffFailureFlagsAsm:qword
extern HvNativeCallFarReturn:byte
IF KNHV_NATIVE_HOST_MEMORY
extern HandleNativeLaunchFirstFailure:proc
ENDIF

.code

PUBLIC HvHostNmi2
PUBLIC HvHostException0
PUBLIC HvHostException5
PUBLIC HvHostException6
PUBLIC HvHostException7
PUBLIC HvHostException8
PUBLIC HvHostException10
PUBLIC HvHostException11
PUBLIC HvHostException12
PUBLIC HvHostException13
PUBLIC HvHostException14
PUBLIC HvHostException16
PUBLIC HvHostException17
PUBLIC HvHostException18
PUBLIC HvHostException19
PUBLIC HvHostException21
PUBLIC HvVmExitEntryPoint
PUBLIC HvVmExitFrameAllocated
IF KNHV_NATIVE_HOST_MEMORY
PUBLIC HvNativeLaunchExitEntry
ENDIF
PUBLIC HvRestoreStateAndReturn
PUBLIC HvNativeRestoreMappingBegin
PUBLIC HvNativeRestoreMappingEnd
PUBLIC HvNativeSspBridgeGuest
PUBLIC HvNativeSspBridgeExit

; VMX-root exception evidence offsets. Keep these synchronized with the
; static_asserts on HvHostFaultRecord in common.h. The assembly path writes
; this prefix before calling C++ so a second fault cannot erase the first one.
HOST_FAULT_COMMIT equ 000h
HOST_FAULT_VECTOR equ 004h
HOST_FAULT_ERROR  equ 008h
HOST_FAULT_RIP    equ 010h
HOST_FAULT_RSP    equ 018h
HOST_FAULT_RFLAGS equ 020h
HOST_FAULT_CR2    equ 028h
HOST_FAULT_CR3    equ 030h
HOST_FAULT_CR4    equ 038h
HOST_FAULT_TSC    equ 040h

; error-code and no-error stubs normalize the no-IST root stack to:
;   vector, error, RIP, CS, RFLAGS, old RSP, old SS
; hardware saves the original RSP before aligning the interrupt stack
; Debug and breakpoint vectors deliberately keep the Windows handlers so KD
; remains usable while the VMX-root diagnostic IDT is active.

; preserve root-window events until a checked guest or native handoff owns them
HvHostNmi2 proc
    lock inc qword ptr [g_HvRootNmiCount]
    NATIVE_SAVE_ROOT_NMI_GPRS
    sub rsp, 10h
    sidt fword ptr [rsp]
    mov rax, [rsp + 2]
    add rax, NATIVE_ROOT_NMI_OFFSET
    NATIVE_LATCH_ROOT_NMI rootNmiCaptureFailed, rootNmiCaptured
rootNmiCaptured:
    sub rax, 40h
    lea r13, [rsp + 88h]
IF KNHV_NATIVE_HOST_MEMORY
    NATIVE_OBSERVE_LAUNCH_RECOVERY_NMI rootNmiRecoveryOrdinary, rootNmiReturn, rootNmiCaptureFailed
rootNmiRecoveryOrdinary:
    NATIVE_OBSERVE_FIRST_EXIT_NMI rootNmiFirstOrdinary, rootNmiReturn, rootNmiCaptureFailed, HvNativeLaunchExitEntry, nativeFirstExitForwardEnd, HvVmExitEntryPoint
rootNmiFirstOrdinary:
ENDIF
    NATIVE_OBSERVE_SSP_BRIDGE_NMI rootNmiSspIdle, rootNmiReturn, rootNmiCaptureFailed, rootSspCommitBegin, rootSspEarlyFailBegin, rootSspEarlyFailEnd, rootSspHostBegin, rootSspHostEnd, teardownSspCancelPre, teardownSspCancelEarly
rootNmiSspIdle:
    NATIVE_OBSERVE_GUARD_NMI rootNmiGuardIdle, rootNmiReturn, rootNmiCaptureFailed
rootNmiGuardIdle:
    NATIVE_CHECK_LATE_NMI rootNmiReturn, rootNmiCaptureFailed, rootNmiLateDispatchBegin, rootNmiLateDispatchEnd, rootNmiLateResumeBegin, rootNmiLateResumeEnd, rootNmiLateLaunchBegin, rootNmiLateLaunchEnd
    vmptrst qword ptr [rsp + 08h]
    jc rootNmiCaptureFailed
    jz rootNmiCaptureFailed
    mov r8, [rsp + 08h]
    NATIVE_ARM_NMI_ENTRY rootNmiCaptureFailed, rootNmiReturn, r12
rootNmiReturn:
    add rsp, 10h
    NATIVE_RESTORE_ROOT_NMI_GPRS
    iretq
rootNmiCaptureFailed:
    lock inc qword ptr [g_HvRootNmiCaptureFailures]
    cli
rootNmiCapturePark:
    hlt
    jmp rootNmiCapturePark
HvHostNmi2 endp

HvHostException0 proc
    push 0
    push 0
    jmp HvHostExceptionCommon
HvHostException0 endp

HvHostException5 proc
    push 0
    push 5
    jmp HvHostExceptionCommon
HvHostException5 endp

HvHostException6 proc
    push 0
    push 6
    jmp HvHostExceptionCommon
HvHostException6 endp

HvHostException7 proc
    push 0
    push 7
    jmp HvHostExceptionCommon
HvHostException7 endp

; #DF, #TS, #NP, #SS, #GP and #PF arrive with a hardware error code.
HvHostException8 proc
    push 8
    jmp HvHostExceptionCommon
HvHostException8 endp

HvHostException10 proc
    push 10
    jmp HvHostExceptionCommon
HvHostException10 endp

HvHostException11 proc
    push 11
    jmp HvHostExceptionCommon
HvHostException11 endp

HvHostException12 proc
    push 12
    jmp HvHostExceptionCommon
HvHostException12 endp

HvHostException13 proc
    NATIVE_RECOVER_ROOT_RDMSR hvHostGpAux, hvHostMsrRecovered
hvHostGpAux:
    NATIVE_RECOVER_ROOT_TSC_AUX hvHostGpFatal, hvHostMsrRecovered
hvHostGpFatal:
    NATIVE_POISON_GUARD_GP hvHostGpFatalReady, hvHostGpGuardBlocked
hvHostGpFatalReady:
    push 13
    jmp HvHostExceptionCommon
hvHostMsrRecovered:
    NATIVE_POISON_GUARD_GP hvHostMsrGuardReady, hvHostGpGuardBlocked
hvHostMsrGuardReady:
    add rsp, 8
    iretq
hvHostGpGuardBlocked:
    lock inc qword ptr [g_HvRootNmiCaptureFailures]
    cli
hvHostGpGuardBlockedLoop:
    hlt
    jmp hvHostGpGuardBlockedLoop
HvHostException13 endp

HvHostException14 proc
    push 14
    jmp HvHostExceptionCommon
HvHostException14 endp

HvHostException16 proc
    push 0
    push 16
    jmp HvHostExceptionCommon
HvHostException16 endp

; #AC carries an error code. #MC and #XM do not.
HvHostException17 proc
    push 17
    jmp HvHostExceptionCommon
HvHostException17 endp

HvHostException18 proc
    push 0
    push 18
    jmp HvHostExceptionCommon
HvHostException18 endp

HvHostException19 proc
    push 0
    push 19
    jmp HvHostExceptionCommon
HvHostException19 endp

; #CP carries the architectural control-protection error code.
HvHostException21 proc
    push 21
    jmp HvHostExceptionCommon
HvHostException21 endp

HvHostExceptionCommon:
    cli
    cld

    xor eax, eax
    mov edx, 1
    lock cmpxchg dword ptr [g_HvHostFaultRecord + HOST_FAULT_COMMIT], edx
    jne hvHostFaultAlreadyCommitted

    mov eax, dword ptr [rsp]
    mov dword ptr [g_HvHostFaultRecord + HOST_FAULT_VECTOR], eax
    mov rax, qword ptr [rsp + 08h]
    mov qword ptr [g_HvHostFaultRecord + HOST_FAULT_ERROR], rax
    mov rax, qword ptr [rsp + 10h]
    mov qword ptr [g_HvHostFaultRecord + HOST_FAULT_RIP], rax
    mov rax, qword ptr [rsp + 28h]
    mov qword ptr [g_HvHostFaultRecord + HOST_FAULT_RSP], rax
    mov rax, qword ptr [rsp + 20h]
    mov qword ptr [g_HvHostFaultRecord + HOST_FAULT_RFLAGS], rax
    mov rax, cr2
    mov qword ptr [g_HvHostFaultRecord + HOST_FAULT_CR2], rax
    mov rax, cr3
    mov qword ptr [g_HvHostFaultRecord + HOST_FAULT_CR3], rax
    mov rax, cr4
    mov qword ptr [g_HvHostFaultRecord + HOST_FAULT_CR4], rax
    rdtsc
    shl rdx, 20h
    or rax, rdx
    mov qword ptr [g_HvHostFaultRecord + HOST_FAULT_TSC], rax
    mfence
    mov dword ptr [g_HvHostFaultRecord + HOST_FAULT_COMMIT], 2

    ; Only the CPU that won the first-fault record may enter C++. A recursive
    ; fault or a simultaneous fault on another CPU must not overwrite the
    ; evidence or race a second bugcheck path against the original failure.
    and rsp, 0FFFFFFFFFFFFFFF0h
    sub rsp, 20h
    call RestoreNativeSystemCr3ForFatal
    call HvHostExceptionBugCheck

hvHostFaultAlreadyCommitted:

hvHostFaultPark:
    cli
    hlt
    jmp hvHostFaultPark

IF KNHV_NATIVE_HOST_MEMORY
; hardware supplies F directly so an early NMI cannot overwrite host tail slots
HvNativeLaunchExitEntry proc
    db 0F3h, 00Fh, 01Eh, 0FAh
    cli
    NATIVE_FIRST_EXIT_SAVE_GPRS
    NATIVE_CLASSIFY_FIRST_EXIT nativeFirstExitNormal, nativeFirstExitLate, nativeFirstExitPark, HvNativeLaunchExitEntry, HvVmExitEntryPoint
nativeFirstExitNormal:
    cmp dword ptr [g_HvLaunchVmExitAsmReached], 0
    jne nativeFirstExitRecorded
    lock bts dword ptr [g_HvLaunchVmExitAsmReached], 0
nativeFirstExitRecorded:
    NATIVE_RESTORE_GPRS
    jmp HvVmExitFrameAllocated
nativeFirstExitForwardEnd::
nativeFirstExitLate:
    NATIVE_FIRST_EXIT_HOST_READY nativeFirstExitPark, g_XstateMode, g_XsavesEnabled
    mov rcx, [r12 + 10h]
    mov rdx, rsp
    mov r8, r12
    sub rsp, 20h
    call HandleNativeLaunchFirstFailure
    add rsp, 20h
nativeFirstExitPark:
    cli
nativeFirstExitParkLoop:
    hlt
    jmp nativeFirstExitParkLoop
HvNativeLaunchExitEntry endp
ENDIF

; HvVmExitEntryPoint
; handles the transition from guest to host
HvVmExitEntryPoint proc
    ; VM-exit does not switch to a Windows thread stack. Disable interrupts
    ; before allocating the private frame so an IRQ cannot enter the kernel
    ; while RSP still points at the VMX host stack.
    cli

    cmp dword ptr [g_HvLaunchVmExitAsmReached], 0
    jne vmExitAsmRecorded
    lock bts dword ptr [g_HvLaunchVmExitAsmReached], 0

vmExitAsmRecorded:
    ; 1180h is this driver's fixed frame size and is independent of VMCS
    ; encodings; the capability gate keeps the XSAVE area below 1000h.
    sub rsp, 1180h

HvVmExitFrameAllocated::
    mov [rsp + 1000h], rax
    mov [rsp + 1008h], rcx
    mov [rsp + 1010h], rdx
    mov [rsp + 1018h], rbx
    mov [rsp + 1020h], rbp
    mov [rsp + 1028h], rsi
    mov [rsp + 1030h], rdi
    mov [rsp + 1038h], r8
    mov [rsp + 1040h], r9
    mov [rsp + 1048h], r10
    mov [rsp + 1050h], r11
    mov [rsp + 1058h], r12
    mov [rsp + 1060h], r13
    mov [rsp + 1068h], r14
    mov [rsp + 1070h], r15
    mov qword ptr [rsp + CTX_NATIVE_IDT_BASE], 0
    mov qword ptr [rsp + CTX_NATIVE_IDT_LIMIT], 0
    mov qword ptr [rsp + CTX_NATIVE_RESTORE], 0
    mov qword ptr [rsp + CTX_ABORT_VM], 0
    mov qword ptr [rsp + CTX_HALT_VM], 0

    ; IA32_KERNEL_GS_BASE is not loaded by VMX transitions.  A guest
    ; SWAPGS/WRMSR can therefore leave a guest value in the MSR while the
    ; host VM-exit handler is running.  Save the guest value, then restore
    ; the per-CPU host value before touching any C++/Windows code.
    mov ecx, MSR_KERNEL_GS_BASE
    rdmsr
    mov eax, eax
    mov edx, edx
    shl rdx, 20h
    or rax, rdx
    mov [rsp + CTX_GUEST_KGS], rax
    xor r10d, r10d
    mov ecx, VMCS_GUEST_DR7
    vmread rax, rcx
    pushfq
    pop rdx
    test dl, 041h
    jz vmxGuestDr7ReadReady
    xor eax, eax
    mov r10d, 1
vmxGuestDr7ReadReady:
    mov [rsp + CTX_GUEST_DR7], rax
    mov ecx, VMCS_GUEST_DEBUGCTL
    vmread rax, rcx
    pushfq
    pop rdx
    test dl, 041h
    jz vmxGuestDebugctlReadReady
    xor eax, eax
    mov r10d, 1
vmxGuestDebugctlReadReady:
    mov [rsp + CTX_GUEST_DEBUGCTL], rax
    test r10d, r10d
    jz vmxDebugStateReady
    mov qword ptr [rsp + CTX_HALT_VM], 1
vmxDebugStateReady:
    mov rax, [rsp + HOST_KGS_FRAME_SLOT]
    mov rdx, rax
    shr rdx, 20h
    mov ecx, MSR_KERNEL_GS_BASE
    wrmsr
    mov rax, [rsp + HOST_DR7_FRAME_SLOT]
    mov dr7, rax
    mov rax, [rsp + HOST_DEBUGCTL_FRAME_SLOT]
    mov rdx, rax
    shr rdx, 20h
    mov ecx, MSR_IA32_DEBUGCTL
    wrmsr

    ; preserve the private image before returning to the root selectors
    NATIVE_SAVE_XSTATE rsp, byte ptr [g_XstateMode], byte ptr [g_XsavesEnabled], qword ptr [g_XsaveXcr0Mask], qword ptr [g_XsavesMask], xgetbv, xsetbv, rdmsr, wrmsr, xsaves64, xsave64, fxsave64
    NATIVE_RESTORE_HOST_XSTATE_SELECTORS rsp, byte ptr [g_XstateMode], byte ptr [g_XsavesEnabled], xsetbv, wrmsr

    ; Windows x64 ABI requires DF=0 on entry to C/C++ code.  A guest can
    ; legally run with RFLAGS.DF set when a VM-exit occurs, but that flag is
    ; restored from the VMCS on VMRESUME (or from the IRET frame during
    ; teardown), so clearing it here does not alter guest architectural state.
    cld

    ; This is the earliest normal C++-safe VM-exit milestone: host KGS, debug
    ; state, XCR0 and XSS are all restored. If KD sees VM-exit assembly entry
    ; without this trace and no root-fault record, the stall is inside the
    ; fixed assembly preservation prefix rather than VmExitHandler.
    mov ecx, HV_TRACE_VMEXIT_HOST_READY
    sub rsp, 20h
    call HvTraceCurrentVcpuEvent
    add rsp, 20h

    mov rcx, rsp

    sub rsp, 20h
    call VmExitHandler
    add rsp, 20h

    cmp qword ptr [rsp + CTX_HALT_VM], 0
    je vmxAbortParkChecked
    mov rcx, rsp
    sub rsp, 20h
    call PrepareNativeVmxAbortPark
    add rsp, 20h
    test rax, rax
    jz vmxAbortParkChecked
    sub rsp, 20h
    vmptrst qword ptr [rsp + 10h]
    jc vmxAbortParkControlFailure
    jz vmxAbortParkControlFailure
    mov r8, [rsp + 10h]
    add rsp, 20h
    NATIVE_DISPATCH_ABORT_PARK vmxHalt, vmxNestedAbortPark
vmxAbortParkControlFailure:
    add rsp, 20h
    jmp vmxHalt
vmxAbortParkChecked:

    ; Record the resume boundary while the host XSTATE/GPR contract is still
    ; active.  No C++ call may occur after the final guest restore because a
    ; normal Win64 callee may clobber every volatile guest register and XMM
    ; component before VMRESUME consumes the live processor state.
    cmp qword ptr [rsp + CTX_HALT_VM], 0
    jne vmxPreVmresumeTraceDone
    cmp qword ptr [rsp + CTX_ABORT_VM], 0
    jne vmxPreVmresumeTraceDone
    mov ecx, HV_TRACE_PRE_VMRESUME
    sub rsp, 20h
    call HvTraceCurrentVcpuEvent
    add rsp, 20h
vmxPreVmresumeTraceDone:
HvResumeDeferredTeardown::

    mov rcx, rsp
    sub rsp, 20h
    call PrepareNativeRootNmiEntry
    add rsp, 20h

vmxGuestStateCommit:
    ; The handler ran with the host XCR0/XSS contract. Restore the complete
    ; host-saved state first, then switch to the guest mask. This keeps state
    ; for components the guest temporarily disabled from leaking across exits.
    ; A fatal handler cannot provide a valid guest XSTATE image. Do not load
    ; guest-selected XCR0/XSS values on the park or native-teardown branches:
    ; an invalid mask would raise #GP in VMX root before the diagnostic path
    ; can leave VMX.
    cmp qword ptr [rsp + CTX_HALT_VM], 0
    jne vmxStateRestored
    cmp qword ptr [rsp + CTX_ABORT_VM], 0
    jne vmxStateRestored
    NATIVE_RESTORE_XSTATE rsp, byte ptr [g_XstateMode], byte ptr [g_XsavesEnabled], qword ptr [g_XsaveXcr0Mask], qword ptr [g_XsavesMask], xsetbv, wrmsr, xrstors64, xrstor64, fxrstor64

vmxStateRestored:

vmExitDebugHoldLoop:
    cmp dword ptr [g_HvVmExitDebugHold], 0
    je vmExitDebugHoldDone
    pause
    jmp vmExitDebugHoldLoop

vmExitDebugHoldDone:

    ; Windows x64 C/C++ code requires DF=0.  RFLAGS (including the guest's
    ; original DF) is restored by VMRESUME or the IRET teardown path, so this
    ; only normalizes the temporary VMX-root execution context.
    cld

    ; An abort must never execute VMRESUME.  The VMCS still contains the
    ; guest state, so the common restoration path can safely turn VMX off and
    ; jump back to the exact guest RIP/RSP.
    cmp qword ptr [rsp + CTX_HALT_VM], 0
    jne vmxHalt
    cmp qword ptr [rsp + CTX_ABORT_VM], 0
    jne vmxAbort

    ; Restore the guest's KERNEL_GS_BASE before VMRESUME.  VMX does not do
    ; this automatically, and leaving the host value in place breaks the
    ; guest's next SWAPGS/context switch.
    mov rax, [rsp + CTX_GUEST_KGS]
    mov rdx, rax
    shr rdx, 20h
    mov ecx, MSR_KERNEL_GS_BASE
    wrmsr

    ; the private IDT owns entry control independently of guest registers
    sub rsp, 20h
    sidt fword ptr [rsp]
    mov rax, [rsp + 2]
    add rax, NATIVE_ENTRY_OFFSET
    vmptrst qword ptr [rsp + 10h]
    jc vmxEntryControlFailure
    jz vmxEntryControlFailure
    mov r8, [rsp + 10h]
    add rsp, 20h
rootNmiLateDispatchBegin::
    NATIVE_ARM_NMI_ENTRY vmxNmiArmFailure, vmxNmiArmComplete
vmxNmiArmComplete:
    NATIVE_DISPATCH_ENTRY vmxHalt, vmxResumeGuest, vmxLaunchNestedGuest
rootNmiLateDispatchEnd::

vmxEntryControlFailure:
    add rsp, 20h
    jmp vmxHalt

vmxLaunchNestedGuest:
rootNmiLateLaunchBegin::
    NATIVE_RESTORE_GPRS
    vmlaunch
rootNmiLateLaunchEnd::
    jc vmxLaunchFailure
    jz vmxLaunchFailure
    jmp vmxLaunchFailure

vmxResumeGuest:
rootNmiLateResumeBegin::
    NATIVE_RESTORE_GPRS

    ; Keep rsp at the GuestContext until VMRESUME has definitively succeeded.
    ; A failed VMRESUME returns in VMX root with the same stack pointer. This
    ; commit tail must remain free of calls after guest XSTATE/GPR restoration.
    vmresume
rootNmiLateResumeEnd::
    jc vmxResumeFailure
    jz vmxResumeFailure
    ; Intel specifies CF/ZF for a VMRESUME failure.  Treat any unexpected
    ; return as failure as well; executing an arbitrary RET here is unsafe.
    jmp vmxResumeFailure

vmxNmiArmFailure:
    lock inc qword ptr [g_HvRootNmiCaptureFailures]
    mov qword ptr [rsp + CTX_HALT_VM], 1
    jmp vmxHalt

vmxNestedAbortPark:
    ; keep the virtual CPU stopped while root retains its private resources
    cli
vmxNestedAbortParkLoop:
    hlt
    jmp vmxNestedAbortParkLoop

vmxAbort:
    test byte ptr [rsp + CTX_GUEST_CS], 3
    jnz vmxHalt
    mov rcx, rsp
    jmp HvRestoreStateAndReturn

vmxHalt:
    ; Fatal VM-exits (triple fault/invalid guest state) have no valid guest
    ; continuation.  Leave VMX root, clear VMXE, and park this processor
    ; without touching guest CR3 or the VM-exit context.
    cli
    ; vmxHalt can be reached after the guest masks were restored (for example
    ; an unsupported VM-exit or a VMRESUME failure).  Keep the park marker and
    ; all subsequent root-mode instructions on the host XCR0/XSS contract.
    cmp byte ptr [g_XstateMode], XSTATE_SAVE_FXSAVE
    je vmxHaltHostMasksReady
    mov rax, [rsp + HOST_XCR0_FRAME_SLOT]
    mov rdx, rax
    shr rdx, 20h
    mov ecx, 0
    xsetbv
    cmp byte ptr [g_XsavesEnabled], 0
    je vmxHaltHostMasksReady
    mov rax, [rsp + HOST_XSS_FRAME_SLOT]
    mov rdx, rax
    shr rdx, 20h
    mov ecx, MSR_IA32_XSS
    wrmsr
vmxHaltHostMasksReady:
    ; vmxResumeFailure reaches this label after the normal path has already
    ; installed the guest KERNEL_GS_BASE.  Restore the host value before the
    ; C++ marker call; otherwise GS-relative kernel accesses can fault while
    ; this CPU is being parked.
    mov rax, [rsp + HOST_KGS_FRAME_SLOT]
    mov rdx, rax
    shr rdx, 20h
    mov ecx, MSR_KERNEL_GS_BASE
    wrmsr
    sub rsp, 20h
    call RestoreNativeSystemCr3ForFatal
    add rsp, 20h
    mov ecx, HV_TRACE_PRE_VMXOFF
    sub rsp, 20h
    call HvTraceCurrentVcpuEvent
    add rsp, 20h
    mov rcx, rsp
    sub rsp, 20h
    call HvCaptureFatalSnapshotPreVmxoff
    add rsp, 20h
    mov ecx, HV_TRACE_FATAL_SNAPSHOT_COMPLETE
    sub rsp, 20h
    call HvTraceCurrentVcpuEvent
    add rsp, 20h
    sub rsp, 20h
    call MarkCurrentVcpuParked
    add rsp, 20h
    mov ecx, HV_TRACE_FATAL_PARKED
    sub rsp, 20h
    call HvTraceCurrentVcpuEvent
    add rsp, 20h
    sub rsp, 20h
    call HvClearCurrentVmcsAndRecord
    add rsp, 20h
    test al, al
    jz vmxHaltVmclearFailed
    vmxoff
    jc vmxHaltVmxoffFailed
    jz vmxHaltVmxoffFailed
    mov rax, cr4
    btr rax, 0Dh
    mov cr4, rax
    mov ecx, HV_TRACE_POST_VMXOFF
    sub rsp, 20h
    call HvTraceCurrentVcpuEvent
    add rsp, 20h

    ; VMX is off now. Put the Windows IDTR back before KeBugCheckEx so the
    ; ordinary crash path no longer depends on the diagnostic root IDT. Keep
    ; the private IDT on VMXOFF failure, where it is still needed for evidence.
    mov rax, [rsp + CTX_NATIVE_IDT_BASE]
    test rax, rax
    jz vmxHaltBugCheck
    mov r10, rsp
    sub rsp, 20h
    mov rax, [r10 + CTX_NATIVE_IDT_LIMIT]
    mov word ptr [rsp], ax
    mov rax, [r10 + CTX_NATIVE_IDT_BASE]
    mov qword ptr [rsp + 2], rax
    lidt fword ptr [rsp]
    add rsp, 20h
    jmp vmxHaltBugCheck
vmxHaltVmxoffFailed:
    ; Capture VMXOFF's failure flags before any instruction can overwrite them
    ; Bit 63 marks the first-wins slot as committed; bits 0 and 6 retain CF/ZF
    pushfq
    pop rax
    mov rdx, rax
    bts rdx, 3Fh
    xor eax, eax
    lock cmpxchg qword ptr [g_HvVmxOffFailureFlagsAsm], rdx
    jmp vmxHaltBugCheck
vmxHaltVmclearFailed:
    sub rsp, 20h
    call HvFailVmcsClear
    add rsp, 20h
vmxHaltBugCheck:
    mov rcx, rsp
    sub rsp, 20h
    call HvFatalBugCheck
    add rsp, 20h
    ; Keep interrupts disabled while parked. The current RSP is the private
    ; VMX stack, not a Windows thread stack, so an IRQ here could enter the
    ; kernel on an invalid stack and create a second fault.
vmxHaltLoop:
    hlt
    jmp vmxHaltLoop

vmxResumeFailure:
    ; A failed VMRESUME means the VMCS contains invalid guest state or a
    ; malformed control field.  Ask C++ to validate the saved frame before
    ; choosing native teardown; only an invalid frame falls through to park.
    pushfq
    pop rbx                         ; preserve VMRESUME CF/ZF flags
    xor r12d, r12d
    jmp vmxEntryFailureHostState
vmxLaunchFailure:
    pushfq
    pop rbx
    mov r12d, 1
vmxEntryFailureHostState:
    cmp byte ptr [g_XstateMode], XSTATE_SAVE_FXSAVE
    je vmxResumeFailureHostMasksReady
    mov rax, [rsp + HOST_XCR0_FRAME_SLOT]
    mov rdx, rax
    shr rdx, 20h
    mov ecx, 0
    xsetbv
    cmp byte ptr [g_XsavesEnabled], 0
    je vmxResumeFailureHostMasksReady
    mov rax, [rsp + HOST_XSS_FRAME_SLOT]
    mov rdx, rax
    shr rdx, 20h
    mov ecx, MSR_IA32_XSS
    wrmsr
vmxResumeFailureHostMasksReady:
    mov rax, [rsp + HOST_KGS_FRAME_SLOT]
    mov rdx, rax
    shr rdx, 20h
    mov ecx, MSR_KERNEL_GS_BASE
    wrmsr
    mov rcx, rsp
    mov rdx, rbx
    mov r8, r12
    sub rsp, 20h
    call HandleNativeVmEntryFailure
    add rsp, 20h
    mov ecx, HV_TRACE_VMRESUME_FAIL
    sub rsp, 20h
    call HvTraceCurrentVcpuEvent
    add rsp, 20h
    cmp qword ptr [rsp + CTX_HALT_VM], 0
    jne vmxHalt
    cmp qword ptr [rsp + CTX_ABORT_VM], 0
    jne vmxAbort
    jmp vmxHalt
HvVmExitEntryPoint endp

; HvRestoreStateAndReturn
; Called while tearing down a temporary guest handoff or an unload request.
; RCX = Pointer to GuestContext
HvRestoreStateAndReturn proc
HvNativeRestoreMappingBegin::
    ; The C++ handler calls this routine without returning when VMX is being
    ; torn down.  Copy every value needed after CR3 is changed into a spill
    ; area below the guest return frame.  The VM-exit context lives on the host
    ; stack and may not be mapped by guest page tables.
    ; Interrupts must remain disabled until IRETQ restores the guest RFLAGS;
    ; otherwise an interrupt between VMXOFF and CR3/segment restoration could
    ; vector through the host IDT while executing under guest address space.
    cli
    mov r10, rcx                         ; host GuestContext pointer
    mov rbx, r10
    ; vmx does not restore IA32_KERNEL_GS_BASE, so the exit epilogue leaves
    ; the guest value installed until the host value is restored here
    mov rax, [r10 + HOST_KGS_CONTEXT_SLOT]
    mov rdx, rax
    shr rdx, 20h
    mov ecx, MSR_KERNEL_GS_BASE
    wrmsr
    ; the teardown callback runs as ordinary host C++ code. Restore the host
    ; XCR0/XSS contract before entering it, then restore the guest masks after
    ; VMXOFF and before the native IRET handoff.
    cmp byte ptr [g_XstateMode], XSTATE_SAVE_FXSAVE
    je teardownHostMasksReady
    mov rax, [r10 + HOST_XCR0_FRAME_SLOT]
    mov rdx, rax
    shr rdx, 20h
    mov ecx, 0
    xsetbv
    ; restore host IA32_XSS before entering the callback when XSAVES is active
    cmp byte ptr [g_XsavesEnabled], 0
    je teardownHostMasksReady
    mov rax, [r10 + HOST_XSS_FRAME_SLOT]
    mov rdx, rax
    shr rdx, 20h
    mov ecx, MSR_IA32_XSS
    wrmsr
teardownHostMasksReady:
    cmp qword ptr [rbx + CTX_NATIVE_RESTORE], 0
    je restoreInvalid
    sub rsp, 20h
    mov rcx, rbx
    call PrepareCurrentVcpuTeardown
    add rsp, 20h
    NATIVE_DISPATCH_TEARDOWN_MARKER teardownMarkerInvalid, teardownMarkerAuthorized, teardownMarkerDeferred
teardownMarkerDeferred:
    NATIVE_RESTORE_DEFERRED_STACK
    jmp HvResumeDeferredTeardown
teardownMarkerInvalid:
    ; An authenticated VMCALL is not enough by itself.  If the stop
    ; rendezvous did not publish the one-shot owner token, leave through the
    ; diagnostic park path instead of manufacturing a native IRET frame.
    mov r10, rbx
    mov qword ptr [r10 + CTX_ABORT_VM], 0
    mov qword ptr [r10 + CTX_HALT_VM], 1
    jmp restoreInvalid
teardownMarkerAuthorized:
    mov r10, rbx

    mov r11, [r10 + CTX_GUEST_RSP]
    mov r12, [r10 + CTX_GUEST_CS]
    mov r13, [r10 + CTX_GUEST_SS]
    lea r14, HvNativeCallFarReturn
    mov r15, [r10 + CTX_RFLAGS]

    ; CS and RIP must be valid. In 64-bit mode IRETQ always pops
    ; SS:RSP, even for a CPL0-to-CPL0 return, and Intel permits a null SS when
    ; the target is 64-bit and CPL is not 3. Keep the captured SS verbatim.
    test r12, r12
    jz restoreInvalid
    test r14, r14
    jz restoreInvalid

    ; Reject non-canonical control-flow addresses before touching guest memory.
    mov rax, r11
    mov rdx, rax
    movzx ecx, byte ptr [g_LinearAddressBits]
    cmp ecx, 57
    je restoreRspCanonical57
    shl rdx, 10h
    sar rdx, 10h
    jmp short restoreRspCanonicalCompare
restoreRspCanonical57:
    shl rdx, 7
    sar rdx, 7
restoreRspCanonicalCompare:
    cmp rdx, rax
    jne restoreInvalid
    mov rax, r14
    mov rdx, rax
    movzx ecx, byte ptr [g_LinearAddressBits]
    cmp ecx, 57
    je restoreRipCanonical57
    shl rdx, 10h
    sar rdx, 10h
    jmp short restoreRipCanonicalCompare
restoreRipCanonical57:
    shl rdx, 7
    sar rdx, 7
restoreRipCanonicalCompare:
    cmp rdx, rax
    jne restoreInvalid

    mov eax, r12d
    and eax, 3
    mov ecx, r13d
    and ecx, 3
    cmp eax, ecx
    jne restoreInvalid
    cmp eax, 0
    je restoreRing0
    ; The native teardown callback always runs at CPL0.  There is no safe
    ; ring-3 stack/page-table transition in this driver, so reject it rather
    ; than manufacturing an IRET frame that could fault under KPTI.
    jmp restoreInvalid

    ; Intel 64-bit IRETQ unconditionally pops RIP, CS, RFLAGS, RSP
    ; and SS, even when returning to CPL0. Build the complete five-qword frame
    ; the native path skips the deferred RETF and returns to the outer frame
restoreRing0:
    movzx ecx, byte ptr [g_LinearAddressBits]
    NATIVE_CALL_DERIVE_AREAS restoreInvalid, ecx

restoreFrameReady:
    NATIVE_CALL_WRITE_IRET

    mov rax, [r10 + CTX_RAX]
    mov [r9 + RST_RAX], rax
    mov rax, [r10 + CTX_RCX]
    mov [r9 + RST_RCX], rax
    mov rax, [r10 + CTX_RDX]
    mov [r9 + RST_RDX], rax
    mov rax, [r10 + CTX_RBX]
    mov [r9 + RST_RBX], rax
    mov rax, [r10 + CTX_RBP]
    mov [r9 + RST_RBP], rax
    mov rax, [r10 + CTX_RSI]
    mov [r9 + RST_RSI], rax
    mov rax, [r10 + CTX_RDI]
    mov [r9 + RST_RDI], rax
    mov rax, [r10 + CTX_R8]
    mov [r9 + RST_R8], rax
    mov rax, [r10 + CTX_R9]
    mov [r9 + RST_R9], rax
    mov rax, [r10 + CTX_R10]
    mov [r9 + RST_R10], rax
    mov rax, [r10 + CTX_R11]
    mov [r9 + RST_R11], rax
    mov rax, [r10 + CTX_R12]
    mov [r9 + RST_R12], rax
    mov rax, [r10 + CTX_R13]
    mov [r9 + RST_R13], rax
    mov rax, [r10 + CTX_R14]
    mov [r9 + RST_R14], rax
    mov rax, [r10 + CTX_R15]
    mov [r9 + RST_R15], rax

    mov rax, [r10 + CTX_GUEST_CR3]
    mov [r9 + RST_CR3], rax
    mov rax, [r10 + CTX_GUEST_CR0]
    mov [r9 + RST_CR0], rax
    lea rax, [r11 + NATIVE_CALL_RETURN_RSP_OFFSET]
    mov [r9 + RST_GUEST_RSP], rax
    mov [r9 + RST_GUEST_RIP], r14
    mov [r9 + RST_RFLAGS], r15
    mov [r9 + RST_GUEST_CS], r12
    mov [r9 + RST_GUEST_SS], r13
    mov [r9 + RST_FRAME_RSP], r8
    mov rax, [r10 + CTX_NATIVE_IDT_LIMIT]
    mov word ptr [r9 + RST_IDTR_LIMIT], ax
    mov rax, [r10 + CTX_NATIVE_IDT_BASE]
    mov qword ptr [r9 + RST_IDTR_BASE], rax
    mov rax, [r10 + CTX_NATIVE_RESTORE]
    mov rdx, [rax + NATIVE_GDT_BASE]
    mov [r9 + RST_GDTR_BASE], rdx
    mov rdx, [rax + NATIVE_GDT_LIMIT]
    mov word ptr [r9 + RST_GDTR_LIMIT], dx
    mov rdx, [rax + NATIVE_DATA_SELECTORS]
    mov [r9 + RST_DATA_SELECTORS], rdx
    lea r12, [rax + NATIVE_HANDOFF_AFTER_IMAGE]
    NATIVE_LOAD_SEALED_HANDOFF r12, r13, r10, restoreInvalid
    mov [r9 + RST_CR4], rax
    mov rsi, r8
    mov rbp, r9

    cmp byte ptr [g_CetVmcsEnabled], 0
    je teardownLegacyVmxoff
    mov r15, rbx
    mov rcx, r15
    lea rdx, [r15 - NATIVE_SSP_COMMIT_BYTES]
    sub rsp, 20h
    call PrepareNativeSspHandoff
    add rsp, 20h
    mov edi, eax
    lea rsp, [r15 - NATIVE_SSP_COMMIT_BYTES]
    ; preserve the native spill independently of the bridge's guest registers
    mov [rsp + NATIVE_SSP_SPILL_SLOT], rbp
    mov [rsp + NATIVE_SSP_IRET_SLOT], rsi
    sidt fword ptr [rsp]
    mov r12, [rsp + 2]
    add r12, NATIVE_SSP_BRIDGE_OFFSET
    mov r14, [r12 + 48h]
    cmp edi, 2
    je teardownSspCancelPre
    cmp edi, 1
    jne teardownSspFailed
rootSspCommitBegin::
    NATIVE_SSP_ARM_COMMIT r12, r15, r14, teardownSspCancelPre
    vmresume
rootSspEarlyFailBegin::
    setc dl
    setz al
    movzx edx, dl
    movzx eax, al
    mov dword ptr [r12 + 30h], 3
rootSspEarlyFailEnd::
    shl eax, 6
    or eax, edx
    mov [r12 + 78h], rax
    jmp teardownSspCancelEarly

rootSspHostBegin::
HvNativeSspBridgeExit::
    cli
    sidt fword ptr [rsp]
    mov r12, [rsp + 2]
    add r12, NATIVE_SSP_BRIDGE_OFFSET
    mov r15, rbx
    mov r14, [r12 + 48h]
    NATIVE_SSP_CONFIRM_EXIT r12, r15, r14, teardownSspFailed, teardownSspFailed
    mov rbp, [rsp + NATIVE_SSP_SPILL_SLOT]
    mov rsi, [rsp + NATIVE_SSP_IRET_SLOT]
    mov rbx, r15
    NATIVE_SSP_CLEAR_CURRENT r12, r15, r14, teardownSspFailed
    ; the old handoff receipt remains independent of the SSP transaction
    mov rdi, r12
    mov r10, r15
    mov rax, [r10 + CTX_NATIVE_RESTORE]
    test rax, rax
    jz teardownSspFailed
    lea r12, [rax + NATIVE_HANDOFF_AFTER_IMAGE]
    NATIVE_LOAD_SEALED_HANDOFF r12, r13, r15, teardownSspFailed
    cmp r13, r14
    jne teardownSspFailed
    vmxoff
    NATIVE_RECORD_VMXOFF r12, r13, teardownVmxoffFailed, teardownReceiptFailed
    mov r10, rbx
    mov r9, rbp
    mov r8, rsi
    jmp teardownNativeStateReady
rootSspHostEnd::

HvNativeSspBridgeGuest::
    vmcall
    ud2

teardownSspCancelPre::
    mov dword ptr [r12 + 3Ch], 2
    mov rax, 100000000h
    lock or qword ptr [r12 + 30h], rax
    jmp teardownSspCancel
teardownSspCancelEarly::
    mov dword ptr [r12 + 30h], 3
    cmp qword ptr [r12 + 78h], 1
    je teardownSspEarlyReady
    cmp qword ptr [r12 + 78h], 40h
    jne teardownSspFailed
teardownSspEarlyReady:
    mov dword ptr [r12 + 3Ch], 3
    mov rax, 100000000h
    lock or qword ptr [r12 + 30h], rax
teardownSspCancel:
    NATIVE_RESTORE_HOST_XSTATE_SELECTORS r15, byte ptr [g_XstateMode], byte ptr [g_XsavesEnabled], xsetbv, wrmsr
    mov rax, [r15 + HOST_KGS_FRAME_SLOT]
    mov rdx, rax
    shr rdx, 20h
    mov ecx, MSR_KERNEL_GS_BASE
    wrmsr
    cld
    mov rsp, r15
    mov rcx, r15
    sub rsp, 20h
    call CancelNativeSspHandoff
    add rsp, 20h
    cmp rax, 2
    jne teardownSspFailed
    jmp HvResumeDeferredTeardown

teardownSspFailed:
    ; failed or unexpected entry never reaches ordinary clear and VMXOFF
    mov r15, rbx
    NATIVE_RESTORE_HOST_XSTATE_SELECTORS r15, byte ptr [g_XstateMode], byte ptr [g_XsavesEnabled], xsetbv, wrmsr
    mov rax, [r15 + HOST_KGS_FRAME_SLOT]
    mov rdx, rax
    shr rdx, 20h
    mov ecx, MSR_KERNEL_GS_BASE
    wrmsr
    cld
    mov rsp, r15
    mov rcx, r15
    sub rsp, 20h
    call FailNativeSspHandoff
    add rsp, 20h
teardownSspFailedLoop:
    cli
    hlt
    jmp teardownSspFailedLoop

teardownLegacyVmxoff:
    ; Leave VMX while all host MSRs and the host page table are still active.
    mov ecx, HV_TRACE_PRE_VMXOFF
    sub rsp, 20h
    call HvTraceCurrentVcpuEvent
    add rsp, 20h
    sub rsp, 20h
    call HvClearCurrentVmcsAndRecord
    add rsp, 20h
    test al, al
    jz teardownVmclearFailed
    vmxoff
    NATIVE_RECORD_VMXOFF r12, r13, teardownVmxoffFailed, teardownReceiptFailed
    mov r10, rbx
    mov ecx, HV_TRACE_POST_VMXOFF
    sub rsp, 20h
    call HvTraceCurrentVcpuEvent
    add rsp, 20h
    mov r10, rbx
    mov r9, rbp
    mov r8, rsi

teardownNativeStateReady:
    ; reload selector caches before the MSR bases they would overwrite
    ; the descriptor contract retains the native GDT and selector identities
    lgdt fword ptr [r9 + RST_GDTR_LIMIT]
    mov rax, [r9 + RST_DATA_SELECTORS]
    mov ds, ax
    shr rax, 10h
    mov es, ax
    ; keep hardware breakpoints out of the selector and base handoff
    mov eax, 400h
    mov dr7, rax

    ; pair each selector load with its base write before guest debug state
    mov r11, [r9 + RST_DATA_SELECTORS]
    shr r11, 20h
    mov ecx, MSR_FS_BASE
    mov rax, [r10 + CTX_GUEST_FS]
    mov rdx, rax
    shr rdx, 20h
    mov fs, r11w
    wrmsr
    shr r11, 10h
    mov ecx, MSR_GS_BASE
    mov rax, [r10 + CTX_GUEST_GS]
    mov rdx, rax
    shr rdx, 20h
    mov gs, r11w
    wrmsr
    mov ecx, MSR_KERNEL_GS_BASE
    mov rax, [r10 + CTX_GUEST_KGS]
    mov rdx, rax
    shr rdx, 20h
    wrmsr
    mov rax, [r10 + CTX_GUEST_DR7]
    mov dr7, rax
    mov ecx, MSR_IA32_DEBUGCTL
    mov rax, [r10 + CTX_GUEST_DEBUGCTL]
    mov rdx, rax
    shr rdx, 20h
    wrmsr
    mov ecx, MSR_IA32_EFER
    mov rax, [r10 + CTX_GUEST_EFER]
    mov rdx, rax
    shr rdx, 20h
    wrmsr
    mov ecx, MSR_IA32_PAT
    mov rax, [r10 + CTX_GUEST_PAT]
    mov rdx, rax
    shr rdx, 20h
    wrmsr
    mov ecx, MSR_IA32_SYSENTER_CS
    mov rax, [r10 + CTX_SYSENTER_CS]
    xor edx, edx
    wrmsr
    mov ecx, MSR_IA32_SYSENTER_ESP
    mov rax, [r10 + CTX_SYSENTER_ESP]
    mov rdx, rax
    shr rdx, 20h
    wrmsr
    mov ecx, MSR_IA32_SYSENTER_EIP
    mov rax, [r10 + CTX_SYSENTER_EIP]
    mov rdx, rax
    shr rdx, 20h
    wrmsr

    ; consume the same fixed image before installing the native guest selectors
    NATIVE_RESTORE_XSTATE r10, byte ptr [g_XstateMode], byte ptr [g_XsavesEnabled], qword ptr [g_XsaveXcr0Mask], qword ptr [g_XsavesMask], xsetbv, wrmsr, xrstors64, xrstor64, fxrstor64
    ; restore the VMCS-managed CET MSRs before native handoff
    ; the checked bridge has already installed the inactive guest's live SSP
    NATIVE_RESTORE_CET_MSRS r10, byte ptr [g_CetVmcsEnabled], wrmsr
    ; HOST_IDTR_BASE uses the private VMX-root table. Restore the exact native
    ; Windows IDTR immediately before the architectural handoff. Interrupts
    ; remain disabled until IRETQ restores the guest RFLAGS.
    lidt fword ptr [r9 + RST_IDTR_LIMIT]

    ; VMXOFF leaves CR4.VMXE set. Install the guest CR4/CR3 pair only after
    ; all host-context reads and lifecycle callbacks are complete.
    mov rax, [r9 + RST_CR0]
    mov cr0, rax
    mov rax, [r9 + RST_CR4]
    mov cr4, rax
    mov rdx, cr4
    NATIVE_RECORD_CR4_RESTORE r12, r13, rdx, rax, teardownReceiptFailed
    cmp byte ptr [g_CetVmcsEnabled], 0
    je teardownSspRestored
    cmp qword ptr [rdi + 30h], 6
    jne teardownReceiptFailed
    cmp [rdi + 20h], r10
    jne teardownReceiptFailed
    cmp [rdi + 48h], r13
    jne teardownReceiptFailed
    mov dword ptr [rdi + 30h], 7
teardownSspRestored:
IF KNHV_NATIVE_HOST_MEMORY
    ; use the opposite PGE value until CR3 is installed so the final transition flushes all PCIDs
    btc rax, 7
    mov cr4, rax
ENDIF
    mov rax, [r9 + RST_CR3]
    mov cr3, rax
IF KNHV_NATIVE_HOST_MEMORY
    mov rax, cr4
    btc rax, 7
    mov cr4, rax
ENDIF

    ; Never dereference r10/r9 after CR3 changes.  r8 still points to the
    ; guest frame and is therefore used to derive the guest spill pointer.
    mov rsp, r8
    NATIVE_CALL_SPILL_FROM_FRAME r11, rsp

    mov rax, [r11 + RST_RAX]
    mov rcx, [r11 + RST_RCX]
    mov rdx, [r11 + RST_RDX]
    mov rbx, [r11 + RST_RBX]
    mov rbp, [r11 + RST_RBP]
    mov rsi, [r11 + RST_RSI]
    mov rdi, [r11 + RST_RDI]
    mov r8,  [r11 + RST_R8]
    mov r9,  [r11 + RST_R9]
    mov r10, [r11 + RST_R10]
    mov r12, [r11 + RST_R12]
    mov r13, [r11 + RST_R13]
    mov r14, [r11 + RST_R14]
    mov r15, [r11 + RST_R15]
    mov r11, [r11 + RST_R11]
    iretq

teardownReceiptFailed:
    ; VMXOFF already succeeded, so this path must not touch VMCS or retry VMXOFF
    cli
    NATIVE_FAIL_HANDOFF r12
teardownReceiptFailedLoop:
    hlt
    jmp teardownReceiptFailedLoop

teardownVmxoffFailed:
    ; VMXOFF failed, so VMX root and the host stack are still authoritative.
    ; Preserve that diagnosable state instead of clearing VMXE or attempting
    ; the guest CR3/IRET transition with an active VMCS.
    cli
    ; Record the raw VMXOFF flags before calls or stores change them
    pushfq
    pop rax
    mov rdx, rax
    bts rdx, 3Fh
    xor eax, eax
    lock cmpxchg qword ptr [g_HvVmxOffFailureFlagsAsm], rdx
    mov r10, rbx
    mov qword ptr [r10 + CTX_HALT_VM], 1
    mov rcx, r10
    sub rsp, 20h
    call HvCaptureFatalSnapshotPreVmxoff
    add rsp, 20h
    mov ecx, HV_TRACE_FATAL_SNAPSHOT_COMPLETE
    sub rsp, 20h
    call HvTraceCurrentVcpuEvent
    add rsp, 20h
    sub rsp, 20h
    call MarkCurrentVcpuParked
    add rsp, 20h
    mov ecx, HV_TRACE_FATAL_PARKED
    sub rsp, 20h
    call HvTraceCurrentVcpuEvent
    add rsp, 20h
    mov r10, rbx
    mov rcx, r10
    sub rsp, 20h
    call HvFatalBugCheck
    add rsp, 20h
teardownVmxoffFailedLoop:
    hlt
    jmp teardownVmxoffFailedLoop

teardownVmclearFailed:
    sub rsp, 20h
    call HvFailVmcsClear
    add rsp, 20h
    jmp teardownVmxoffFailedLoop

restoreInvalid:
    ; There is no safe architectural return for malformed state.  Park this
    ; processor with interrupts disabled instead of executing a guessed RET or
    ; IRET frame, which would turn the original error into a triple fault.
    cli
    ; No guest continuation is possible here.  Restore host XCR0/XSS before
    ; calling the park marker, whose implementation is normal kernel C++.
    cmp byte ptr [g_XstateMode], XSTATE_SAVE_FXSAVE
    je restoreInvalidHostMasksReady
    mov rax, [r10 + HOST_XCR0_FRAME_SLOT]
    mov rdx, rax
    shr rdx, 20h
    mov ecx, 0
    xsetbv
    cmp byte ptr [g_XsavesEnabled], 0
    je restoreInvalidHostMasksReady
    mov rax, [r10 + HOST_XSS_FRAME_SLOT]
    mov rdx, rax
    shr rdx, 20h
    mov ecx, MSR_IA32_XSS
    wrmsr
restoreInvalidHostMasksReady:
    ; vmxAbort reaches this path before the normal VMRESUME epilogue restores
    ; the host KERNEL_GS_BASE.  Restore the host per-CPU value before invoking
    ; the C++ marker, whose KPCR access is GS-relative.
    ; r10 points at the VM-exit GuestContext/frame base (the XSAVE area starts
    ; at offset zero), so the host shadow is in its reserved tail slot.
    mov rax, [r10 + HOST_KGS_CONTEXT_SLOT]
    mov rdx, rax
    shr rdx, 20h
    mov ecx, MSR_KERNEL_GS_BASE
    wrmsr
    mov ecx, HV_TRACE_PRE_VMXOFF
    sub rsp, 20h
    call HvTraceCurrentVcpuEvent
    add rsp, 20h
    ; HvTraceCurrentVcpuEvent is a normal Win64 callee and may clobber R10.
    ; Reload the nonvolatile context anchor before passing it to the snapshot.
    mov r10, rbx
    mov rcx, r10
    sub rsp, 20h
    call HvCaptureFatalSnapshotPreVmxoff
    add rsp, 20h
    mov ecx, HV_TRACE_FATAL_SNAPSHOT_COMPLETE
    sub rsp, 20h
    call HvTraceCurrentVcpuEvent
    add rsp, 20h
    mov r10, rbx
    sub rsp, 20h
    call MarkCurrentVcpuParked
    add rsp, 20h
    mov ecx, HV_TRACE_FATAL_PARKED
    sub rsp, 20h
    call HvTraceCurrentVcpuEvent
    add rsp, 20h
    ; the park callback may clobber volatile R10
    ; restore the frame pointer before VMXOFF and the fatal diagnostic call
    mov r10, rbx
    sub rsp, 20h
    call HvClearCurrentVmcsAndRecord
    add rsp, 20h
    test al, al
    jz restoreInvalidVmclearFailed
    vmxoff
    jc restoreInvalidVmxoffFailed
    jz restoreInvalidVmxoffFailed
    mov rax, cr4
    btr rax, 0Dh
    mov cr4, rax
    mov ecx, HV_TRACE_POST_VMXOFF
    sub rsp, 20h
    call HvTraceCurrentVcpuEvent
    add rsp, 20h
    jmp restoreInvalidBugCheck
restoreInvalidVmxoffFailed:
    ; Keep the original VMXOFF CF/ZF in the first-wins diagnostic slot
    pushfq
    pop rax
    mov rdx, rax
    bts rdx, 3Fh
    xor eax, eax
    lock cmpxchg qword ptr [g_HvVmxOffFailureFlagsAsm], rdx
    jmp restoreInvalidBugCheck
restoreInvalidVmclearFailed:
    sub rsp, 20h
    call HvFailVmcsClear
    add rsp, 20h
restoreInvalidBugCheck:
    mov r10, rbx
    mov rcx, r10
    sub rsp, 20h
    call HvFatalBugCheck
    add rsp, 20h
    ; Keep interrupts disabled while parked for the same private-stack reason
    ; as the VM-exit fatal path above.
restoreInvalidLoop:
    hlt
    jmp restoreInvalidLoop
HvNativeRestoreMappingEnd::
HvRestoreStateAndReturn endp

end
