; VMX launch transition and VMCALL bridge
include vmx_asm.inc
include native_call.inc
include native_far_call.inc
include native_return_preflight.inc
include native_launch_frame.inc
include native_launch_stack.inc
.errnz NATIVE_CALL_STACK_BYTES - NATIVE_FAR_BODY_BYTES

.code

PUBLIC HvLaunchGuest
PUBLIC GuestStartThunk
PUBLIC EnableHvCallback
PUBLIC HvNativeLaunchFirstCpuidInstruction, HvNativeLaunchFirstCpuidContinuation
IF KNHV_NATIVE_HOST_MEMORY
PUBLIC EnablePreparedHvCallback
ENDIF
PUBLIC HvCall
PUBLIC HvNativeCallMappingBegin
PUBLIC HvNativeCallMappingEnd
PUBLIC HvNativeCallInstruction
PUBLIC HvNativeCallContinuation
PUBLIC HvNativeCallFarReturn
IF KNHV_NATIVE_HOST_MEMORY
PUBLIC HvNativeReturnPreflightInstruction, HvNativeReturnPreflightContinuation
ENDIF

HvLaunchGuest proc frame
    ; Keep a private failure stack so a VMfailValid/VMfailInvalid return cannot
    ; overwrite the caller's shadow space. Guest RIP/RSP are prepared once by
    ; SetupVmcs and are intentionally not rewritten in this final transition.
    sub rsp, 200h
    .allocstack 200h
    .endprolog
    lock inc dword ptr [g_HvLaunchGuestEntered]

    ; Never execute a VMX instruction after a failed preparation or an
    ; unexpected VMXOFF. The C++ caller treats this token as a non-VMX path.
    mov rax, cr4
    test rax, CR4_VMXE
    jz launchNotVmx

    lock inc dword ptr [g_HvLaunchVmlaunchIssued]
    vmlaunch
    NATIVE_LAUNCH_CAPTURE_STATUS
    lock inc dword ptr [g_HvLaunchVmlaunchReturned]
    add rsp, 200h
    ret

launchNotVmx:
    mov rax, VMX_LAUNCH_NOT_VMX_MAGIC
    add rsp, 200h
    ret
HvLaunchGuest endp

; guest start and restore thunk
; the launch contract keeps the initial guest stack as a complete register frame.  The
; VMCS guest RIP points here, so a successful VM-entry restores the interrupted
; DPC context and returns to the original caller without executing C++ code in
; VMX non-root mode.
; the synthetic prologue is unreachable; the guest inherits the saved frame and RBP anchor
GuestStartThunkFrame proc frame
    NATIVE_LAUNCH_FRAME_PROLOG guestSyntheticFrameReady
GuestStartThunk::
    db 0F3h, 00Fh, 01Eh, 0FAh
    mov eax, 04B4E5350h
    mov ecx, 0
HvNativeLaunchFirstCpuidInstruction::
    cpuid
HvNativeLaunchFirstCpuidContinuation::
    cmp byte ptr [g_CetVmcsEnabled], 0
    je guestCetBootstrapReady
    mov eax, 04B4E5350h
    mov ecx, 1
    cpuid
guestCetBootstrapReady:
    ; Keep this thunk side-effect free under the guest CR3. The restore
    ; path only touches the launch frame before returning to Windows; the first
    ; real VM-exit records guest entry after host state is available.
    NATIVE_LAUNCH_FRAME_RESTORE guestStartEpilog, guestStartReturn
GuestStartThunkFrame endp

; the fixed 188h frame retains the original register and flags slots
; slot 180h holds the original RBP for the recognized epilogue
; success enters GuestStartThunk with the same frame and live RBP anchor
EnableHvCallback proc frame
    NATIVE_LAUNCH_FRAME_PROLOG enableHvFrameReady

    ; the saved RCX at 168h is the original Context; GuestSp is the fixed frame base
    mov rcx, [rsp + 168h]
    lea rdx, [rsp]
    lea r8, GuestStartThunk
    lock inc dword ptr [g_HvLaunchAssemblyEntered]
    ; the launch frame doubles as the guest stack, so its first 20h bytes are
    ; not the caller-owned shadow space required by the Win64 ABI
    ; move the call area below the frame to keep C++ home slots out of saved XMM state
    sub rsp, 20h
    call PrepareHvCallback
    add rsp, 20h
    test al, al
    jz enableHvRestore

IF KNHV_NATIVE_HOST_MEMORY
    ; the runtime joins every IPI before the outer DPC frame is restored
    sub rsp, 20h
    call RunPreparedNativeLaunchFrozen
    add rsp, 20h
    jmp enableHvRestore
ELSE
    mov ecx, HV_TRACE_PRE_VMLAUNCH
    sub rsp, 20h
    call HvTraceCurrentVcpuEvent
    add rsp, 20h
    mov ecx, HV_FAULT_BEFORE_VMLAUNCH
    sub rsp, 20h
    call HvFaultInjectedCurrent
    add rsp, 20h
    test al, al
    jnz injectedLaunchFailure
    mov ecx, HV_FAULT_VMLAUNCH_FAIL
    sub rsp, 20h
    call HvFaultInjectedCurrent
    add rsp, 20h
    test al, al
    jnz injectedLaunchFailure
    ; publish the per-CPU launched state immediately before
    ; VMLAUNCH because a successful instruction never returns to this frame.
    ; A VMfail path returns here and is then rolled back by AbortHvLaunch.
    sub rsp, 20h
    call MarkCurrentVcpuLaunched
    add rsp, 20h
    test al, al
    jz launchMarkerFailure
    sub rsp, 20h
    call HvLaunchGuest
    add rsp, 20h
    mov rcx, rax
    sub rsp, 20h
    call AbortHvLaunch
    add rsp, 20h
    jmp enableHvRestore

injectedLaunchFailure:
    xor ecx, ecx
    sub rsp, 20h
    call AbortHvLaunch
    add rsp, 20h
    jmp enableHvRestore

launchMarkerFailure:
    mov rcx, VMX_LAUNCH_MARKER_FAILURE_MAGIC
    sub rsp, 20h
    call AbortHvLaunch
    add rsp, 20h

ENDIF
enableHvRestore:
    NATIVE_LAUNCH_FRAME_RESTORE enableHvEpilog, enableHvReturn
EnableHvCallback endp

IF KNHV_NATIVE_HOST_MEMORY
; the successful guest returns to this inner IPI caller using its own flags
EnablePreparedHvCallback proc frame
    .endprolog
    db 0F3h, 00Fh, 01Eh, 0FAh
    NATIVE_LAUNCH_STACK_CHECK g_HvNativeLaunchStackGuard, preparedStackRejected
    jmp HvPreparedLaunchFrame
preparedStackRejected:
    ret
EnablePreparedHvCallback endp

; keep the bounded stack check outside the 237-byte frame prologue
HvPreparedLaunchFrame proc frame
    NATIVE_LAUNCH_FRAME_PROLOG enablePreparedFrameReady
    mov rcx, [rsp + 168h]
    lea rdx, [rsp]
    lea r8, GuestStartThunk
    sub rsp, 20h
    call PrepareFrozenHvCallback
    add rsp, 20h
    test al, al
    ; rejection leaves cleanup with the runtime owner after the API joins
    jz enablePreparedRestore
    mov ecx, HV_TRACE_PRE_VMLAUNCH
    sub rsp, 20h
    call HvTraceCurrentVcpuEvent
    add rsp, 20h
    mov ecx, HV_FAULT_BEFORE_VMLAUNCH
    sub rsp, 20h
    call HvFaultInjectedCurrent
    add rsp, 20h
    test al, al
    jnz preparedInjectedFailure
    mov ecx, HV_FAULT_VMLAUNCH_FAIL
    sub rsp, 20h
    call HvFaultInjectedCurrent
    add rsp, 20h
    test al, al
    jnz preparedInjectedFailure
    sub rsp, 20h
    call MarkCurrentVcpuLaunched
    add rsp, 20h
    test al, al
    jz preparedMarkerFailure
    sub rsp, 20h
    call HvLaunchGuest
    add rsp, 20h
    mov rcx, rax
    sub rsp, 20h
    call AbortHvLaunch
    add rsp, 20h
    jmp enablePreparedRestore
preparedInjectedFailure:
    xor ecx, ecx
    sub rsp, 20h
    call AbortHvLaunch
    add rsp, 20h
    jmp enablePreparedRestore
preparedMarkerFailure:
    mov rcx, VMX_LAUNCH_MARKER_FAILURE_MAGIC
    sub rsp, 20h
    call AbortHvLaunch
    add rsp, 20h
enablePreparedRestore:
    NATIVE_LAUNCH_FRAME_RESTORE enablePreparedEpilog, enablePreparedReturn
HvPreparedLaunchFrame endp
ENDIF

; HvCall (VMCALL Wrapper)
; RCX = Magic, RDX = Command, R8 = Arg1, R9 = Arg2
HvCall proc frame
HvNativeCallMappingBegin::
    db 0F3h, 00Fh, 01Eh, 0FAh
IF KNHV_NATIVE_HOST_MEMORY
    NATIVE_RETURN_PREFLIGHT HvNativeReturnPreflightInstruction, HvNativeReturnPreflightContinuation, nativeCallRejected
    jmp nativeCallPrepared
nativeCallRejected::
    ret
nativeCallPrepared::
ENDIF
    NATIVE_FAR_OUTER_PROLOG nativeCallAllocated, nativeCallFlags
    NATIVE_FAR_ENTER HvNativeCallFarEntry
HvNativeCallFarReturn::
    xor rax, rax
    NATIVE_FAR_OUTER_EPILOG HvNativeCallReturn
HvCall endp

HvNativeCallFarBody proc frame
    NATIVE_FAR_BODY_PROLOG HvNativeCallFarEntry
HvNativeCallInstruction::
    vmcall
HvNativeCallContinuation::
    db 048h, 0CBh
HvNativeCallMappingEnd::
HvNativeCallFarBody endp

end
