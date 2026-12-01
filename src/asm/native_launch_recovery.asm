include vmx_asm.inc
include native_xstate_transfer.inc
include native_root_nmi.inc
include native_launch_recovery.inc

IF KNHV_NATIVE_HOST_MEMORY
extern PrepareNativeLaunchRecoveryVmcs:proc
extern ConfirmNativeLaunchRecoveryExit:proc
PUBLIC HvLaunchNativeRecovery, HvNativeLaunchRecoveryGuest
PUBLIC HvNativeLaunchRecoveryInstruction, HvNativeLaunchRecoveryExit
PUBLIC HvNativeLaunchRecoveryNativeBegin, HvNativeLaunchRecoveryNativeEnd
PUBLIC HvNativeLaunchRecoveryVmlaunch, HvNativeLaunchRecoveryEarly
.code

; the C++ owner has already validated and pinned the original native source
HvLaunchNativeRecovery proc frame
    push r12
    .pushreg r12
    sub rsp, 60h
    .allocstack 60h
    .endprolog
    db 0F3h, 00Fh, 01Eh, 0FAh
    cli
    mov r12, rcx
    NATIVE_RECOVERY_FIXED r12, recoveryPark
    NATIVE_RECOVERY_ENTER recoveryFailure, HvNativeLaunchRecoveryVmlaunch, HvNativeLaunchRecoveryEarly
HvLaunchNativeRecovery endp

HvNativeLaunchRecoveryGuest proc
    db 0F3h, 00Fh, 01Eh, 0FAh
HvNativeLaunchRecoveryInstruction::
    vmcall
    ud2
HvNativeLaunchRecoveryGuest endp

; the recovery host entry never visits the ordinary candidate-save pipeline
HvNativeLaunchRecoveryExit proc
    db 0F3h, 00Fh, 01Eh, 0FAh
    cli
    mov r14, rsp
    sub rsp, 60h
    sidt fword ptr [rsp + 40h]
    mov r12, [rsp + 42h]
    add r12, NATIVE_RECOVERY_OFFSET
    lea rdx, [r12 - NATIVE_RECOVERY_OFFSET]
    cmp rdx, [r12 + 18h]
    jne recoveryFailure
    NATIVE_RECOVERY_EXIT_PROOF recoveryFailure
    mov rcx, r12
    call ConfirmNativeLaunchRecoveryExit
    cmp rax, 1
    jne recoveryFailure
    NATIVE_RECOVERY_CLEAR_AND_OFF recoveryFailure
HvNativeLaunchRecoveryNativeBegin::
    NATIVE_RECOVERY_NATIVE_TAIL recoveryFailure, recoveryPark
recoveryFailure::
    NATIVE_RECOVERY_MARK_FAILED
recoveryPark::
    cli
recoveryParkLoop:
    hlt
    jmp recoveryParkLoop
HvNativeLaunchRecoveryNativeEnd::
HvNativeLaunchRecoveryExit endp
ENDIF
end
