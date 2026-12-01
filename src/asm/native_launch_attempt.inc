NATIVE_ATTEMPT_IMAGE_BYTES equ 1180h
NATIVE_ATTEMPT_IMAGE_OFFSET equ 140h

; spills precede every nonvolatile clobber and remain inside the far body
NATIVE_LAUNCH_ATTEMPT_BODY_PROLOG macro entryLabel
    int 3
    .pushframe
entryLabel::
    db 0F3h, 00Fh, 01Eh, 0FAh
    mov [rsp + 68h], rsi
    .savereg rsi, 68h
    mov [rsp + 70h], rdi
    .savereg rdi, 70h
    mov [rsp + 78h], r14
    .savereg r14, 78h
    mov [rsp + 80h], r15
    .savereg r15, 80h
    .endprolog
endm

NATIVE_LAUNCH_ATTEMPT_RESTORE macro
    mov rsi, [rsp + 68h]
    mov rdi, [rsp + 70h]
    mov r14, [rsp + 78h]
    mov r15, [rsp + 80h]
endm

; a zero-mask XRSTOR defeats modified-save history without changing live state
NATIVE_ATTEMPT_SAVE_SUPERVISOR macro operand, zero_restore:=<xrstor64>, save_state:=<xsaves64>
    mov qword ptr [rsi + 200h], 0
    mov qword ptr [rsi + 208h], 0
    mov qword ptr [rsi + 210h], 0
    mov qword ptr [rsi + 218h], 0
    mov qword ptr [rsi + 220h], 0
    mov qword ptr [rsi + 228h], 0
    mov qword ptr [rsi + 230h], 0
    mov qword ptr [rsi + 238h], 0
    xor eax, eax
    xor edx, edx
    zero_restore operand
    mov rax, [rdi + 40h]
    or rax, [rdi + 48h]
    mov rdx, rax
    shr rdx, 20h
    save_state operand
endm

; RCX is the trusted prepared capture; RSP is the real far body machine frame
; clobbers volatile registers and RSI/RDI/R14/R15 described by the body prologue
NATIVE_CAPTURE_LAUNCH_ATTEMPT macro rejected, expectedReturn, profile_mode:=<g_XstateMode>, profile_xsaves:=<g_XsavesEnabled>, profile_user:=<g_XsaveXcr0Mask>, profile_supervisor:=<g_XsavesMask>, get_xcr:=<xgetbv>, set_xcr:=<xsetbv>, read_msr:=<rdmsr>, write_msr:=<wrmsr>, save_s:=<NATIVE_ATTEMPT_SAVE_SUPERVISOR>, save_u:=<xsave64>, save_fx:=<fxsave64>
    local invalidPrepared, legacyMode, standardMode, profileReady, selectorsSaved, captured, legacyProfile
    test rcx, rcx
    jz rejected
    test rcx, 3Fh
    jnz rejected
    mov rax, rcx
    shl rax, 10h
    sar rax, 10h
    cmp rax, rcx
    jne rejected
    cmp qword ptr [rcx], 1
    jne rejected
    mov rdi, rcx
    cmp qword ptr [rdi + 8], 0
    je invalidPrepared
    mov rax, [rdi + 10h]
    test rax, rax
    jz invalidPrepared
    test eax, 0FFFh
    jnz invalidPrepared
    cmp qword ptr [rdi + 18h], 0
    je invalidPrepared
    cmp qword ptr [rdi + 20h], 0
    je invalidPrepared
    lea rax, [rsp + 228h]
    cmp [rdi + 28h], rax
    jne invalidPrepared
    add rax, 80h
    cmp rbp, rax
    jne invalidPrepared
    lea rsi, [rdi + NATIVE_ATTEMPT_IMAGE_OFFSET]
    cmp [rdi + 30h], rsi
    jne invalidPrepared
    mov rax, rsi
    add rax, NATIVE_ATTEMPT_IMAGE_BYTES
    jc invalidPrepared
    shl rax, 10h
    sar rax, 10h
    lea rdx, [rsi + NATIVE_ATTEMPT_IMAGE_BYTES]
    cmp rax, rdx
    jne invalidPrepared
    movzx eax, byte ptr [profile_mode]
    cmp [rdi + 60h], rax
    jne invalidPrepared
    cmp eax, XSTATE_SAVE_XSAVES
    ja invalidPrepared
    cmp qword ptr [rdi + 68h], 1
    ja invalidPrepared
    lea rax, expectedReturn
    cmp [rdi + 70h], rax
    jne invalidPrepared
    cmp [rsp], rax
    jne invalidPrepared
    cmp qword ptr [rdi + 60h], XSTATE_SAVE_FXSAVE
    je legacyProfile
    cmp qword ptr [rdi + 38h], 240h
    jb invalidPrepared
    cmp qword ptr [rdi + 38h], 1000h
    ja invalidPrepared
    mov rax, [profile_user]
    cmp [rdi + 40h], rax
    jne invalidPrepared
    mov rax, [profile_supervisor]
    cmp [rdi + 48h], rax
    jne invalidPrepared
    movzx eax, byte ptr [profile_xsaves]
    cmp [rdi + 0C0h], rax
    jne invalidPrepared
    cmp qword ptr [rdi + 60h], XSTATE_SAVE_XSAVES
    je profileReady
    cmp qword ptr [rdi + 0C0h], 0
    jne invalidPrepared
    cmp qword ptr [rdi + 48h], 0
    jne invalidPrepared
    jmp profileReady
legacyProfile:
    cmp qword ptr [rdi + 38h], 200h
    jne invalidPrepared
    cmp qword ptr [rdi + 40h], 0
    jne invalidPrepared
    cmp qword ptr [rdi + 48h], 0
    jne invalidPrepared
    cmp qword ptr [rdi + 0C0h], 0
    jne invalidPrepared
profileReady:
    cmp qword ptr [rdi + 60h], XSTATE_SAVE_XSAVES
    jne selectorsSaved
    cmp qword ptr [rdi + 0C0h], 1
    jne invalidPrepared
selectorsSaved:
    lea rax, [rsp + 10h]
    cmp [rsp + 18h], rax
    jne invalidPrepared
    mov eax, 0
    mov ax, cs
    cmp [rsp + 8], rax
    jne invalidPrepared
    mov ax, ss
    cmp [rsp + 20h], rax
    jne invalidPrepared
    test qword ptr [rsp + 10h], 2
    jz invalidPrepared
    lea rax, [rsp + 200h]
    mov [rdi + 78h], rax
    mov [rdi + 80h], rsp
    mov rax, [rsp]
    mov [rdi + 88h], rax
    mov rax, [rsp + 8]
    mov [rdi + 90h], rax
    mov rax, [rsp + 10h]
    mov [rdi + 98h], rax
    mov rax, [rsp + 18h]
    mov [rdi + 0A0h], rax
    mov rax, [rsp + 20h]
    mov [rdi + 0A8h], rax
    mov [rdi + 0B0h], rbp
    mov r10, [rdi + 50h]
    mov r11, [rdi + 58h]
    NATIVE_SAVE_XSTATE rsi, qword ptr [rdi + 60h], qword ptr [rdi + 0C0h], qword ptr [rdi + 40h], qword ptr [rdi + 48h], get_xcr, set_xcr, read_msr, write_msr, save_s, save_u, save_fx
    mov rax, [rsi + CTX_GUEST_XCR0]
    mov [rdi + 50h], rax
    mov rax, [rsi + CTX_GUEST_XSS]
    mov [rdi + 58h], rax
    cmp qword ptr [rdi + 60h], XSTATE_SAVE_FXSAVE
    je captured
    cmp qword ptr [rdi + 0C0h], 0
    je standardMode
    mov rax, [rsi + CTX_GUEST_XSS]
    mov rdx, rax
    shr rdx, 20h
    mov ecx, MSR_IA32_XSS
    write_msr
standardMode:
    mov rax, [rsi + CTX_GUEST_XCR0]
    mov rdx, rax
    shr rdx, 20h
    mov ecx, 0
    set_xcr
captured:
    cmp r10, [rdi + 50h]
    jne invalidPrepared
    cmp r11, [rdi + 58h]
    jne invalidPrepared
    mov qword ptr [rdi], 2
    jmp legacyMode
invalidPrepared:
    mov qword ptr [rdi], 4
    jmp rejected
legacyMode:
endm
