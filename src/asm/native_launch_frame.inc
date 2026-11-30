NATIVE_LAUNCH_FRAME_BYTES equ 188h
NATIVE_LAUNCH_FRAME_ANCHOR equ 80h
NATIVE_LAUNCH_RBP_SLOT equ 150h
NATIVE_LAUNCH_FLAGS_SLOT equ 178h
NATIVE_LAUNCH_RETURN_RBP_SLOT equ 180h
.errnz NATIVE_LAUNCH_RETURN_RBP_SLOT + 8 - NATIVE_LAUNCH_FRAME_BYTES

; the first push is the only PUSH_NONVOL; offset saves follow frame establishment
NATIVE_LAUNCH_FRAME_PROLOG macro readyLabel
    db 0F3h, 00Fh, 01Eh, 0FAh
    push rbp
    .pushreg rbp
    pushfq
    .allocstack 8
    sub rsp, 178h
    .allocstack 178h
    lea rbp, [rsp + NATIVE_LAUNCH_FRAME_ANCHOR]
    .setframe rbp, NATIVE_LAUNCH_FRAME_ANCHOR
    mov [rsp + 100h], r15
    .savereg r15, 100h
    mov [rsp + 108h], r14
    .savereg r14, 108h
    mov [rsp + 110h], r13
    .savereg r13, 110h
    mov [rsp + 118h], r12
    .savereg r12, 118h
    mov [rsp + 120h], r11
    mov [rsp + 128h], r10
    mov [rsp + 130h], r9
    mov [rsp + 138h], r8
    mov [rsp + 140h], rdi
    .savereg rdi, 140h
    mov [rsp + 148h], rsi
    .savereg rsi, 148h
    mov [rsp + 158h], rbx
    .savereg rbx, 158h
    mov [rsp + 160h], rdx
    mov [rsp + 168h], rcx
    mov [rsp + 170h], rax
    mov rax, [rsp + NATIVE_LAUNCH_RETURN_RBP_SLOT]
    mov [rsp + NATIVE_LAUNCH_RBP_SLOT], rax
    movdqu xmmword ptr [rsp + 020h], xmm6
    .savexmm128 xmm6, 020h
    movdqu xmmword ptr [rsp + 030h], xmm7
    .savexmm128 xmm7, 030h
    movdqu xmmword ptr [rsp + 040h], xmm8
    .savexmm128 xmm8, 040h
    movdqu xmmword ptr [rsp + 050h], xmm9
    .savexmm128 xmm9, 050h
    movdqu xmmword ptr [rsp + 060h], xmm10
    .savexmm128 xmm10, 060h
    movdqu xmmword ptr [rsp + 070h], xmm11
    .savexmm128 xmm11, 070h
    movdqu xmmword ptr [rsp + 080h], xmm12
    .savexmm128 xmm12, 080h
    movdqu xmmword ptr [rsp + 090h], xmm13
    .savexmm128 xmm13, 090h
    movdqu xmmword ptr [rsp + 0A0h], xmm14
    .savexmm128 xmm14, 0A0h
    movdqu xmmword ptr [rsp + 0B0h], xmm15
    .savexmm128 xmm15, 0B0h
    stmxcsr [rsp + 0C0h]
readyLabel::
    .endprolog
endm

; RBP remains the frame anchor through temporary call areas and the flags push
NATIVE_LAUNCH_FRAME_RESTORE macro epilogLabel, returnLabel
    movdqu xmm6, xmmword ptr [rbp - 060h]
    movdqu xmm7, xmmword ptr [rbp - 050h]
    movdqu xmm8, xmmword ptr [rbp - 040h]
    movdqu xmm9, xmmword ptr [rbp - 030h]
    movdqu xmm10, xmmword ptr [rbp - 020h]
    movdqu xmm11, xmmword ptr [rbp - 010h]
    movdqu xmm12, xmmword ptr [rbp]
    movdqu xmm13, xmmword ptr [rbp + 010h]
    movdqu xmm14, xmmword ptr [rbp + 020h]
    movdqu xmm15, xmmword ptr [rbp + 030h]
    ldmxcsr [rbp + 040h]
    mov r15, [rbp + 080h]
    mov r14, [rbp + 088h]
    mov r13, [rbp + 090h]
    mov r12, [rbp + 098h]
    mov r11, [rbp + 0A0h]
    mov r10, [rbp + 0A8h]
    mov r9, [rbp + 0B0h]
    mov r8, [rbp + 0B8h]
    mov rdi, [rbp + 0C0h]
    mov rsi, [rbp + 0C8h]
    mov rbx, [rbp + 0D8h]
    mov rdx, [rbp + 0E0h]
    mov rcx, [rbp + 0E8h]
    mov rax, [rbp + 0F0h]
    push qword ptr [rbp + 0F8h]
    popfq
epilogLabel::
    lea rsp, [rbp + 100h]
    pop rbp
returnLabel::
    ret
endm

; this return contains CF/ZF status bits, not a complete RFLAGS snapshot
NATIVE_LAUNCH_CAPTURE_STATUS macro
    setc dl
    setz al
    movzx edx, dl
    movzx eax, al
    shl eax, 6
    or eax, edx
endm
