NATIVE_FAR_OUTER_BYTES equ 1F0h
NATIVE_FAR_BODY_BYTES equ 200h
NATIVE_FAR_OPERAND_FROM_P equ 20h
.errnz NATIVE_FAR_OUTER_BYTES + 10h - NATIVE_FAR_BODY_BYTES

; each stack change has its own unwind record, including the flags push
NATIVE_FAR_OUTER_PROLOG macro afterAlloc, afterFlags
    sub rsp, 1E8h
    .allocstack 1E8h
afterAlloc::
    lea r10, [rsp - 8]
    mov qword ptr [rsp], r10
    mov r10d, 0
    mov r10w, ss
    mov qword ptr [rsp + 8], r10
    pushfq
    .allocstack 8
afterFlags::
    .endprolog
endm

; the far operand occupies B+30h..3Fh and preserves the captured flags
NATIVE_FAR_ENTER macro body
    lea rax, body
    mov qword ptr [rsp + NATIVE_FAR_OPERAND_FROM_P], rax
    mov r10d, 0
    mov r10w, cs
    mov qword ptr [rsp + NATIVE_FAR_OPERAND_FROM_P + 8], r10
    db 048h, 0FFh, 05Ch, 024h, 020h
endm

NATIVE_FAR_OUTER_EPILOG macro returnLabel
    add rsp, NATIVE_FAR_OUTER_BYTES
returnLabel::
    ret
endm

; the real far target starts after the unreachable machine-frame prologue
NATIVE_FAR_BODY_PROLOG macro actualEntry
    int 3
    .pushframe
    .endprolog
actualEntry::
    db 0F3h, 00Fh, 01Eh, 0FAh
endm
