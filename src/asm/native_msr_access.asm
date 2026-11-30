.code
PUBLIC HvRootReadMsr
PUBLIC HvRootReadMsrInstruction
PUBLIC HvRootReadMsrFailure
PUBLIC HvRootReadMsrValue

HvRootReadMsr proc
    test rdx, rdx
    jz HvRootReadMsrFailure
    mov r8, rdx
HvRootReadMsrInstruction::
    rdmsr
HvRootReadMsrValue::
    shl rdx, 20h
    or rax, rdx
    mov qword ptr [r8], rax
    mov eax, 1
    ret
HvRootReadMsr endp

HvRootReadMsrFailure proc
    xor eax, eax
    ret
HvRootReadMsrFailure endp

PUBLIC HvRootWriteTscAux
PUBLIC HvRootWriteTscAuxInstruction
PUBLIC HvRootWriteTscAuxFailure
HvRootWriteTscAux proc
    mov rax, rcx
    shr rax, 20h
    jnz HvRootWriteTscAuxFailure
    mov eax, ecx
    xor edx, edx
    mov ecx, 0C0000103h
HvRootWriteTscAuxInstruction::
    wrmsr
    mov eax, 1
    ret
HvRootWriteTscAux endp
HvRootWriteTscAuxFailure proc
    xor eax, eax
    ret
HvRootWriteTscAuxFailure endp
END
