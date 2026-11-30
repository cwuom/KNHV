; the caller publishes this single-target guard while the Starting freeze is held
NATIVE_LAUNCH_STACK_CHECK macro guard, rejected
    test rcx, rcx
    jz rejected
    cmp rcx, qword ptr [guard]
    jne rejected
    mov r10, rsp
    and r10d, 0Fh
    cmp r10d, 8
    jne rejected
    mov r10, qword ptr [guard + 18h]
    cmp r10, 3B0h
    jb rejected
    mov r11, rsp
    sub r11, r10
    jc rejected
    cmp r11, qword ptr [guard + 8]
    jb rejected
    mov r11, rsp
    add r11, 8
    jc rejected
    cmp r11, qword ptr [guard + 10h]
    ja rejected
    cmp rcx, qword ptr [guard]
    jne rejected
endm
