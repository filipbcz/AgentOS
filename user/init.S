#include "abi.h"
.global _start
.text
_start:
    // Only the original BSP PID 1 enters service supervision.
    mov $SYS_GETPID, %eax
    syscall
    cmp $1, %rax
    jne failed
    mov $SYS_BOOT_PAUSE, %eax
    syscall
    test %eax, %eax
    jne failed
    call runServiceManager
    jmp finished
finished:
    mov %eax, %edi
    jmp terminate
failed:
    mov $1, %edi
terminate:
    mov $SYS_EXIT, %eax
    syscall
    ud2
