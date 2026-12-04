/* Native entry of the standalone managed test client. */
#include "../../user/abi.h"
.global _start
.text
_start:
    call runTestService
    mov %eax,%edi
    mov $SYS_EXIT,%eax
    syscall
    ud2
.section .note.GNU-stack,"",@progbits
