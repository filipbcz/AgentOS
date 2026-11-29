#ifndef AGENTOS_WRITE_ALL_H
#define AGENTOS_WRITE_ALL_H

#include "abi.h"

enum { outputChunk = 256 };

static inline int writeAll(const char *aData, unsigned aLength) {
    while (aLength) {
        unsigned pCount = aLength < outputChunk ? aLength : outputChunk;
        long pWritten = os_call(SYS_WRITE, 1, (long)aData, pCount);
        if (pWritten <= 0 || (unsigned long)pWritten > pCount) return 0;
        aData += pWritten;
        aLength -= (unsigned)pWritten;
    }
    return 1;
}
#endif
