/* Host-only QEMU public plugin ABI v1 (QEMU 8.2). Never writes guest
 * memory or registers, injects IRQs or stops execution. Each actual HLT
 * dispatch and its next executed TB are correlated with vCPU idle/resume. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

/* Public ABI declarations used by this narrowly scoped v1 plugin.
 * https://github.com/qemu/qemu/blob/v8.2.2/include/qemu/qemu-plugin.h */
typedef uint64_t PluginId;
struct PluginInfo {
    const char *target_name;
    struct { int min, cur; } version;
    bool system_emulation;
    union { struct { int smp_vcpus, max_vcpus; } system; };
};
struct qemu_plugin_tb;
struct qemu_plugin_insn;
typedef void (*CpuCallback)(PluginId, unsigned int);
typedef void (*ExecCallback)(unsigned int, void *);
typedef void (*TranslateCallback)(PluginId, struct qemu_plugin_tb *);
extern void qemu_plugin_register_vcpu_idle_cb(PluginId, CpuCallback);
extern void qemu_plugin_register_vcpu_resume_cb(PluginId, CpuCallback);
extern void qemu_plugin_register_vcpu_tb_trans_cb(PluginId, TranslateCallback);
extern void qemu_plugin_register_vcpu_tb_exec_cb(struct qemu_plugin_tb *, ExecCallback, int, void *);
extern void qemu_plugin_register_vcpu_insn_exec_cb(struct qemu_plugin_insn *, ExecCallback, int, void *);
extern size_t qemu_plugin_tb_n_insns(const struct qemu_plugin_tb *);
extern uint64_t qemu_plugin_tb_vaddr(const struct qemu_plugin_tb *);
extern struct qemu_plugin_insn *qemu_plugin_tb_get_insn(const struct qemu_plugin_tb *, size_t);
extern size_t qemu_plugin_insn_size(const struct qemu_plugin_insn *);
extern const void *qemu_plugin_insn_data(const struct qemu_plugin_insn *);
extern uint64_t qemu_plugin_insn_vaddr(const struct qemu_plugin_insn *);

__attribute__((visibility("default"))) int qemu_plugin_version = 1;

struct CpuTrace { uint64_t sequence; bool awaiting; };
static struct CpuTrace *gCpus;
static unsigned int gCount;
static int gFd;

static void writeRecord(const char *aData, size_t aSize) {
    ssize_t pWritten;
    do { pWritten = write(gFd, aData, aSize); } while (pWritten < 0 && errno == EINTR);
    if (pWritten < 0 || (size_t)pWritten != aSize) abort();
}

static struct CpuTrace *cpu(unsigned int aIndex) {
    if (aIndex >= gCount) abort();
    return &gCpus[aIndex];
}

static void record(unsigned int aIndex, char aKind, uint64_t aPc) {
    struct timespec pNow;
    struct CpuTrace *pCpu = cpu(aIndex);
    if (clock_gettime(CLOCK_MONOTONIC, &pNow) || pNow.tv_sec < 0 ||
        pCpu->sequence == UINT64_MAX) abort();
    uint64_t pNs = (uint64_t)pNow.tv_sec * UINT64_C(1000000000) + (uint64_t)pNow.tv_nsec;
    char pLine[160];
    int pSize = snprintf(pLine, sizeof(pLine), "%" PRIu64 " %u %ld %" PRIu64 " %c %016" PRIx64 "\n",
                         ++pCpu->sequence, aIndex, (long)gettid(), pNs, aKind, aPc);
    if (pSize <= 0 || (size_t)pSize >= sizeof(pLine)) abort();
    /* MTTCG invokes these callbacks in the owning vCPU thread.
     * O_APPEND and one write per record preserve complete records. */
    writeRecord(pLine, (size_t)pSize);
}

static void onHlt(unsigned int aIndex, void *aPc) {
    if (cpu(aIndex)->awaiting) abort();
    record(aIndex, 'H', (uintptr_t)aPc);
    cpu(aIndex)->awaiting = true;
}

static void onBlock(unsigned int aIndex, void *aPc) {
    struct CpuTrace *pCpu = cpu(aIndex);
    if (pCpu->awaiting) {
        pCpu->awaiting = false;
        record(aIndex, 'E', (uintptr_t)aPc);
    }
}

static void onIdle(PluginId aId, unsigned int aIndex) {
    (void)aId;
    record(aIndex, 'I', 0);
}

static void onResume(PluginId aId, unsigned int aIndex) {
    (void)aId;
    record(aIndex, 'R', 0);
}

static void onTranslate(PluginId aId, struct qemu_plugin_tb *aTb) {
    (void)aId;
    qemu_plugin_register_vcpu_tb_exec_cb(aTb, onBlock, 0, (void *)(uintptr_t)qemu_plugin_tb_vaddr(aTb));
    for (size_t pIndex = 0; pIndex < qemu_plugin_tb_n_insns(aTb); ++pIndex) {
        struct qemu_plugin_insn *pInsn = qemu_plugin_tb_get_insn(aTb, pIndex);
        if (qemu_plugin_insn_size(pInsn) == 1 && *(const uint8_t *)qemu_plugin_insn_data(pInsn) == 0xf4)
            qemu_plugin_register_vcpu_insn_exec_cb(pInsn, onHlt, 0,
                                                   (void *)(uintptr_t)qemu_plugin_insn_vaddr(pInsn));
    }
}

__attribute__((visibility("default")))
int qemu_plugin_install(PluginId aId, const struct PluginInfo *aInfo, int aArgc, char **aArgv) {
    if (!aInfo || !aInfo->system_emulation || strcmp(aInfo->target_name, "x86_64") ||
        aInfo->version.min > 1 || aInfo->version.cur < 1 ||
        aArgc != 2 || strncmp(aArgv[0], "path=", 5) || !aArgv[0][5] ||
        strncmp(aArgv[1], "cpus=", 5)) return -1;
    char *pEnd;
    errno = 0;
    unsigned long pCount = strtoul(aArgv[1] + 5, &pEnd, 10);
    if (errno || *pEnd || pCount == 0 || pCount > 4096 ||
        pCount != (unsigned long)aInfo->system.smp_vcpus ||
        pCount != (unsigned long)aInfo->system.max_vcpus) return -1;
    gCount = (unsigned int)pCount;
    gCpus = calloc(gCount, sizeof(*gCpus));
    if (!gCpus) return -1;
    gFd = open(aArgv[0] + 5, O_WRONLY | O_CREAT | O_EXCL | O_APPEND | O_CLOEXEC, 0600);
    if (gFd < 0) { free(gCpus); return -1; }
    char pLine[100];
    int pSize = snprintf(pLine, sizeof(pLine), "AGENTOS-IDLE-TCG 1 %ld %u\n", (long)getpid(), gCount);
    if (pSize <= 0 || (size_t)pSize >= sizeof(pLine)) abort();
    writeRecord(pLine, (size_t)pSize);
    qemu_plugin_register_vcpu_idle_cb(aId, onIdle);
    qemu_plugin_register_vcpu_resume_cb(aId, onResume);
    qemu_plugin_register_vcpu_tb_trans_cb(aId, onTranslate);
    return 0;
}
