#ifndef AGENTOS_SERVICE_PROTOCOL_H
#define AGENTOS_SERVICE_PROTOCOL_H

/* SVC2 replaces the fixed-name SVC1 wire format. Native syscall ABI is
 * unchanged; all manager peers must be rebuilt together. A request names
 * a service only for control operations. READY is bound to its inherited
 * endpoint and the actual child identity authenticated by the kernel.
 * All fixed-size fields are initialized; names are counted ASCII bytes
 * followed by zero padding, not C strings on the wire.
 */
#define SVC_CHANNEL_FD 9
#define SVC_MAGIC 0x32435653UL
#define SVC_VERSION 2
#define SVC_COUNT 3
#define SVC_CORE 0
#define SVC_OPTIONAL 1
#define SVC_SHELL 2
#define SVC_NO_SLOT 0xffffU
#define SVC_NAME_MAX 64
#define SVC_RESTART_MAX 3

#define SVC_OP_READY 0
#define SVC_OP_STATUS 1
#define SVC_OP_START 2
#define SVC_OP_STOP 3
#define SVC_OP_RESTART 4

#define SVC_DOWN 0
#define SVC_STARTING 1
#define SVC_RUNNING 2
#define SVC_BACKOFF 3
#define SVC_FAILED 4
#define SVC_STOPPED 5
#define SVC_UNAVAILABLE 6
#define SVC_COMPLETED 7

#define SVC_OK 0
#define SVC_BAD_REQUEST 1
#define SVC_BAD_DEPENDENCY 2
#define SVC_INTERNAL_ERROR 3
#define SVC_ALREADY_RUNNING 4
#define SVC_NOT_AVAILABLE 5

struct svc_request {
    unsigned magic;
    unsigned short version, operation, name_length, reserved;
    char name[SVC_NAME_MAX];
};
struct svc_response {
    unsigned magic;
    unsigned short version, result, ready_slot, reserved;
    unsigned char states[SVC_COUNT], attempts[SVC_COUNT];
    unsigned char name_lengths[SVC_COUNT], last_result_valid[SVC_COUNT];
    char names[SVC_COUNT][SVC_NAME_MAX];
    /* Last observed syscall/start failure or collected child exit. Zero
     * without last_result_valid is not evidence of successful execution. */
    long last_results[SVC_COUNT];
};
struct svc_received_request {
    struct ipc_peer peer;
    struct svc_request data;
};
struct svc_received_response {
    struct ipc_peer peer;
    struct svc_response data;
};
_Static_assert(sizeof(struct svc_request)==76,"SVC2 request layout");
_Static_assert(sizeof(struct svc_response)==240,"SVC2 response layout");
_Static_assert(sizeof(struct svc_received_request)==96,"IPC peer+request padded to 8 bytes");
_Static_assert(sizeof(struct svc_received_response)==256,"IPC peer+response");
_Static_assert(sizeof(struct svc_response)<=IPC_MAX_MESSAGE,"bounded IPC payload");

static inline int svcNameValid(const char *aName,unsigned aLength) {
    if (!aName || !aLength || aLength>SVC_NAME_MAX ||
        aName[0]<'a' || aName[0]>'z') return 0;
    for (unsigned i=1;i<aLength;i++) {
        char c=aName[i];
        if (!((c>='a' && c<='z') || (c>='0' && c<='9') || c=='_' || c=='-')) return 0;
    }
    return 1;
}
static inline int svcNameEqual(const char *aLeft,unsigned aLength,
                               const char *aRight,unsigned aRightLength) {
    if (aLength!=aRightLength) return 0;
    for (unsigned i=0;i<aLength;i++) if (aLeft[i]!=aRight[i]) return 0;
    return 1;
}
static inline int svcNamePadding(const char *aName,unsigned aLength) {
    if (aLength>SVC_NAME_MAX) return 0;
    for (unsigned i=aLength;i<SVC_NAME_MAX;i++) if (aName[i]) return 0;
    return 1;
}
static inline int svcRequestValid(const struct svc_request *aRequest) {
    if (aRequest->magic!=SVC_MAGIC || aRequest->version!=SVC_VERSION ||
        aRequest->reserved || aRequest->operation>SVC_OP_RESTART ||
        !svcNamePadding(aRequest->name,aRequest->name_length)) return 0;
    if (aRequest->operation==SVC_OP_READY || aRequest->operation==SVC_OP_STATUS)
        return aRequest->name_length==0;
    return svcNameValid(aRequest->name,aRequest->name_length);
}
static inline int svcMakeRequest(struct svc_request *aRequest,unsigned aOperation,
                                 const char *aName) {
    if (aOperation>SVC_OP_RESTART) return 0;
    unsigned pLength=0;
    if (aName) {
        while (pLength<SVC_NAME_MAX && aName[pLength]) pLength++;
        if (aName[pLength]) return 0;
    }
    *aRequest=(struct svc_request){0};
    aRequest->magic=SVC_MAGIC;aRequest->version=SVC_VERSION;
    aRequest->operation=(unsigned short)aOperation;
    aRequest->name_length=(unsigned short)pLength;
    for (unsigned i=0;i<pLength;i++) aRequest->name[i]=aName[i];
    return svcRequestValid(aRequest);
}
static inline int svcResponseValid(const struct svc_response *aResponse) {
    if (aResponse->magic!=SVC_MAGIC || aResponse->version!=SVC_VERSION ||
        aResponse->reserved || aResponse->result>SVC_NOT_AVAILABLE) return 0;
    if (aResponse->ready_slot!=SVC_NO_SLOT &&
        (aResponse->ready_slot>=SVC_COUNT || aResponse->result!=SVC_OK ||
         aResponse->states[aResponse->ready_slot]!=SVC_RUNNING)) return 0;
    for (unsigned i=0;i<SVC_COUNT;i++) {
        unsigned n=aResponse->name_lengths[i];
        if (aResponse->states[i]>SVC_COMPLETED || aResponse->attempts[i]>SVC_RESTART_MAX ||
            aResponse->last_result_valid[i]>1 ||
            (!aResponse->last_result_valid[i] && aResponse->last_results[i]) ||
            !svcNamePadding(aResponse->names[i],n)) return 0;
        if (aResponse->states[i]==SVC_UNAVAILABLE) {
            if (i!=SVC_OPTIONAL || n || aResponse->attempts[i] || aResponse->last_result_valid[i]) return 0;
            continue;
        }
        if (!svcNameValid(aResponse->names[i],n)) return 0;
        if (aResponse->states[i]==SVC_COMPLETED &&
            (i!=SVC_OPTIONAL || !aResponse->last_result_valid[i] ||
             aResponse->last_results[i] || !aResponse->attempts[i])) return 0;
        for (unsigned j=0;j<i;j++)
            if (svcNameEqual(aResponse->names[i],n,aResponse->names[j],aResponse->name_lengths[j])) return 0;
    }
    return svcNameEqual(aResponse->names[SVC_CORE],aResponse->name_lengths[SVC_CORE],"core",4) &&
           svcNameEqual(aResponse->names[SVC_SHELL],aResponse->name_lengths[SVC_SHELL],"shell",5);
}
#endif
