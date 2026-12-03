// Bounded AArch64 diagnostic. One engine and its memory belong to one Java worker.
#include <jni.h>
#include <inttypes.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <unicorn/unicorn.h>

#define JAVA(name) Java_org_sidikkkkk_switchport_StartupReplay_##name
#define PAGE UINT64_C(4096)
#define VA_END (UINT64_C(1) << 39)
#define STACK_TOP (VA_END - PAGE)
#define MEMORY_LIMIT (UINT64_C(192) << 20)
#define GIB (UINT64_C(1) << 30)
#define MAP_START (UINT64_C(128) << 20)
#define ALIAS_START (128 * GIB)
#define HEAP_START (256 * GIB)
#define STACK_REGION_SIZE (2 * GIB)
#define THREAD_HANDLE 1
#define PROCESS_HANDLE UINT64_C(0xffff8001)

typedef struct {
    uint64_t start, size;
    uint32_t type, perm;
} Region;

typedef struct {
    uc_engine *cpu;
    Region regions[64];
    size_t count;
    uint64_t mapped, stack, main, queries, info, thread_calls;
    unsigned priority;
    bool sm_open, sm_registered, lm_open, lm_domain, logger_open, apm_open, applet_open, applet_domain, proxy_open;
    uint32_t applet_children;
    uint32_t system_resource_size;
    uint64_t tls;
    unsigned slices, event_handles;
    char stop[384];
} Replay;

static Replay *state(jlong h) { return (Replay *)(intptr_t)h; }

static void io_error(JNIEnv *env, const char *message) {
    jclass type = (*env)->FindClass(env, "java/io/IOException");
    if (type) (*env)->ThrowNew(env, type, message);
}

static void stop(Replay *s, const char *fmt, ...) {
    if (!s->stop[0]) {
        va_list args;
        va_start(args, fmt);
        vsnprintf(s->stop, sizeof(s->stop), fmt, args);
        va_end(args);
    }
    uc_emu_stop(s->cpu);
}

static uint64_t reg(Replay *s, int id) {
    uint64_t v = 0;
    uc_err err = uc_reg_read(s->cpu, id, &v);
    if (err) stop(s, "Pembacaan register gagal (%s).", uc_strerror(err));
    return v;
}

static void set_reg(Replay *s, int id, uint64_t value) {
    uc_err err = uc_reg_write(s->cpu, id, &value);
    if (err) stop(s, "Penulisan register gagal (%s).", uc_strerror(err));
}

static const char *map_region(Replay *s, uint64_t start, uint64_t size, unsigned type, unsigned perm) {
    if (!size || size > MEMORY_LIMIT || (start & (PAGE - 1))) return "Rentang halaman tidak valid.";
    size = (size + PAGE - 1) & ~(PAGE - 1);
    if (start >= VA_END || size > VA_END - start || size > MEMORY_LIMIT - s->mapped
            || s->count == sizeof(s->regions) / sizeof(s->regions[0]))
        return "Peta guest melebihi batas replay.";
    uc_err err = uc_mem_map(s->cpu, start, size, perm);
    if (err) return uc_strerror(err);
    size_t i = s->count++;
    while (i && s->regions[i - 1].start > start) {
        s->regions[i] = s->regions[i - 1];
        --i;
    }
    s->regions[i] = (Region){start, size, type, perm};
    s->mapped += size;
    return NULL;
}

static Region query(const Replay *s, uint64_t address) {
    uint64_t end = 0;
    for (size_t i = 0; i < s->count; ++i) {
        Region r = s->regions[i];
        if (address < r.start) return (Region){end, r.start - end, 0, 0};
        end = r.start + r.size;
        if (address < end) return r;
    }
    if (address < VA_END) return (Region){end, VA_END - end, 0, 0};
    return (Region){VA_END, UINT64_C(0) - VA_END, 0x10, 0};
}

static void put_le(uint8_t *dst, uint64_t v, unsigned n) {
    for (unsigned i = 0; i < n; ++i) dst[i] = (uint8_t)(v >> (8 * i));
}

// These packets have no variable-size descriptors. Frame sizes include the HIPC padding.
static void ipc_reply(Replay *s, const uint32_t *words, size_t size) {
    if (uc_mem_write(s->cpu, s->tls, words, size)) {
        stop(s, "Balasan IPC gagal ditulis.");
        return;
    }
    set_reg(s, UC_ARM64_REG_X0, 0);
}

static bool domain_control(Replay *s, const uint32_t *p, bool *domain) {
    if ((p[0] == 5 || p[0] == 7) && p[1] == 8 && p[4] == 0x49434653 && p[5] <= 1) {
        uint32_t reply[11] = {0, 9, 0, 0, 0x4f434653};
        if (p[6] == 3) { // QueryPointerBufferSize: this server reserves no pointer buffer.
            ipc_reply(s, reply, sizeof(reply));
            return true;
        }
        if (p[6] == 0 && !*domain) { // ConvertCurrentObjectToDomain.
            reply[8] = 1;
            *domain = true;
            ipc_reply(s, reply, sizeof(reply));
            return true;
        }
    }
    return false;
}

static void lm_request(Replay *s) {
    uint32_t p[20];
    if (uc_mem_read(s->cpu, s->tls, p, sizeof(p))) {
        stop(s, "Buffer IPC lm tidak terbaca.");
        return;
    }
    if (domain_control(s, p, &s->lm_domain)) return;
    // A plain PID descriptor precedes a 24-byte domain request for root object 1.
    if (s->lm_domain && !s->logger_open && (p[0] == 4 || p[0] == 6)
            && p[1] == 0x8000000e && p[2] == 1 && p[8] == 0x00180001
            && p[9] == 1 && p[12] == 0x49434653 && p[13] <= 1 && p[14] == 0) {
        uint32_t reply[15] = {0, 13, 0, 0, 1, 0, 0, 0, 0x4f434653, 0, 0, 0xe1d7f748, 2};
        s->logger_open = true;
        ipc_reply(s, reply, sizeof(reply));
        return;
    }
    stop(s, "Permintaan IPC lm belum didukung (header %08x %08x).", p[0], p[1]);
}

// Domain object IDs are local to this replay's appletOE session.
enum { APPLET_ROOT = 1, APPLET_PROXY = 2, APPLET_CHILD_BASE = 3, SELF_INDEX = 2, WINDOW_INDEX = 3 };

static void domain_object_reply(Replay *s, uint32_t interface_tag, uint32_t child) {
    uint32_t reply[15] = {0, 13, 0, 0, 1, 0, 0, 0, 0x4f434653, 0, 0, interface_tag, child};
    ipc_reply(s, reply, sizeof(reply));
}

static void applet_request(Replay *s) {
    uint32_t p[18];
    if (uc_mem_read(s->cpu, s->tls, p, sizeof(p))) {
        stop(s, "Buffer IPC appletOE tidak terbaca.");
        return;
    }
    if (domain_control(s, p, &s->applet_domain)) return;
    bool request = s->applet_domain && (p[0] == 4 || p[0] == 6);
    // OpenApplicationProxy takes a PID descriptor, a process copy handle and a reserved u64.
    if (request && !s->proxy_open && p[1] == 0x8000000e && p[2] == 3 && p[5] == PROCESS_HANDLE
            && p[8] == 0x00180001 && p[9] == APPLET_ROOT && p[12] == 0x49434653 && p[13] <= 1
            && p[14] == 0 && p[16] == 0 && p[17] == 0) {
        s->proxy_open = true;
        domain_object_reply(s, 0xbb83bce3, APPLET_PROXY);
        return;
    }
    if (!request || !s->proxy_open || p[1] != 12 || p[4] != 0x00100001
            || p[8] != 0x49434653 || p[9] > 1) {
        stop(s, "Permintaan IPC appletOE belum didukung (header %08x %08x).", p[0], p[1]);
        return;
    }
    uint32_t object = p[5], cmd = p[10];
    if (object == APPLET_PROXY) {
        // Functions, CommonStateGetter, Self, Window, Audio, Display, LibraryAppletCreator, Debug.
        static const uint32_t getters[] = {20, 0, 1, 2, 3, 4, 11, 1000};
        for (unsigned i = 0; i < sizeof(getters) / sizeof(getters[0]); ++i) {
            if (getters[i] != cmd || (s->applet_children & (1u << i))) continue;
            s->applet_children |= 1u << i;
            domain_object_reply(s, 0x7d59c154, APPLET_CHILD_BASE + i);
            return;
        }
    }
    if (object == APPLET_CHILD_BASE + WINDOW_INDEX && (s->applet_children & (1u << WINDOW_INDEX)) && cmd == 1) {
        // GetAppletResourceUserId: the single guest application owns replay-local ID 1.
        uint32_t reply[16] = {0, 14, 0, 0, 0, 0, 0, 0, 0x4f434653, 0, 0, 0x0279422d, 1, 0};
        ipc_reply(s, reply, sizeof(reply));
        return;
    }
    bool self_event = object == APPLET_CHILD_BASE + SELF_INDEX
            && (s->applet_children & (1u << SELF_INDEX)) && cmd == 91;
    bool application_event = object == APPLET_CHILD_BASE && (s->applet_children & 1u)
            && cmd == 130;
    if (self_event || application_event) {
        // The single-thread startup profile grants distinct guest copies. No host events are exposed.
        if (s->event_handles == 32) { stop(s, "Batas handle event applet tercapai."); return; }
        uint32_t handle = 0x100 + s->event_handles++;
        uint32_t tag = application_event ? 0x21f9610eu : 0x56efeaa1u;
        uint32_t reply[16] = {0, 0x8000000c, 2, handle, 0, 0, 0, 0, 0x4f434653, 0, 0,
                              tag};
        ipc_reply(s, reply, sizeof(reply));
        return;
    }
    stop(s, "Perintah appletOE belum didukung (objek %u, perintah %u).", object, cmd);
}

static void svc(uc_engine *cpu, uint32_t exception, void *ctx) {
    Replay *s = ctx;
    uint64_t pc = reg(s, UC_ARM64_REG_PC);
    uint8_t raw[4];
    if (exception != 2 || pc < 4 || uc_mem_read(cpu, pc - 4, raw, 4)) {
        stop(s, "Exception %u di PC 0x%" PRIx64 ".", exception, pc);
        return;
    }
    uint32_t word = raw[0] | (uint32_t)raw[1] << 8 | (uint32_t)raw[2] << 16 | (uint32_t)raw[3] << 24;
    if ((word & 0xffe0001f) != 0xd4000001) {
        stop(s, "Exception tanpa SVC di 0x%" PRIx64 ".", pc - 4);
        return;
    }
    unsigned id = (word >> 5) & 0xffff;
    uint64_t a = reg(s, UC_ARM64_REG_X0), b = reg(s, UC_ARM64_REG_X1);
    uint64_t c = reg(s, UC_ARM64_REG_X2), d = reg(s, UC_ARM64_REG_X3);
    uint64_t result = 0;
    if (id == 6) {
        Region dst = query(s, a), r = query(s, c);
        uint8_t info[40] = {0};
        if (!(dst.perm & UC_PROT_WRITE) || dst.size - (a - dst.start) < sizeof(info)) {
            stop(s, "QueryMemory ditolak. Buffer keluaran 0x%" PRIx64 " tidak dapat ditulis.", a);
            return;
        }
        put_le(info, r.start, 8); put_le(info + 8, r.size, 8);
        put_le(info + 16, r.type, 4); put_le(info + 24, r.perm, 4);
        if (uc_mem_write(cpu, a, info, sizeof(info))) {
            stop(s, "Penulisan MemoryInfo gagal."); return;
        }
        ++s->queries;
    } else if (id == 0x29 && b == 11 && c == 0 && d < 4) {
        // Fixed test inputs. They are stable within this diagnostic process.
        static const uint64_t words[] = {0x62c8a140d3e9fd07ULL, 0x13402f7c56a199cfULL,
                0xd04a97165efc2ba3ULL, 0x7e362af058c941bdULL};
        result = words[d]; ++s->info;
    } else if (id == 0x29 && c == PROCESS_HANDLE && d == 0 && ((b >= 2 && b <= 5) || (b >= 12 && b <= 15))) {
        const uint64_t map_ranges[] = {MAP_START, VA_END - MAP_START, VA_END - STACK_REGION_SIZE, STACK_REGION_SIZE};
        const uint64_t data_ranges[] = {ALIAS_START, 64 * GIB, HEAP_START, 8 * GIB};
        result = b >= 12 ? map_ranges[b - 12] : data_ranges[b - 2];
        ++s->info;
    } else if (id == 0x29 && c == PROCESS_HANDLE && d == 0 && (b == 21 || b == 22)) {
        // Only guest mappings count against this replay's process-memory budget.
        result = b == 21 ? MEMORY_LIMIT : s->mapped;
        ++s->info;
    } else if (id == 0x29 && c == PROCESS_HANDLE && d == 0 && b == 16 && !s->system_resource_size) {
        // This profile supports a process with no reserved kernel system resource.
        ++s->info;
    } else if (id == 0x1d) {
        uint64_t key = a & ~UINT64_C(3);
        uint32_t no_waiters = 0;
        if (!(query(s, key).perm & UC_PROT_WRITE) || uc_mem_write(cpu, key, &no_waiters, sizeof(no_waiters))) {
            stop(s, "Kunci kondisi 0x%" PRIx64 " tidak dapat ditulis.", key);
        }
        return;
    } else if (id == 0x1f) {
        char name[12];
        bool terminated = false;
        for (size_t i = 0; i < sizeof(name) && b <= UINT64_MAX - i; ++i) {
            if (!(query(s, b + i).perm & UC_PROT_READ) || uc_mem_read(cpu, b + i, &name[i], 1)) break;
            if (!name[i]) { terminated = true; break; }
            if ((unsigned char)name[i] < 32 || (unsigned char)name[i] > 126) break;
        }
        if (!terminated) { stop(s, "Nama port tidak terbaca di 0x%" PRIx64 ".", b); return; }
        if (strcmp(name, "sm:") || s->sm_open) {
            stop(s, "ConnectToNamedPort '%s' di PC 0x%" PRIx64 ".", name, pc - 4); return;
        }
        s->sm_open = true;
        result = 2;
    } else if (id == 0x21 && a == 4 && s->apm_open) {
        stop(s, "Permintaan IPC apm belum didukung.");
        return;
    } else if (id == 0x21 && a == 5 && s->applet_open) {
        applet_request(s);
        return;
    } else if (id == 0x21 && a == 3 && s->lm_open) {
        lm_request(s);
        return;
    } else if (id == 0x21 && a == 2 && s->sm_open) {
        uint32_t packet[16] = {0};
        if (uc_mem_read(cpu, s->tls, packet, sizeof(packet))) {
            stop(s, "Buffer IPC tidak terbaca."); return;
        }
        bool request = packet[0] == 4 || packet[0] == 6;
        if (request && packet[1] == 0x8000000a && packet[2] == 1 && packet[8] == 0x49434653
                && packet[9] <= 1 && packet[10] == 0 && !s->sm_registered) {
            // Plain CMIF RegisterClient with the caller PID descriptor and an eight-byte input.
            uint8_t response[40] = {0};
            put_le(response + 4, 8, 4);
            put_le(response + 16, 0x4f434653, 4);
            if (uc_mem_write(cpu, s->tls, response, sizeof(response))) {
                stop(s, "Balasan RegisterClient gagal ditulis."); return;
            }
            s->sm_registered = true;
            set_reg(s, UC_ARM64_REG_X0, 0);
            return;
        }
        if (s->sm_registered && request && packet[1] == 10 && packet[4] == 0x49434653
                && packet[5] <= 1 && packet[6] == 1) {
            struct { char name[8]; uint32_t handle; bool *open; } ports[] = {
                {"lm", 3, &s->lm_open}, {"apm", 4, &s->apm_open}, {"appletOE", 5, &s->applet_open}
            };
            for (size_t i = 0; i < sizeof(ports) / sizeof(ports[0]); ++i) {
                if (memcmp(packet + 8, ports[i].name, 8) || *ports[i].open) continue;
                uint32_t reply[12] = {0, 0x80000008, 0x20, ports[i].handle, 0x4f434653};
                *ports[i].open = true;
                ipc_reply(s, reply, sizeof(reply));
                return;
            }
            char service[9] = {0};
            memcpy(service, packet + 8, 8);
            for (int i = 0; i < 8 && service[i]; ++i)
                if ((unsigned char)service[i] < 32 || (unsigned char)service[i] > 126) service[i] = '?';
            stop(s, "sm: GetService '%s' belum memiliki layanan di replay (PC 0x%" PRIx64 ").", service, pc - 4);
        } else {
            stop(s, "Permintaan IPC sm: belum didukung (header %08x %08x, PC 0x%" PRIx64 ").",
                 packet[0], packet[1], pc - 4);
        }
        return;
    } else if ((id == 0xc || id == 0x25) && b == THREAD_HANDLE) {
        result = id == 0xc ? s->priority : 1; ++s->thread_calls;
    } else {
        stop(s, "Berhenti pada SVC 0x%x di 0x%" PRIx64 " (X0=0x%" PRIx64
             ", X1=0x%" PRIx64 ", X2=0x%" PRIx64 ", X3=0x%" PRIx64 ").",
             id, pc - 4, a, b, c, d);
        return;
    }
    set_reg(s, UC_ARM64_REG_X0, 0);
    set_reg(s, UC_ARM64_REG_X1, result);
}

static bool invalid(uc_engine *cpu, uc_mem_type access, uint64_t address, int size, int64_t value, void *ctx) {
    (void)value;
    Replay *s = ctx;
    uint64_t pc = reg(s, UC_ARM64_REG_PC);
    uint32_t word = 0;
    if (access == UC_MEM_READ_UNMAPPED && !uc_mem_read(cpu, pc, &word, sizeof(word)) && word == 0xb8697908) {
        uint64_t base = reg(s, UC_ARM64_REG_X8), index = reg(s, UC_ARM64_REG_X9);
        stop(s, "Baca guest gagal di 0x%" PRIx64 " (%d byte), PC 0x%" PRIx64
             ". LDR W8, [X8, X9, LSL #2]. X8=0x%" PRIx64 ", X9=0x%" PRIx64
             ", alamat hitung=0x%" PRIx64 ", X10=0x%" PRIx64 ", X20=0x%" PRIx64 ", LR=0x%" PRIx64 ".",
             address, size, pc, base, index, base + (index << 2), reg(s, UC_ARM64_REG_X10),
             reg(s, UC_ARM64_REG_X20), reg(s, UC_ARM64_REG_LR));
    } else {
        stop(s, "Akses memori %d di 0x%" PRIx64 ", %d byte, PC 0x%" PRIx64 ".", access, address, size, pc);
    }
    return false;
}

static void main_reached(uc_engine *cpu, uint64_t address, uint32_t size, void *ctx) {
    (void)cpu; (void)size;
    Replay *s = ctx;
    stop(s, "Kontrol mencapai .text main+0x%" PRIx64 " sebelum instruksi dijalankan.", address - s->main);
}

JNIEXPORT jlong JNICALL JAVA(create)(JNIEnv *env, jclass cls) {
    (void)cls;
    Replay *s = calloc(1, sizeof(*s));
    if (!s) { io_error(env, "Memori replay tidak tersedia."); return 0; }
    uc_err err = uc_open(UC_ARCH_ARM64, UC_MODE_ARM, &s->cpu);
    if (err) { free(s); io_error(env, uc_strerror(err)); return 0; }
    return (jlong)(intptr_t)s;
}

JNIEXPORT void JNICALL JAVA(map)(JNIEnv *env, jclass cls, jlong h, jlong base, jlong size, jint type,
        jint perm, jbyteArray bytes, jint offset, jint length) {
    (void)cls;
    Replay *s = state(h);
    if (length < 0 || offset < 0 || length > size || !bytes
            || offset > (*env)->GetArrayLength(env, bytes) - length) {
        io_error(env, "Batas buffer modul tidak valid."); return;
    }
    const char *error = map_region(s, base, size, type, perm);
    if (error) { io_error(env, error); return; }
    jbyte chunk[16384];
    for (int i = 0; i < length;) {
        int n = (length - i < (int)sizeof(chunk)) ? length - i : (int)sizeof(chunk);
        (*env)->GetByteArrayRegion(env, bytes, offset + i, n, chunk);
        if ((*env)->ExceptionCheck(env)) return;
        uc_err err = uc_mem_write(s->cpu, base + i, chunk, n);
        if (err) { io_error(env, uc_strerror(err)); return; }
        i += n;
    }
}

JNIEXPORT void JNICALL JAVA(start)(JNIEnv *env, jclass cls, jlong h, jlong pc, jlong main,
        jlong main_size, jint stack, jint priority, jint resource_size) {
    (void)cls;
    Replay *s = state(h);
    s->system_resource_size = (uint32_t)resource_size;
    s->stack = stack; s->priority = priority; s->main = main;
    uint64_t tls = STACK_TOP - stack - 2 * PAGE;
    const char *error = map_region(s, STACK_TOP - stack, stack, 0x0b, 3);
    if (!error) error = map_region(s, tls, PAGE, 0x0c, 3);
    if (error) { io_error(env, error); return; }
    set_reg(s, UC_ARM64_REG_SP, STACK_TOP);
    s->tls = tls + 0x200;
    set_reg(s, UC_ARM64_REG_TPIDRRO_EL0, s->tls);
    set_reg(s, UC_ARM64_REG_X0, 0); set_reg(s, UC_ARM64_REG_X1, THREAD_HANDLE);
    set_reg(s, UC_ARM64_REG_PC, pc);
    uc_hook hook;
    uc_err err = uc_hook_add(s->cpu, &hook, UC_HOOK_INTR, (void *)svc, s, 1, 0);
    if (!err) err = uc_hook_add(s->cpu, &hook, UC_HOOK_MEM_INVALID, (void *)invalid, s, 1, 0);
    if (!err) err = uc_hook_add(s->cpu, &hook, UC_HOOK_CODE, (void *)main_reached, s, main, main + main_size - 1);
    if (err) io_error(env, uc_strerror(err));
}

JNIEXPORT jstring JNICALL JAVA(status)(JNIEnv *env, jclass cls, jlong h) {
    (void)cls;
    Replay *s = state(h);
    char text[600];
    snprintf(text, sizeof(text), "%s\nPC 0x%" PRIx64 ", QueryMemory %" PRIu64
             ", GetInfo %" PRIu64 ", kueri thread %" PRIu64 ", OpenLogger %u, APM %u, OpenApplicationProxy %u, objek applet %u, irisan CPU %u, handle event %u.",
             s->stop, reg(s, UC_ARM64_REG_PC), s->queries, s->info, s->thread_calls, (unsigned)s->logger_open,
             (unsigned)s->apm_open, (unsigned)s->proxy_open, (unsigned)__builtin_popcount(s->applet_children), s->slices, s->event_handles);
    return (*env)->NewStringUTF(env, text);
}

JNIEXPORT jstring JNICALL JAVA(step)(JNIEnv *env, jclass cls, jlong h) {
    Replay *s = state(h);
    if (!s->stop[0]) {
        ++s->slices;
        uc_err err = uc_emu_start(s->cpu, reg(s, UC_ARM64_REG_PC), UINT64_MAX, 0, 250000);
        if (err && !s->stop[0]) stop(s, "Mesin berhenti (%s).", uc_strerror(err));
    }
    return s->stop[0] ? JAVA(status)(env, cls, h) : NULL;
}

JNIEXPORT void JNICALL JAVA(destroy)(JNIEnv *env, jclass cls, jlong h) {
    (void)env; (void)cls;
    Replay *s = state(h);
    uc_close(s->cpu);
    free(s);
}
