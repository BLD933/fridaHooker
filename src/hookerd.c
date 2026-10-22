/* hookerd.c -- Persistent root daemon for hooker over an abstract Unix domain socket.
 *
 * Runs on the Android device as root. Listens on abstract socket @hooker_sock.
 * Keeps /proc/<pid>/mem file descriptors open to eliminate open/close syscall churn.
 * Serves memory reads/writes, gadget scanning, function calling, and shell commands.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <poll.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <sys/ptrace.h>
#include <sys/uio.h>
#include <unistd.h>

#define SOCKET_NAME "hooker_sock"
#define HK_MAGIC 0x484B5244 /* "HKRD" */

#define CMD_PING        0x0001
#define CMD_READ_MEM    0x0002
#define CMD_WRITE_MEM   0x0003
#define CMD_SCAN_GADGET 0x0004
#define CMD_CALL        0x0005
#define CMD_SH          0x0006
#define CMD_READ_FPSIMD 0x0007
#define CMD_MEM_SCAN    0x0008

#define STATUS_OK       0x0000
#define STATUS_ERR      0x0001
#define STATUS_NOTFOUND 0x0002

#define FPSIMD_BYTES    (32 * 16 + 8) /* 528 bytes */
#ifndef NT_PRFPREG
#define NT_PRFPREG 2
#endif

struct __attribute__((packed)) hk_hdr {
    uint32_t magic;   /* HK_MAGIC */
    uint16_t cmd;     /* CMD_* */
    uint16_t status;  /* STATUS_* */
    uint32_t seq;     /* Sequence id */
    uint32_t len;     /* Payload length in bytes */
};

struct __attribute__((packed)) req_read_fpsimd {
    uint32_t pid;
    uint32_t tid;
};

struct __attribute__((packed)) req_read_mem {
    uint32_t pid;
    uint64_t addr;
    uint32_t count;
};

struct __attribute__((packed)) req_write_mem {
    uint32_t pid;
    uint64_t addr;
    uint32_t count;
    /* followed by count bytes */
};

struct __attribute__((packed)) req_scan_gadget {
    uint32_t pid;
    uint32_t word;
    uint64_t lo;
    uint64_t hi;
};

struct __attribute__((packed)) req_mem_scan {
    uint32_t pid;
    uint64_t lo;
    uint64_t hi;
    uint32_t pat_len;
    uint32_t max_hits;
    /* followed by:
     * pat_len bytes: pattern
     * pat_len bytes: mask
     */
};

struct __attribute__((packed)) req_call {
    uint32_t pid;
    uint32_t tid;
    uint64_t func;
    uint64_t gadget;
    uint32_t num_args;
    uint64_t args[8];
    uint32_t fp;
};

struct __attribute__((packed)) resp_call {
    uint64_t x0;
    double d0;
};

/* File descriptor cache for /proc/<pid>/mem */
#define MAX_MEM_CACHE 8
struct mem_entry {
    uint32_t pid;
    int fd;
};
static struct mem_entry g_mem_cache[MAX_MEM_CACHE];
static int g_mem_count = 0;

static int get_mem_fd(uint32_t pid)
{
    for (int i = 0; i < g_mem_count; i++) {
        if (g_mem_cache[i].pid == pid) {
            return g_mem_cache[i].fd;
        }
    }
    char path[64];
    snprintf(path, sizeof(path), "/proc/%u/mem", pid);
    int fd = open(path, O_RDWR);
    if (fd < 0) {
        fd = open(path, O_RDONLY);
    }
    if (fd < 0) {
        return -1;
    }
    if (g_mem_count < MAX_MEM_CACHE) {
        g_mem_cache[g_mem_count].pid = pid;
        g_mem_cache[g_mem_count].fd = fd;
        g_mem_count++;
    } else {
        close(g_mem_cache[0].fd);
        memmove(&g_mem_cache[0], &g_mem_cache[1], sizeof(struct mem_entry) * (MAX_MEM_CACHE - 1));
        g_mem_cache[MAX_MEM_CACHE - 1].pid = pid;
        g_mem_cache[MAX_MEM_CACHE - 1].fd = fd;
    }
    return fd;
}

static ssize_t write_all(int fd, const void *buf, size_t count)
{
    size_t done = 0;
    const char *p = (const char *)buf;
    while (done < count) {
        ssize_t n = write(fd, p + done, count - done);
        if (n <= 0) {
            if (n < 0 && (errno == EINTR || errno == EAGAIN)) continue;
            return -1;
        }
        done += n;
    }
    return done;
}

static ssize_t read_all(int fd, void *buf, size_t count)
{
    size_t done = 0;
    char *p = (char *)buf;
    while (done < count) {
        ssize_t n = read(fd, p + done, count - done);
        if (n <= 0) {
            if (n < 0 && (errno == EINTR || errno == EAGAIN)) continue;
            return done > 0 ? (ssize_t)done : -1;
        }
        done += n;
    }
    return done;
}

static void send_resp(int client_fd, uint16_t cmd, uint16_t status, uint32_t seq, const void *payload, uint32_t len)
{
    struct hk_hdr resp;
    resp.magic = HK_MAGIC;
    resp.cmd = cmd;
    resp.status = status;
    resp.seq = seq;
    resp.len = len;
    if (write_all(client_fd, &resp, sizeof(resp)) < 0) return;
    if (len > 0 && payload != NULL) {
        write_all(client_fd, payload, len);
    }
}

static void handle_ping(int client_fd, const struct hk_hdr *hdr)
{
    const char *msg = "PONG:hookerd:v1.0";
    send_resp(client_fd, hdr->cmd, STATUS_OK, hdr->seq, msg, (uint32_t)strlen(msg));
}

static void handle_read_mem(int client_fd, const struct hk_hdr *hdr, const uint8_t *payload)
{
    if (hdr->len < sizeof(struct req_read_mem)) {
        send_resp(client_fd, hdr->cmd, STATUS_ERR, hdr->seq, NULL, 0);
        return;
    }
    const struct req_read_mem *req = (const struct req_read_mem *)payload;
    if (req->count == 0) {
        send_resp(client_fd, hdr->cmd, STATUS_OK, hdr->seq, NULL, 0);
        return;
    }
    if (req->count > 64 * 1024 * 1024) {
        send_resp(client_fd, hdr->cmd, STATUS_ERR, hdr->seq, NULL, 0);
        return;
    }
    int fd = get_mem_fd(req->pid);
    if (fd < 0) {
        send_resp(client_fd, hdr->cmd, STATUS_ERR, hdr->seq, NULL, 0);
        return;
    }
    uint8_t *buf = (uint8_t *)malloc(req->count);
    if (!buf) {
        send_resp(client_fd, hdr->cmd, STATUS_ERR, hdr->seq, NULL, 0);
        return;
    }
    ssize_t n = pread64(fd, buf, req->count, (off64_t)req->addr);
    if (n < 0 || (uint32_t)n != req->count) {
        free(buf);
        send_resp(client_fd, hdr->cmd, STATUS_ERR, hdr->seq, NULL, 0);
        return;
    }
    send_resp(client_fd, hdr->cmd, STATUS_OK, hdr->seq, buf, req->count);
    free(buf);
}

static void handle_write_mem(int client_fd, const struct hk_hdr *hdr, const uint8_t *payload)
{
    if (hdr->len < sizeof(struct req_write_mem)) {
        send_resp(client_fd, hdr->cmd, STATUS_ERR, hdr->seq, NULL, 0);
        return;
    }
    const struct req_write_mem *req = (const struct req_write_mem *)payload;
    if (req->count > 64 * 1024 * 1024 ||
        hdr->len - sizeof(struct req_write_mem) < req->count) {
        send_resp(client_fd, hdr->cmd, STATUS_ERR, hdr->seq, NULL, 0);
        return;
    }
    int fd = get_mem_fd(req->pid);
    if (fd < 0) {
        send_resp(client_fd, hdr->cmd, STATUS_ERR, hdr->seq, NULL, 0);
        return;
    }
    const uint8_t *data = payload + sizeof(struct req_write_mem);
    ssize_t n = pwrite64(fd, data, req->count, (off64_t)req->addr);
    if (n < 0 || (uint32_t)n != req->count) {
        send_resp(client_fd, hdr->cmd, STATUS_ERR, hdr->seq, NULL, 0);
        return;
    }
    uint32_t written = (uint32_t)n;
    send_resp(client_fd, hdr->cmd, STATUS_OK, hdr->seq, &written, sizeof(written));
}

/* Scan one range for `word`. Returns the address, or 0 if it is not there. */
static uint64_t scan_word(int mem_fd, uint64_t lo, uint64_t hi, uint32_t word,
                          uint32_t *chunk, size_t chunk_sz)
{
    uint64_t cur = lo;
    while (cur < hi) {
        size_t want = (hi - cur > chunk_sz) ? chunk_sz : (size_t)(hi - cur);
        ssize_t n = pread64(mem_fd, chunk, want, (off64_t)cur);
        if (n <= 0) break;
        size_t words = (size_t)n / sizeof(uint32_t);
        for (size_t i = 0; i < words; i++)
            if (chunk[i] == word) return cur + i * sizeof(uint32_t);
        cur += n;
    }
    return 0;
}

static void handle_scan_gadget(int client_fd, const struct hk_hdr *hdr, const uint8_t *payload)
{
    if (hdr->len < sizeof(struct req_scan_gadget)) {
        send_resp(client_fd, hdr->cmd, STATUS_ERR, hdr->seq, NULL, 0);
        return;
    }
    const struct req_scan_gadget *req = (const struct req_scan_gadget *)payload;
    int mem_fd = get_mem_fd(req->pid);
    if (mem_fd < 0) {
        send_resp(client_fd, hdr->cmd, STATUS_ERR, hdr->seq, NULL, 0);
        return;
    }

    const size_t CHUNK_SZ = 64 * 1024;
    uint32_t *chunk = (uint32_t *)malloc(CHUNK_SZ);
    if (!chunk) {
        send_resp(client_fd, hdr->cmd, STATUS_ERR, hdr->seq, NULL, 0);
        return;
    }

    uint64_t found_addr = 0;

    if (req->lo != 0 || req->hi != 0) {
        found_addr = scan_word(mem_fd, req->lo, req->hi, req->word, chunk, CHUNK_SZ);
    } else {
        /* Discover from maps, and scan EVERY executable mapping -- not just the first.
         * The first r-xp in a real target is libc (2 MB); the `b .` this looks for lives
         * in the game's own 70 MB image, so stopping at the first mapping reported "no
         * gadget" for a process that plainly has one. Call.gadget_in() always took an
         * explicit range and so never hit this; the daemon path did. */
        char map_path[64];
        snprintf(map_path, sizeof(map_path), "/proc/%u/maps", req->pid);
        FILE *fp = fopen(map_path, "r");
        if (!fp) {
            free(chunk);
            send_resp(client_fd, hdr->cmd, STATUS_ERR, hdr->seq, NULL, 0);
            return;
        }
        char line[512];
        while (fgets(line, sizeof(line), fp)) {
            char perms[16] = {0};
            uint64_t a = 0, b = 0;
            if (sscanf(line, "%" SCNx64 "-%" SCNx64 " %15s", &a, &b, perms) < 2) continue;
            if (perms[0] != 'r' || perms[2] != 'x') continue;
            found_addr = scan_word(mem_fd, a, b, req->word, chunk, CHUNK_SZ);
            if (found_addr) break;
        }
        fclose(fp);
    }

    free(chunk);
    if (found_addr != 0) {
        send_resp(client_fd, hdr->cmd, STATUS_OK, hdr->seq, &found_addr, sizeof(found_addr));
    } else {
        send_resp(client_fd, hdr->cmd, STATUS_NOTFOUND, hdr->seq, NULL, 0);
    }
}

static void scan_range(int mem_fd, uint64_t lo, uint64_t hi,
                       const uint8_t *pat, const uint8_t *mask, uint32_t pat_len,
                       uint64_t *hits, uint32_t max_hits, uint32_t *hit_count,
                       uint8_t *chunk, size_t chunk_sz)
{
    if (lo >= hi || *hit_count >= max_hits || pat_len == 0 || !chunk || chunk_sz < pat_len) return;

    uint64_t cur = lo;
    while (cur < hi && *hit_count < max_hits) {
        size_t want = (hi - cur > chunk_sz) ? chunk_sz : (size_t)(hi - cur);
        ssize_t n = pread64(mem_fd, chunk, want, (off64_t)cur);
        if (n < (ssize_t)pat_len) {
            /* Unmapped or gap: skip forward to the next page boundary */
            uint64_t next_page = (cur + 4096) & ~0xFFFULL;
            if (next_page <= cur) next_page = cur + 4096;
            cur = next_page;
            continue;
        }

        size_t max_i = (size_t)n - pat_len;
        uint8_t p0 = pat[0] & mask[0];
        uint8_t m0 = mask[0];

        for (size_t i = 0; i <= max_i; i++) {
            if ((chunk[i] & m0) != p0) continue;
            int match = 1;
            for (uint32_t k = 1; k < pat_len; k++) {
                if ((chunk[i + k] & mask[k]) != (pat[k] & mask[k])) {
                    match = 0;
                    break;
                }
            }
            if (match) {
                hits[(*hit_count)++] = cur + i;
                if (*hit_count >= max_hits) break;
            }
        }

        if (n >= (ssize_t)pat_len) {
            cur += (n - (pat_len - 1));
        } else {
            cur += n;
        }
    }
}

static void handle_mem_scan(int client_fd, const struct hk_hdr *hdr, const uint8_t *payload)
{
    if (hdr->len < sizeof(struct req_mem_scan)) {
        send_resp(client_fd, hdr->cmd, STATUS_ERR, hdr->seq, NULL, 0);
        return;
    }
    const struct req_mem_scan *req = (const struct req_mem_scan *)payload;
    if (req->pat_len == 0 || req->pat_len > 1024) {
        send_resp(client_fd, hdr->cmd, STATUS_ERR, hdr->seq, NULL, 0);
        return;
    }
    if (hdr->len < sizeof(struct req_mem_scan) + 2 * req->pat_len) {
        send_resp(client_fd, hdr->cmd, STATUS_ERR, hdr->seq, NULL, 0);
        return;
    }

    int mem_fd = get_mem_fd(req->pid);
    if (mem_fd < 0) {
        send_resp(client_fd, hdr->cmd, STATUS_ERR, hdr->seq, NULL, 0);
        return;
    }

    const uint8_t *pat = payload + sizeof(struct req_mem_scan);
    const uint8_t *mask = pat + req->pat_len;

    uint32_t max_hits = req->max_hits ? req->max_hits : 64;
    if (max_hits > 2048) max_hits = 2048;

    uint64_t *hits = (uint64_t *)malloc(max_hits * sizeof(uint64_t));
    if (!hits) {
        send_resp(client_fd, hdr->cmd, STATUS_ERR, hdr->seq, NULL, 0);
        return;
    }

    const size_t CHUNK_SZ = 64 * 1024;
    uint8_t *chunk_buf = (uint8_t *)malloc(CHUNK_SZ);
    if (!chunk_buf) {
        free(hits);
        send_resp(client_fd, hdr->cmd, STATUS_ERR, hdr->seq, NULL, 0);
        return;
    }

    uint32_t hit_count = 0;
    if (req->lo == 0 && req->hi == 0) {
        /* Scan all readable mapped ranges from /proc/<pid>/maps */
        char map_path[64];
        snprintf(map_path, sizeof(map_path), "/proc/%u/maps", req->pid);
        FILE *fp = fopen(map_path, "r");
        if (fp) {
            char line[512];
            while (fgets(line, sizeof(line), fp) && hit_count < max_hits) {
                char perms[16] = {0};
                uint64_t a = 0, b = 0;
                if (sscanf(line, "%" SCNx64 "-%" SCNx64 " %15s", &a, &b, perms) >= 2) {
                    /* SKIP SWAP-BACKED RANGES ("r--s", "rw-s", "r-xs").
                     * pread64 on one faults every page in from swap, so a whole-process
                     * scan stops being a read and becomes a swap-in of hundreds of MB.
                     * Measured on this device: systemui alone has 806 MB of its 2191 MB
                     * readable space swap-backed, and the phone sits at ~35 MB MemFree
                     * with swap nearly exhausted -- a full sweep of the game's 3.4 GB
                     * pulled the whole device into LMK and killed ~25 processes,
                     * the game among them. No code to hook lives in a swapped-out
                     * anonymous page: .text is file-backed and always resident. */
                    if (perms[0] == 'r' && perms[3] != 's') {
                        scan_range(mem_fd, a, b, pat, mask, req->pat_len, hits, max_hits, &hit_count, chunk_buf, CHUNK_SZ);
                    }
                }
            }
            fclose(fp);
        }
    } else {
        scan_range(mem_fd, req->lo, req->hi, pat, mask, req->pat_len, hits, max_hits, &hit_count, chunk_buf, CHUNK_SZ);
    }

    if (hit_count > 0) {
        send_resp(client_fd, hdr->cmd, STATUS_OK, hdr->seq, hits, (uint32_t)(hit_count * sizeof(uint64_t)));
    } else {
        send_resp(client_fd, hdr->cmd, STATUS_NOTFOUND, hdr->seq, NULL, 0);
    }

    free(chunk_buf);
    free(hits);
}

static void handle_sh(int client_fd, const struct hk_hdr *hdr, const uint8_t *payload)
{
    /* stderr is MERGED into the reply, deliberately. With plain popen() a command that
     * failed wrote its reason to the daemon's stderr (which is /dev/null under nohup)
     * and returned an empty string -- indistinguishable from a command that ran and
     * printed nothing. Over adb the su shell's stderr was captured and raised on; over
     * the socket it vanished. A silent failure that reads as "no output" is the exact
     * failure this project has been bitten by, so the two streams are joined here.
     *
     * The braces and the newline before the closing one are load-bearing: a caller may
     * pass a command ending in `&`, and a bare suffix of " 2>&1" after that `&` becomes
     * a second, malformed command. A group keeps a trailing `&` inside it. */
    char *cmd = (char *)malloc((size_t)hdr->len + 16);
    if (!cmd) {
        send_resp(client_fd, hdr->cmd, STATUS_ERR, hdr->seq, NULL, 0);
        return;
    }
    int n = snprintf(cmd, (size_t)hdr->len + 16, "{ %.*s\n} 2>&1",
                     (int)hdr->len, (const char *)payload);
    if (n < 0 || (size_t)n >= (size_t)hdr->len + 16) {
        free(cmd);
        send_resp(client_fd, hdr->cmd, STATUS_ERR, hdr->seq, NULL, 0);
        return;
    }
    FILE *fp = popen(cmd, "r");
    free(cmd);
    if (!fp) {
        send_resp(client_fd, hdr->cmd, STATUS_ERR, hdr->seq, NULL, 0);
        return;
    }

    size_t cap = 64 * 1024;
    size_t len = 0;
    char *out = (char *)malloc(cap);
    if (!out) {
        pclose(fp);
        send_resp(client_fd, hdr->cmd, STATUS_ERR, hdr->seq, NULL, 0);
        return;
    }

    size_t r;
    while ((r = fread(out + len, 1, cap - len - 1, fp)) > 0) {
        len += r;
        if (cap - len <= 1024) {
            cap *= 2;
            char *tmp = (char *)realloc(out, cap);
            if (!tmp) break;
            out = tmp;
        }
    }
    pclose(fp);
    out[len] = '\0';
    send_resp(client_fd, hdr->cmd, STATUS_OK, hdr->seq, out, (uint32_t)len);
    free(out);
}

static void handle_call(int client_fd, const struct hk_hdr *hdr, const uint8_t *payload)
{
    if (hdr->len < sizeof(struct req_call)) {
        send_resp(client_fd, hdr->cmd, STATUS_ERR, hdr->seq, NULL, 0);
        return;
    }
    const struct req_call *req = (const struct req_call *)payload;

    /* Build command line for local pt_call execution */
    char cmd[512];
    int off = snprintf(cmd, sizeof(cmd),
                       "/data/local/tmp/pt_call %u --gadget 0x%" PRIx64 " --func 0x%" PRIx64,
                       req->tid ? req->tid : req->pid, req->gadget, req->func);
    if (req->num_args > 0) {
        off += snprintf(cmd + off, sizeof(cmd) - off, " --args ");
        for (uint32_t i = 0; i < req->num_args && i < 8; i++) {
            off += snprintf(cmd + off, sizeof(cmd) - off, "%s0x%" PRIx64,
                            (i > 0 ? "," : ""), req->args[i]);
        }
    }
    if (req->fp) {
        snprintf(cmd + off, sizeof(cmd) - off, " --fp");
    }

    FILE *fp = popen(cmd, "r");
    if (!fp) {
        send_resp(client_fd, hdr->cmd, STATUS_ERR, hdr->seq, NULL, 0);
        return;
    }

    char buf[1024];
    struct resp_call resp;
    memset(&resp, 0, sizeof(resp));
    int ok = 0;

    while (fgets(buf, sizeof(buf), fp)) {
        char *p = strstr(buf, "RETURN  x0=");
        if (p) {
            p += 11;
            resp.x0 = strtoull(p, NULL, 0);
            ok = 1;
        }
        p = strstr(buf, "RETURN  d0=");
        if (p) {
            p += 11;
            resp.d0 = strtod(p, NULL);
        }
    }
    pclose(fp);

    if (ok) {
        send_resp(client_fd, hdr->cmd, STATUS_OK, hdr->seq, &resp, sizeof(resp));
    } else {
        send_resp(client_fd, hdr->cmd, STATUS_ERR, hdr->seq, NULL, 0);
    }
}

static void handle_read_fpsimd(int client_fd, const struct hk_hdr *hdr, const uint8_t *payload)
{
    if (hdr->len < sizeof(struct req_read_fpsimd)) {
        send_resp(client_fd, hdr->cmd, STATUS_ERR, hdr->seq, NULL, 0);
        return;
    }
    const struct req_read_fpsimd *req = (const struct req_read_fpsimd *)payload;
    pid_t tid = req->tid ? (pid_t)req->tid : (pid_t)req->pid;
    if (tid <= 0) {
        send_resp(client_fd, hdr->cmd, STATUS_ERR, hdr->seq, NULL, 0);
        return;
    }

    if (ptrace(PTRACE_SEIZE, tid, NULL, (void *)(long)0) == -1) {
        send_resp(client_fd, hdr->cmd, STATUS_ERR, hdr->seq, NULL, 0);
        return;
    }
    ptrace(PTRACE_INTERRUPT, tid, NULL, NULL);
    int status = 0;
    waitpid(tid, &status, 0);

    uint8_t buf[FPSIMD_BYTES + 64];
    memset(buf, 0, sizeof(buf));
    struct iovec iov;
    iov.iov_base = buf;
    iov.iov_len = sizeof(buf);

    int rc = ptrace(PTRACE_GETREGSET, tid, (void *)(long)NT_PRFPREG, &iov);
    ptrace(PTRACE_DETACH, tid, NULL, NULL);

    if (rc == -1 || iov.iov_len < (size_t)FPSIMD_BYTES) {
        send_resp(client_fd, hdr->cmd, STATUS_ERR, hdr->seq, NULL, 0);
        return;
    }
    send_resp(client_fd, hdr->cmd, STATUS_OK, hdr->seq, buf, FPSIMD_BYTES);
}

static void serve_client(int client_fd)
{
    while (1) {
        struct hk_hdr hdr;
        ssize_t n = read_all(client_fd, &hdr, sizeof(hdr));
        if (n <= 0) break;
        if (hdr.magic != HK_MAGIC) {
            fprintf(stderr, "[hookerd] bad magic 0x%08x\n", hdr.magic);
            break;
        }
        uint8_t *payload = NULL;
        if (hdr.len > 0) {
            payload = (uint8_t *)malloc(hdr.len);
            if (!payload || read_all(client_fd, payload, hdr.len) < (ssize_t)hdr.len) {
                free(payload);
                break;
            }
        }

        switch (hdr.cmd) {
        case CMD_PING:
            handle_ping(client_fd, &hdr);
            break;
        case CMD_READ_MEM:
            handle_read_mem(client_fd, &hdr, payload);
            break;
        case CMD_WRITE_MEM:
            handle_write_mem(client_fd, &hdr, payload);
            break;
        case CMD_SCAN_GADGET:
            handle_scan_gadget(client_fd, &hdr, payload);
            break;
        case CMD_CALL:
            handle_call(client_fd, &hdr, payload);
            break;
        case CMD_SH:
            handle_sh(client_fd, &hdr, payload);
            break;
        case CMD_READ_FPSIMD:
            handle_read_fpsimd(client_fd, &hdr, payload);
            break;
        case CMD_MEM_SCAN:
            handle_mem_scan(client_fd, &hdr, payload);
            break;
        default:
            send_resp(client_fd, hdr.cmd, STATUS_ERR, hdr.seq, NULL, 0);
            break;
        }

        if (payload) free(payload);
    }
}

int main(int argc, char **argv)
{
    (void)argc;
    (void)argv;
    signal(SIGPIPE, SIG_IGN);
    signal(SIGCHLD, SIG_IGN);

    int sfd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (sfd < 0) {
        perror("socket");
        return 1;
    }

    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    addr.sun_path[0] = '\0'; /* Abstract socket namespace */
    strncpy(addr.sun_path + 1, SOCKET_NAME, sizeof(addr.sun_path) - 2);
    socklen_t addr_len = sizeof(sa_family_t) + 1 + strlen(SOCKET_NAME);

    if (bind(sfd, (struct sockaddr *)&addr, addr_len) < 0) {
        perror("bind");
        close(sfd);
        return 1;
    }

    if (listen(sfd, 16) < 0) {
        perror("listen");
        close(sfd);
        return 1;
    }

    printf("[hookerd] listening on abstract socket @%s\n", SOCKET_NAME);
    fflush(stdout);

    while (1) {
        int client_fd = accept(sfd, NULL, NULL);
        if (client_fd < 0) {
            if (errno == EINTR) continue;
            perror("accept");
            break;
        }
        pid_t child = fork();
        if (child == 0) {
            close(sfd);
            serve_client(client_fd);
            close(client_fd);
            _exit(0);
        }
        close(client_fd);
    }

    close(sfd);
    return 0;
}
