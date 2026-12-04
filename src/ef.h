#ifndef EF_H
#define EF_H

#include <stdint.h>
#include <string.h>
#include <stdlib.h>
#include <time.h>
#include <sys/socket.h>
#include <linux/if_packet.h>

#define RATE_BURST 1024

#include "version.h"

#ifdef __cplusplus
extern "C" {
#endif

#define DIV_ROUND(a, b) (1 + ((a - 1) / b))
#define BIT_TO_BYTE(x) (DIV_ROUND(x, 8))

#define NSEC_PER_SEC 1000000000LL

static inline void ts_clear(struct timespec *a) {
    a->tv_sec = 0;
    a->tv_nsec = 0;
}

static inline int ts_isset(const struct timespec *a) {
    return a->tv_sec != 0 || a->tv_nsec != 0;
}

static inline int ts_less(const struct timespec *a, const struct timespec *b) {
    if (a->tv_sec != b->tv_sec)
        return a->tv_sec < b->tv_sec;
    return a->tv_nsec < b->tv_nsec;
}

static inline void ts_add(const struct timespec *a, const struct timespec *b,
                          struct timespec *out) {
    out->tv_sec  = a->tv_sec + b->tv_sec;
    out->tv_nsec = a->tv_nsec + b->tv_nsec;
    if (out->tv_nsec >= NSEC_PER_SEC) {
        out->tv_sec  += 1;
        out->tv_nsec -= NSEC_PER_SEC;
    }
}

static inline void ts_sub(const struct timespec *a, const struct timespec *b,
                          struct timespec *out) {
    out->tv_sec  = a->tv_sec - b->tv_sec;
    out->tv_nsec = a->tv_nsec - b->tv_nsec;
    if (out->tv_nsec < 0) {
        out->tv_sec  -= 1;
        out->tv_nsec += NSEC_PER_SEC;
    }
}

extern int NO_PAD;
extern int TIME_OUT_MS;
extern int QDISC_BYPASS;
extern int TX_RING;            // -r enables PACKET_TX_RING for all TX cmds
extern int MMSG_TX;            // -m batches TX with sendmmsg in the rate path
extern int IGNORE_LINK_DOWN;   // --ignore-link-down: retry on ENETDOWN (txring)

///////////////////////////////////////////////////////////////////////////////
typedef struct {
    size_t  size;
    uint8_t *data;
} buf_t;

void bfree(buf_t *b);
buf_t *balloc(size_t size);
buf_t *bclone(const buf_t *b);
int bequal(const buf_t *a, const buf_t *b);
int bequal_mask(const buf_t *rx_frame, const buf_t *expected_frame,
                const buf_t *mask, int padding);

typedef struct buf_list_element {
    struct buf_list_element *next;
    buf_t                    buf;
} buf_list_element_t;

void ble_free(buf_list_element_t *head);
buf_list_element_t *ble_alloc(size_t size);

buf_list_element_t *ble_tail(buf_list_element_t *head);

buf_list_element_t *ble_append(buf_list_element_t *head, buf_list_element_t *e);

buf_list_element_t *ble_append_buf(buf_list_element_t *head, buf_t *e);

typedef struct {
    size_t size;
    size_t capacity;
    buf_list_element_t *head;
} buf_list_t;

buf_t *bl_to_buf(buf_list_t *b);

// debug feature, check invariants
void bl_check(buf_list_t *b);

void bl_reset(buf_list_t *b);
void bset_value(buf_t *b, uint8_t v);

static inline void bl_init(buf_list_t *b) { bl_reset(b); }
static inline void bl_destroy(buf_list_t *b) { bl_reset(b); }

int bl_printf_append(buf_list_t *b, const char *format, ...)
    __attribute__ ((format (printf, 2, 3)));

buf_t *bprintf(const char *fmt, ...)
    __attribute__ ((format (printf, 1, 2)));

int po(const char *fmt, ...) __attribute__ ((format (printf, 1, 2)));
int pe(const char *fmt, ...) __attribute__ ((format (printf, 1, 2)));

//ssize_t bwrite(int fd, const buf_list_t *buf, ssize_t off, size_t count);
size_t bwrite_all(int fd, const buf_list_t *buf);

///////////////////////////////////////////////////////////////////////////////

#define GEN_ALLOC_CLONE_FREE(name)                                             \
static inline void name ## _free(name ## _t *f) {                              \
    if (!f)                                                                    \
        return;                                                                \
    name ## _destruct(f);                                                      \
    free(f);                                                                   \
}                                                                              \
static inline name ## _t *name ## _alloc() {                                   \
    return (name ## _t *)calloc(1, sizeof(name ## _t));                        \
}                                                                              \
static inline name ## _t *name ## _clone(const name ## _t *src) {              \
    name ## _t *dst = name ## _alloc();                                        \
    if (!dst)                                                                  \
        return 0;                                                              \
    if (name ## _copy(dst, src) == 0) {                                        \
        return dst;                                                            \
    } else {                                                                   \
        free(dst);                                                             \
        return 0;                                                              \
    }                                                                          \
}

struct frame;
struct field;
typedef int (*frame_fill_defaults_t)(struct frame *, int stack_idx);

struct hdr;
typedef int (*hdr_parse_t)(struct frame *frame, struct hdr *hdr, int offset,
                           int argc, const char *argv[]);
typedef buf_t *(*field_parse_t)(struct hdr *hdr, int hdr_offset, const char *s,
                                int bytes);
typedef int (*field_parse_multi_t)(struct hdr *hdr, int hdr_offset,
                                      struct field *f, int argc,
                                      const char *argv[]);

int field_parse_multi_var_byte(struct hdr *hdr, int hdr_offset, struct field *f,
                               int argc, const char *argv[]);

typedef struct field {
    const char *name;
    const char *help;
    int         rx_match_skip;
    // Set when the field itself was given "ign". rx_match_skip alone only
    // keeps a field from adding to the rx mask; an overlay field also has to
    // take its bits back out of the field it sits inside.
    int         rx_match_ign;
    // The field is a view of bits that another field of the header already
    // covers, e.g. a flag bit inside a flags byte. See hdr_copy_to_buf_mask.
    int         overlay;
    int         bit_width;
    int         bit_offset;
    buf_t      *def;
    buf_t      *val;

    field_parse_t parser;
    field_parse_multi_t parser_multi;
} field_t;

int field_copy(field_t *dst, const field_t *src);
void field_destruct(field_t *f);
GEN_ALLOC_CLONE_FREE(field);

typedef struct {
    const char *token;       // token that didn't match
    const char *hdr_name;    // header being parsed (NULL if at header level)
    int         fields_size; // number of fields in header
    field_t    *fields;      // pointer to header's field array
} parse_err_ctx_t;

extern parse_err_ctx_t PARSE_ERR_CTX;

typedef struct hdr {
    const char *name;
    const char *help;
    uint32_t    type;
    uint32_t    size;

    field_t    *fields;
    int         fields_size;

    int         offset_in_frame;

    frame_fill_defaults_t frame_fill_defaults;

    hdr_parse_t parser;
} hdr_t;

int hdr_copy(hdr_t *dst, const hdr_t *src);
void hdr_destruct(hdr_t*f);
GEN_ALLOC_CLONE_FREE(hdr);

typedef struct frame {
#define FRAME_STACK_MAX 200
    hdr_t *stack[FRAME_STACK_MAX];
    int    stack_size;
    int    padding_len;
    int    has_mask;
} frame_t;

int frame_copy(frame_t *dst, const frame_t *src);
void frame_destruct(frame_t *f);
GEN_ALLOC_CLONE_FREE(frame);

buf_t *parse_bytes(const char *s, int bytes);
buf_t *parse_field_hex(struct hdr *hdr, int hdr_offset, const char *s, int bytes);
int parse_uint8(const char *s, uint8_t *o);
int parse_uint32(const char *s, uint32_t *o);
int parse_var_bytes(buf_t **b, int argc, const char *argv[]);
buf_t *parse_var_bytes_hex(const char *s, int min_size);

field_t *find_field(hdr_t *h, const char *field);

void hdr_write_field(buf_t *b, int offset, const field_t *f, const buf_t *val);

void frame_reset(frame_t *f);
hdr_t *frame_clone_and_push_hdr(frame_t *f, hdr_t *h);

int hdr_copy_to_buf(hdr_t *hdr, size_t offset, buf_t *buf);
int hdr_copy_to_buf_mask(hdr_t *hdr, size_t offset, buf_t *buf);
int hdr_parse_fields(frame_t *f, hdr_t *hdr, int offset,
                     int argc, const char *argv[]);

buf_t *frame_to_buf(frame_t *f);
buf_t *frame_mask_to_buf(frame_t *f);

void init_frame_data_all();
void uninit_frame_data_all();

uint16_t inet_chksum(uint32_t sum, const uint16_t *buf, int length);
void uninit_frame_data(hdr_t *h);
void def_val(hdr_t *h, const char *field, const char *def);
void def_offset(hdr_t *h);
int ether_type_fill_defaults(struct frame *f, int stack_idx);

void field_help(field_t *f, int indent);
void hdr_help(hdr_t **hdr, int size, int indent, int show_fields);

typedef enum {
    HDR_TMPL_SP_OC1,  /* Short prefix */
    HDR_TMPL_LP_OC1,  /* Long prefix */
    HDR_TMPL_IFH_OC1, /* Injection frame header */
    HDR_TMPL_EFH_OC1, /* Extraction frame header */
    HDR_TMPL_SP_JR2,  /* Short prefix */
    HDR_TMPL_LP_JR2,  /* Long prefix */
    HDR_TMPL_IFH_JR2, /* Internal frame header */
    HDR_TMPL_IFH_FA,  /* Internal frame header */
    HDR_TMPL_IFH_CRCL, /* Injection frame header */
    HDR_TMPL_EFH_CRCL, /* Extraction frame header */
    HDR_TMPL_IFH_MAS,  /* Internal frame header */
    HDR_TMPL_IFH_LA,  /* Internal frame header */
    HDR_TMPL_ETH,
    HDR_TMPL_CTAG,
    HDR_TMPL_STAG,
    HDR_TMPL_RTAG,
    HDR_TMPL_ARP,
    HDR_TMPL_IPV4,
    HDR_TMPL_IPV6,
    HDR_TMPL_ICMP,
    HDR_TMPL_IGMP,
    HDR_TMPL_IGMPV3_GROUP,
    HDR_TMPL_MLD,
    HDR_TMPL_MLDV2_GROUP,
    HDR_TMPL_UDP,
    HDR_TMPL_TCP,
    HDR_TMPL_PAYLOAD,
    HDR_TMPL_PADDING,
    HDR_TMPL_MRP_TST,
    HDR_TMPL_MRP_TOPO,
    HDR_TMPL_MRP_LNK,
    HDR_TMPL_MRP_PROP_NACK,
    HDR_TMPL_OAM_CCM,
    HDR_TMPL_OAM_LAPS,
    HDR_TMPL_OAM_LB,
    HDR_TMPL_OAM_LT,
    HDR_TMPL_OAM_RAPS,
    HDR_TMPL_TS_SYNC,
    HDR_TMPL_TS_FOLLOW_UP,
    HDR_TMPL_TS_REQUEST,
    HDR_TMPL_TS_RESPONSE,
    HDR_TMPL_TS_PEER_REQUEST,
    HDR_TMPL_TS_PEER_RESPONSE,
    HDR_TMPL_TS_PEER_RESPONSE_FOLLOW_UP,
    HDR_TMPL_TS_ANNOUNCE,
    HDR_TMPL_TS_TLV_ORG,
    HDR_TMPL_TS_TLV_PATH,
    HDR_TMPL_PNET_RTC,
    HDR_TMPL_OPC_UA,
    HDR_TMPL_PRP_RCT,
    HDR_TMPL_HSR_TAG,
    HDR_TMPL_COAP,
    HDR_TMPL_COAP_OPTIONS,
    HDR_TMPL_COAP_PARMS,
    HDR_TMPL_SV,
    HDR_TMPL_LLC,
    HDR_TMPL_STP,
    HDR_TMPL_STP_RST,
    HDR_TMPL_STP_TCN,

    HDR_TMPL_SIZE,
} hdr_tmpl_t;

extern hdr_t *hdr_tmpls[HDR_TMPL_SIZE];

typedef enum {
    CMD_TYPE_INVALID,
    CMD_TYPE_NAME,
#ifdef HAS_LIBPCAP
    CMD_TYPE_PCAP,
#endif
    CMD_TYPE_HEX,
    CMD_TYPE_RX,
    CMD_TYPE_TX,
} cmd_type_t;

struct cmd;
typedef struct cmd {
    struct cmd *next;
    cmd_type_t  type;
    char       *name;
    char       *arg0;
    frame_t    *frame;
    buf_t      *frame_buf;
    buf_t      *frame_mask_buf;
    int         done;
    int         rep_explicit; // user passed 'rep N' (rate-without-rep is 0)
    int         rx_ign;     // rx ignore: match silently, never fail
    size_t      frame_size_no_padding;
    uint32_t    repeat;

    uint32_t        rate_pps;   // 0 = unlimited
    uint64_t        rate_bps;   // 0 = not set; wire-rate bps before conversion
    int             rate_burst; // 0 = auto (10% of pps, clamped to [1,64])
    int64_t         tb_tokens;  // millipkts (1000 = one packet)
    int64_t         tb_max;     // max tokens (burst * 1000)
    int64_t         tb_rate;    // millipkts per second
    struct timespec tb_last;    // CLOCK_MONOTONIC last refill

    void   *txring_map;        // mmap'd PACKET_TX_RING base, NULL if unused
    size_t  txring_map_len;
    size_t  txring_frame_size; // bytes per slot
    size_t  txring_frame_nr;   // total slots (always power of 2)
    size_t  txring_mask;       // frame_nr - 1
    size_t  txring_head;       // producer index

    // Pre-built sendmmsg vector (allocated by rate_init when -m is set or
    // rate is in use). All entries point to the same frame_buf; caller
    // varies vlen at send time. NULL when unused.
    struct mmsghdr *mmsg;
    struct iovec   *miov;
} cmd_t;

typedef struct {
    int          fd;
    int          has_rx;
    int          has_tx;
    cmd_t       *cmd;
    int          rx_err_cnt;
    int          tx_err_cnt;
} cmd_socket_t;

int exec_cmds(int cnt, cmd_t *cmds);
int resolve_named_frames(int cnt, cmd_t *cmds);

void rate_init(cmd_t *c);
void rate_refill(cmd_t *c, struct timespec *now);
int  rate_can_send(cmd_t *c);
void rate_consume(cmd_t *c);
void rate_consume_n(cmd_t *c, int n);
int  rate_burst_available(cmd_t *c);
int64_t rate_ns_until_token(cmd_t *c);
uint32_t rate_bps_to_pps(uint64_t bps, size_t frame_len);
int rate_refill_cmds(int cnt, cmd_t *cmds, struct timespec *ts_pace);

int    txring_init(cmd_t *c, int fd);
int    txring_send(cmd_t *c, int fd, int budget);
size_t txring_unsent(const cmd_t *c);
void   txring_kick(int fd);
void   txring_close(cmd_t *c);

void print_hex_str(int fd, void *_d, int s);

int argc_frame(int argc, const char *argv[], frame_t *f);
int argc_cmd(int argc, const char *argv[], cmd_t *c);
void cmd_destruct(cmd_t *c);

void print_help();
int argc_cmds(int argc, const char *argv[]);
int main_(int argc, const char *argv[]);

struct capture;
typedef struct capture {
    struct capture    *next;
    buf_t             *tcpdump_cmd;
    buf_t             *exec_cmd;
    buf_t             *file;
    const char        *ifname;
    const char        *tstamp;
    int                snaplen;
    int                count;
    void              *pcap;
    pid_t              pid;
    int                running;
    int                err_fd;
    int                listening;
    int                err_tail_len;
    char               err_tail[16];
} capture_t;

int capture_cnt();
int capture_add(char *s);
int capture_all_start();
int capture_all_stop();
int capture_use_tcpdump();

#ifdef HAS_LIBPCAP
int capture_pcap_start(capture_t *head);
void capture_pcap_stop(capture_t *head);
#endif

#ifdef __cplusplus
}
#endif

#endif // EF_H
