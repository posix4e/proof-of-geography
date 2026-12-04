#include "efi.h"
#include "rt.h"

typedef struct {
    char data[3072];
    size_t len;
} ProbeBuf;

static void pb_ch(ProbeBuf *b, char c) {
    if (b->len + 1 < sizeof(b->data)) b->data[b->len++] = c;
}

static void pb_str(ProbeBuf *b, const char *s) {
    while (*s && b->len + 1 < sizeof(b->data)) b->data[b->len++] = *s++;
}

static void pb_hex(ProbeBuf *b, uint64_t v, int digits) {
    static const char hd[] = "0123456789abcdef";
    for (int i = (digits - 1) * 4; i >= 0; i -= 4) {
        pb_ch(b, hd[(v >> i) & 0xf]);
    }
}

static void pb_u64(ProbeBuf *b, uint64_t v) {
    char tmp[24];
    int n = 0;
    if (v == 0) { pb_ch(b, '0'); return; }
    while (v > 0 && n < 24) {
        tmp[n++] = (char)('0' + (v % 10));
        v /= 10;
    }
    while (n > 0) pb_ch(b, tmp[--n]);
}

static void pb_bytes_hex(ProbeBuf *b, const uint8_t *p, size_t n) {
    for (size_t i = 0; i < n; i++) pb_hex(b, p[i], 2);
}

static void pb_reg_chars(ProbeBuf *b, uint32_t r) {
    for (int i = 0; i < 4; i++) {
        uint8_t c = (uint8_t)((r >> (i * 8)) & 0xff);
        pb_ch(b, (c >= 0x20 && c < 0x7f) ? (char)c : '.');
    }
}

static void cpuid_q(uint32_t leaf, uint32_t sub, uint32_t *a, uint32_t *b, uint32_t *c, uint32_t *d) {
    uint32_t eax = leaf, ebx = 0, ecx = sub, edx = 0;
    __asm__ volatile ("cpuid" : "+a"(eax), "=b"(ebx), "+c"(ecx), "=d"(edx));
    *a = eax; *b = ebx; *c = ecx; *d = edx;
}

/* Tcg2Protocol is now defined in cluck/boot/efi/efi.h */

static void probe_nv_read_public(ProbeBuf *b, Tcg2Protocol *tcg2, uint32_t nv_index) {
    uint8_t cmd[14] = {
        0x80, 0x01,
        0x00, 0x00, 0x00, 0x0e,
        0x00, 0x00, 0x01, 0x69,
        (uint8_t)(nv_index >> 24),
        (uint8_t)(nv_index >> 16),
        (uint8_t)(nv_index >> 8),
        (uint8_t)(nv_index)
    };
    uint8_t rsp[256];
    memset(rsp, 0, sizeof(rsp));
    Status st = tcg2->submit_command(tcg2, sizeof(cmd), cmd, sizeof(rsp), rsp);
    pb_str(b, "  tpm2.nv_read_public(0x");
    pb_hex(b, nv_index, 8);
    pb_str(b, "): efi_st=0x");
    pb_hex(b, st, 16);
    if (st == 0) {
        uint32_t rlen = ((uint32_t)rsp[2] << 24) | ((uint32_t)rsp[3] << 16) |
                        ((uint32_t)rsp[4] << 8) | rsp[5];
        uint32_t rcode = ((uint32_t)rsp[6] << 24) | ((uint32_t)rsp[7] << 16) |
                         ((uint32_t)rsp[8] << 8) | rsp[9];
        pb_str(b, " len=");
        pb_u64(b, rlen);
        pb_str(b, " rc=0x");
        pb_hex(b, rcode, 8);
        size_t show = rlen < 32 ? (size_t)rlen : 32;
        pb_str(b, " bytes=");
        pb_bytes_hex(b, rsp, show);
        if (rcode == 0 && rlen >= 22) {
            /* TPM2B_NV_PUBLIC starts after 10-byte header: size[2] + nvIndex[4] + nameAlg[2] + attributes[4] + authPolicySize[2] + ... */
            uint16_t auth_sz = (uint16_t)(((uint16_t)rsp[22] << 8) | rsp[23]);
            if (24u + auth_sz + 2u <= sizeof(rsp) && 24u + auth_sz + 2u <= rlen) {
                uint16_t data_sz = (uint16_t)(((uint16_t)rsp[24 + auth_sz] << 8) | rsp[25 + auth_sz]);
                pb_str(b, " dataSize=");
                pb_u64(b, data_sz);
            }
        }
    }
    pb_ch(b, '\n');
}

lean_obj_res pog_azure_probe_hw(void) {
    ProbeBuf buf;
    buf.len = 0;

    uint32_t a = 0, b = 0, c = 0, d = 0;
    cpuid_q(0, 0, &a, &b, &c, &d);
    uint32_t max_basic = a;
    pb_str(&buf, "cpuid.0: max=0x"); pb_hex(&buf, max_basic, 8);
    pb_str(&buf, " vendor=\"");
    pb_reg_chars(&buf, b); pb_reg_chars(&buf, d); pb_reg_chars(&buf, c);
    pb_str(&buf, "\"\n");

    cpuid_q(1, 0, &a, &b, &c, &d);
    uint32_t hv_present = (c >> 31) & 1;
    pb_str(&buf, "cpuid.1: hv_bit="); pb_u64(&buf, hv_present);
    pb_str(&buf, " ecx=0x"); pb_hex(&buf, c, 8); pb_ch(&buf, '\n');

    if (hv_present) {
        cpuid_q(0x40000000u, 0, &a, &b, &c, &d);
        uint32_t max_hv = a;
        pb_str(&buf, "cpuid.40000000: max=0x"); pb_hex(&buf, max_hv, 8);
        pb_str(&buf, " hv=\"");
        pb_reg_chars(&buf, b); pb_reg_chars(&buf, c); pb_reg_chars(&buf, d);
        pb_str(&buf, "\"\n");
        if (max_hv >= 0x40000003u) {
            cpuid_q(0x40000003u, 0, &a, &b, &c, &d);
            pb_str(&buf, "cpuid.40000003: eax=0x"); pb_hex(&buf, a, 8);
            pb_str(&buf, " ebx=0x"); pb_hex(&buf, b, 8);
            pb_str(&buf, " ecx=0x"); pb_hex(&buf, c, 8);
            pb_str(&buf, " edx=0x"); pb_hex(&buf, d, 8);
            pb_ch(&buf, '\n');
        }
        if (max_hv >= 0x4000000cu) {
            cpuid_q(0x4000000cu, 0, &a, &b, &c, &d);
            pb_str(&buf, "cpuid.4000000c(hv_iso): eax=0x"); pb_hex(&buf, a, 8);
            pb_str(&buf, " ebx=0x"); pb_hex(&buf, b, 8);
            pb_str(&buf, " ecx=0x"); pb_hex(&buf, c, 8);
            pb_str(&buf, " edx=0x"); pb_hex(&buf, d, 8);
            pb_ch(&buf, '\n');
        }
    }

    if (max_basic >= 0x21u) {
        cpuid_q(0x21u, 0, &a, &b, &c, &d);
        pb_str(&buf, "cpuid.21(tdx): eax=0x"); pb_hex(&buf, a, 8);
        pb_str(&buf, " sig=\"");
        pb_reg_chars(&buf, b); pb_reg_chars(&buf, d); pb_reg_chars(&buf, c);
        pb_str(&buf, "\"\n");
    }

    cpuid_q(0x80000000u, 0, &a, &b, &c, &d);
    uint32_t max_ext = a;
    pb_str(&buf, "cpuid.80000000: max=0x"); pb_hex(&buf, max_ext, 8); pb_ch(&buf, '\n');
    if (max_ext >= 0x8000001fu) {
        cpuid_q(0x8000001fu, 0, &a, &b, &c, &d);
        pb_str(&buf, "cpuid.8000001f(sev): eax=0x"); pb_hex(&buf, a, 8);
        pb_str(&buf, " ebx=0x"); pb_hex(&buf, b, 8);
        pb_str(&buf, " ecx=0x"); pb_hex(&buf, c, 8);
        pb_str(&buf, " edx=0x"); pb_hex(&buf, d, 8);
        pb_ch(&buf, '\n');
    }

    if (efi_system_table && efi_system_table->boot) {
        BootServices *bs = efi_system_table->boot;
        static const Guid snp_guid = {0xa19832b9u, 0xac25, 0x11d3, {0x9a,0x2d,0,0x90,0x27,0x3f,0xc1,0x4d}};
        static const Guid cc_guid = {0x96751a3du, 0x72f4, 0x41a6, {0xa7,0x5a,0xda,0x1a,0x29,0xdf,0x3b,0x76}};
        static const Guid tcg2_guid = {0x607f766cu, 0x7455, 0x42be, {0x93,0x0b,0xe4,0xd7,0x6d,0xb2,0x72,0x0f}};

        Handle *snp_h = NULL;
        size_t snp_cnt = 0;
        Status snp_st = bs->handles(2, &snp_guid, NULL, &snp_cnt, &snp_h);
        pb_str(&buf, "efi.snp_handles: st=0x"); pb_hex(&buf, snp_st, 16);
        pb_str(&buf, " count="); pb_u64(&buf, snp_cnt); pb_ch(&buf, '\n');
        if (snp_h) bs->free_pool(snp_h);

        void *cc_proto = NULL;
        Status cc_st = bs->locate_protocol(&cc_guid, NULL, &cc_proto);
        pb_str(&buf, "efi.cc_protocol: st=0x"); pb_hex(&buf, cc_st, 16); pb_ch(&buf, '\n');

        Tcg2Protocol *tcg2 = NULL;
        Status tcg_st = bs->locate_protocol(&tcg2_guid, NULL, (void **)&tcg2);
        pb_str(&buf, "efi.tcg2_protocol: st=0x"); pb_hex(&buf, tcg_st, 16); pb_ch(&buf, '\n');
        if (tcg_st == 0 && tcg2) {
            uint8_t cap[64];
            memset(cap, 0, sizeof(cap));
            cap[0] = 25; /* packed EFI_TCG2_BOOT_SERVICE_CAPABILITY size */
            Status cst = tcg2->get_capability(tcg2, cap);
            if (cst != 0) {
                memset(cap, 0, sizeof(cap));
                cap[0] = 28;
                cst = tcg2->get_capability(tcg2, cap);
            }
            pb_str(&buf, "  tcg2.get_capability: st=0x"); pb_hex(&buf, cst, 16);
            if (cst == 0) {
                pb_str(&buf, " cap0="); pb_bytes_hex(&buf, cap, 28);
            }
            pb_ch(&buf, '\n');
            probe_nv_read_public(&buf, tcg2, 0x01400001u);
            probe_nv_read_public(&buf, tcg2, 0x01400002u);
        }
    } else {
        pb_str(&buf, "efi_system_table missing\n");
    }

    buf.data[buf.len] = 0;
    return lean_io_result_mk_ok(lean_mk_string(buf.data));
}
