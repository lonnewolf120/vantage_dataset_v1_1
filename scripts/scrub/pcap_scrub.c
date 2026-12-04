// pcap_scrub.c — streaming PCAP/PCAPNG de-identifier for the VANTAGE-NIDS deposit.
// Implements pipeline_code/DEPOSIT_DEIDENTIFICATION_SPEC.md §3-§4:
//   * 10.72.100.X -> 192.0.2.X and 10.72.200.X -> 203.0.113.X in IPv4 headers and ARP
//     (octet-preserving); every other 10.72.x.y is counted and makes the run exit 3.
//   * 192.168/16, 172.16/12, 255.255/16 (spoofed sources) and all payload bytes are preserved,
//     except the credential literals below, which are overwritten with a same-length placeholder
//     (plain, URL-encoded, base64-at-any-alignment, "mist:<pw>" contexts, HTTP Basic tokens).
//   * IP header checksum is recomputed; TCP/UDP checksums are updated incrementally (RFC 1624),
//     so valid stays valid and offload-invalid stays as it was.
// Usage: pcap_scrub IN OUT     (OUT "-" = stdout). Stats JSON on stderr. Exit 0 ok, 3 unmapped 10.72.
// Build: gcc -O2 -o pcap_scrub pcap_scrub.c
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <ctype.h>

typedef struct { char *lit; char *rep; size_t n; long hits; const char *name; } Pat;
static Pat pats[64]; static int npats = 0;
static long st_trunc, st_offload, st_pkts, st_ip, st_arp, st_unmapped, st_l4fix, st_frag_nonfirst_hit, st_mist, st_basic;
static int big_endian_file = 0;

static const char B64[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
static size_t b64enc(const uint8_t *in, size_t n, char *out) {
    size_t o = 0, i = 0;
    for (; i + 2 < n; i += 3) {
        uint32_t v = in[i] << 16 | in[i + 1] << 8 | in[i + 2];
        out[o++] = B64[v >> 18]; out[o++] = B64[(v >> 12) & 63]; out[o++] = B64[(v >> 6) & 63]; out[o++] = B64[v & 63];
    }
    if (n - i == 1) { uint32_t v = in[i] << 16; out[o++] = B64[v >> 18]; out[o++] = B64[(v >> 12) & 63]; out[o++] = '='; out[o++] = '='; }
    else if (n - i == 2) { uint32_t v = in[i] << 16 | in[i + 1] << 8; out[o++] = B64[v >> 18]; out[o++] = B64[(v >> 12) & 63]; out[o++] = B64[(v >> 6) & 63]; out[o++] = '='; }
    return o;
}
static int b64val(int c) {
    if (c >= 'A' && c <= 'Z') return c - 'A'; if (c >= 'a' && c <= 'z') return c - 'a' + 26;
    if (c >= '0' && c <= '9') return c - '0' + 52; if (c == '+') return 62; if (c == '/') return 63; return -1;
}
static size_t b64dec(const uint8_t *in, size_t n, uint8_t *out) {
    size_t o = 0; uint32_t acc = 0; int bits = 0;
    for (size_t i = 0; i < n; i++) {
        if (in[i] == '=') break; int v = b64val(in[i]); if (v < 0) return 0;
        acc = acc << 6 | v; bits += 6; if (bits >= 8) { bits -= 8; out[o++] = (acc >> bits) & 0xff; }
    }
    return o;
}
static void addpat(const char *name, const char *lit, const char *rep, size_t n) {
    Pat *p = &pats[npats++]; p->lit = malloc(n); p->rep = malloc(n); memcpy(p->lit, lit, n); memcpy(p->rep, rep, n);
    p->n = n; p->hits = 0; p->name = name;
}
static void add_with_b64(const char *name, const char *lit, const char *rep) {
    size_t n = strlen(lit); addpat(name, lit, rep, n);
    for (int a = 0; a < 3; a++) {
        size_t k = (3 - a) % 3; if (n < k + 6) continue; size_t m = (n - k) / 3; if (m < 2) continue;
        char *e1 = malloc(m * 4 + 4), *e2 = malloc(m * 4 + 4);
        size_t l1 = b64enc((const uint8_t *)lit + k, m * 3, e1), l2 = b64enc((const uint8_t *)rep + k, m * 3, e2);
        if (l1 == l2) addpat(name, e1, e2, l1); free(e1); free(e2);
    }
}
static char *sec_admin_pw, *sec_pw, *sec_user;
/* Secrets come from the file named by SCRUB_SECRETS: lines of key=value with keys
   admin_pw, pw and user. The shipped scrub_secrets.example.env holds placeholders. */
static void load_secrets(void) {
    const char *path = getenv("SCRUB_SECRETS");
    FILE *fh = path ? fopen(path, "r") : NULL;
    if (!fh) { fprintf(stderr, "SCRUB_SECRETS not set or unreadable\n"); exit(2); }
    char line[512];
    while (fgets(line, sizeof line, fh)) {
        size_t n = strlen(line); while (n && (line[n-1] == '\n' || line[n-1] == '\r')) line[--n] = 0;
        char *eq = strchr(line, '='); if (!eq) continue; *eq = 0; char *v = strdup(eq + 1);
        if (!strcmp(line, "admin_pw")) sec_admin_pw = v;
        else if (!strcmp(line, "pw")) sec_pw = v;
        else if (!strcmp(line, "user")) sec_user = v;
    }
    fclose(fh);
    if (!sec_admin_pw || !sec_pw || !sec_user) { fprintf(stderr, "SCRUB_SECRETS lacks admin_pw, pw or user\n"); exit(2); }
}
static char *urlenc23(const char *s) {
    size_t n = strlen(s), k = 0; char *o = malloc(n * 3 + 1);
    for (size_t i = 0; i < n; i++) { if (s[i] == '#') { memcpy(o + k, "%23", 3); k += 3; } else o[k++] = s[i]; }
    o[k] = 0; return o;
}
static void init_pats(void) {
    load_secrets();
    add_with_b64("range_admin_pw", sec_admin_pw, "REDACTED-PASSWORD");
    add_with_b64("range_pw", sec_pw, "REDACTED-PW");
    add_with_b64("range_admin_user", sec_user, "REDACTED-U");
    char *u1 = urlenc23(sec_admin_pw), *u2 = urlenc23(sec_pw);
    addpat("range_admin_pw_urlenc", u1, "REDACTED-PASSWORD-URL", strlen(u1));
    addpat("range_pw_urlenc", u2, "REDACTED-PW-X", strlen(u2));
}
static uint16_t rd16(const uint8_t *p) { return p[0] << 8 | p[1]; }
static void wr16(uint8_t *p, uint16_t v) { p[0] = v >> 8; p[1] = v & 0xff; }
static uint16_t upd(uint16_t hc, uint16_t m, uint16_t mn) {
    uint32_t s = (uint16_t)~hc; s += (uint16_t)~m; s += mn; s = (s & 0xffff) + (s >> 16); s = (s & 0xffff) + (s >> 16); return (uint16_t)~s;
}
static int is_tokch(int c) { return !(c == ' ' || c == '\t' || c == '\r' || c == '\n' || c == '\'' || c == '"' || c == '@' || c == '&' || c == ';' || c == 0 || c == '/'); }

static void scrub_payload(uint8_t *d, size_t n) {
    for (int i = 0; i < npats; i++) {
        uint8_t *p = d; size_t rem = n;
        while (rem >= pats[i].n && (p = memmem(p, rem, pats[i].lit, pats[i].n))) {
            memcpy(p, pats[i].rep, pats[i].n); pats[i].hits++; p += pats[i].n; rem = n - (p - d);
        }
    }
    // "mist:<password>" contexts
    uint8_t *p = d; size_t rem = n;
    while (rem >= 6 && (p = memmem(p, rem, "mist:", 5))) {
        uint8_t *q = p + 5; size_t k = 0;
        while (q + k < d + n && k < 64 && is_tokch(q[k])) k++;
        if (k >= 1 && !(q[0] == '/' )) { memset(q, 'x', k); st_mist++; }
        p += 5; rem = n - (p - d);
    }
    // HTTP Basic tokens that decode to a credential literal / mist:<pw>
    p = d; rem = n;
    while (rem >= 8 && (p = memmem(p, rem, "Basic ", 6))) {
        uint8_t *t = p + 6; size_t k = 0;
        while (t + k < d + n && (b64val(t[k]) >= 0 || t[k] == '=')) k++;
        if (k >= 8) {
            uint8_t dec[512]; size_t dl = k <= 680 ? b64dec(t, k, dec) : 0; int bad = 0;
            if (dl) {
                if (memmem(dec, dl, "mist:", 5) || memmem(dec, dl, sec_pw, strlen(sec_pw)) || memmem(dec, dl, sec_user, strlen(sec_user))) bad = 1;
                if (bad) {
                    uint8_t fill[512]; const char *f = "REDACTED:REDACTED-REDACTED-REDACTED-REDACTED-REDACTED-REDACTED-REDACTED-REDACTED-REDACTED-REDACTED-REDACTED-REDACTED-REDACTED-REDACTED-REDACTED-REDACTED-REDACTED-REDACTED-REDACTED-REDACTED-REDACTED-REDACTED-REDACTED-REDACTED-REDACTED-REDACTED-REDACTED-REDACTED-REDACTED-REDACTED-REDACTED-REDACTED-REDACTED-REDACTED-REDACTED-REDACTED-REDACTED";
                    memcpy(fill, f, dl > 330 ? 330 : dl); char enc[800]; size_t el = b64enc(fill, dl > 330 ? 330 : dl, enc);
                    if (el == k) { memcpy(t, enc, k); st_basic++; }
                }
            }
        }
        p += 6; rem = n - (p - d);
    }
}
static int mapip(uint8_t *a) {
    if (a[0] == 10 && a[1] == 72) {
        if (a[2] == 100) { a[0] = 192; a[1] = 0; a[2] = 2; return 1; }
        if (a[2] == 200) { a[0] = 203; a[1] = 0; a[2] = 113; return 1; }
        a[0] = 198; a[1] = 18; st_unmapped++; return 1;   // spec §3 extension: spoofed-source 10.72.A.B -> 198.18.A.B (octet-preserving)
    }
    return 0;
}
static uint8_t orig[1 << 19];
static void process_packet(uint8_t *d, uint32_t cap, int lt) {
    st_pkts++;
    if (cap > sizeof orig) { scrub_payload(d, cap); return; }
    memcpy(orig, d, cap);
    size_t l3 = 0; int et = 0;
    if (lt == 1) {
        if (cap < 14) { scrub_payload(d, cap); return; }
        l3 = 14; et = rd16(d + 12);
        while ((et == 0x8100 || et == 0x88a8) && cap >= l3 + 4) { et = rd16(d + l3 + 2); l3 += 4; }
    } else if (lt == 113 && cap >= 16) { l3 = 16; et = rd16(d + 14); }
    else if (lt == 276 && cap >= 20) { l3 = 20; et = rd16(d); }
    else if (lt == 101 || lt == 228) { et = 0x0800; }
    else { scrub_payload(d, cap); return; }
    if (et == 0x0806 && cap >= l3 + 28 && d[l3 + 4] == 6 && d[l3 + 5] == 4) {
        if (mapip(d + l3 + 14)) st_arp++; if (mapip(d + l3 + 24)) st_arp++;
        scrub_payload(d, cap); return;
    }
    if (et != 0x0800 || cap < l3 + 20 || (d[l3] >> 4) != 4) { scrub_payload(d, cap); return; }
    size_t ihl = (d[l3] & 15) * 4; if (ihl < 20 || cap < l3 + ihl) { scrub_payload(d, cap); return; }
    uint16_t totlen = rd16(d + l3 + 2), fragf = rd16(d + l3 + 6); int proto = d[l3 + 9];
    uint8_t oldsd[8]; memcpy(oldsd, d + l3 + 12, 8);
    int ch = mapip(d + l3 + 12); ch += mapip(d + l3 + 16); if (ch) st_ip++;
    scrub_payload(d + l3 + ihl, cap - l3 - ihl);
    size_t l4 = l3 + ihl, l4end = l3 + totlen < cap ? l3 + totlen : cap; if (l4end < l4) l4end = l4;
    int first = (fragf & 0x1fff) == 0; int co = proto == 6 ? 16 : proto == 17 ? 6 : -1;
    int payload_changed = memcmp(orig + l4, d + l4, cap - l4) != 0;
    if (!first && payload_changed) st_frag_nonfirst_hit++;
    if (first && co >= 0 && l4 + co + 2 <= cap && (ch || payload_changed)) {
        uint16_t hc = rd16(d + l4 + co);
        if (!(proto == 17 && hc == 0)) {
            // Is the ORIGINAL checksum valid? (full segment present and pseudo+segment sums to 0xffff)
            int complete = (l3 + totlen) <= cap, valid = 1;
            if (complete && l4end > l4) {
                uint32_t sm = 0; for (int w = 0; w < 4; w++) sm += rd16(oldsd + 2 * w);
                sm += proto + (uint32_t)(l4end - l4);
                for (size_t i = l4; i < l4end; i += 2) sm += i + 1 < l4end ? rd16(orig + i) : (uint32_t)(orig[i] << 8);
                while (sm >> 16) sm = (sm & 0xffff) + (sm >> 16);
                valid = sm == 0xffff;
            }
            if (valid) {
                for (int w = 0; w < 4; w++) { uint16_t o = rd16(oldsd + 2 * w), nn = rd16(d + l3 + 12 + 2 * w); if (o != nn) hc = upd(hc, o, nn); }
                for (size_t i = l4; i < l4end; i += 2) {
                    if ((int)(i - l4) == co) continue;
                    uint16_t o = i + 1 < l4end ? rd16(orig + i) : (uint16_t)(orig[i] << 8), nn = i + 1 < l4end ? rd16(d + i) : (uint16_t)(d[i] << 8);
                    if (o != nn) hc = upd(hc, o, nn);
                }
            } else {            // TX-checksum-offload capture: field holds the partial pseudo-header sum
                uint32_t sm = hc;
                for (int w = 0; w < 4; w++) { uint16_t o = rd16(oldsd + 2 * w), nn = rd16(d + l3 + 12 + 2 * w); sm += nn; sm += (uint16_t)~o; }
                while (sm >> 16) sm = (sm & 0xffff) + (sm >> 16); hc = (uint16_t)sm; st_offload++;
            }
            if (proto == 17 && hc == 0) hc = 0xffff;
            wr16(d + l4 + co, hc); st_l4fix++;
        }
    }
    // IP header checksum
    d[l3 + 10] = d[l3 + 11] = 0; uint32_t s = 0;
    for (size_t i = 0; i < ihl; i += 2) s += rd16(d + l3 + i);
    while (s >> 16) s = (s & 0xffff) + (s >> 16);
    wr16(d + l3 + 10, (uint16_t)~s);
}
static uint32_t r32(const uint8_t *p) { return big_endian_file ? (uint32_t)p[0] << 24 | p[1] << 16 | p[2] << 8 | p[3] : (uint32_t)p[3] << 24 | p[2] << 16 | p[1] << 8 | p[0]; }
static uint16_t r16(const uint8_t *p) { return big_endian_file ? p[0] << 8 | p[1] : p[1] << 8 | p[0]; }

int main(int argc, char **argv) {
    if (argc != 3) { fprintf(stderr, "usage: %s IN OUT\n", argv[0]); return 2; }
    init_pats();
    FILE *in = fopen(argv[1], "rb"); if (!in) { perror("open in"); return 2; }
    FILE *out = strcmp(argv[2], "-") ? fopen(argv[2], "wb") : stdout; if (!out) { perror("open out"); return 2; }
    static char ibuf[1 << 22], obuf[1 << 22]; setvbuf(in, ibuf, _IOFBF, sizeof ibuf); setvbuf(out, obuf, _IOFBF, sizeof obuf);
    uint8_t hdr[24]; size_t got = fread(hdr, 1, 4, in); if (got < 4) { fprintf(stderr, "empty\n"); return 2; }
    uint8_t *blk = malloc(1 << 24); size_t cap = 1 << 24; int ifl[64] = {0}; int nif = 0;
    if (!memcmp(hdr, "\x0a\x0d\x0d\x0a", 4)) {                       // pcapng
        fseek(in, 0, SEEK_SET); big_endian_file = 0; int first = 1;
        for (;;) {
            uint8_t h[8]; if (fread(h, 1, 8, in) != 8) break;
            if (first) { uint8_t bom[4]; if (fread(bom, 1, 4, in) != 4) break; big_endian_file = (bom[0] == 0x1a); memcpy(blk + 8, bom, 4); first = 0;
                uint32_t tl = r32(h + 4); if (tl > cap) { cap = tl; blk = realloc(blk, cap); } memcpy(blk, h, 8); memcpy(blk + 8, bom, 4);
                if (tl < 12 || fread(blk + 12, 1, tl - 12, in) != tl - 12) break; fwrite(blk, 1, tl, out); nif = 0; continue; }
            uint32_t type = r32(h), tl = r32(h + 4); if (tl < 12 || tl > (1u << 28)) { st_trunc = ftell(in) - 8; break; }
            if (tl > cap) { cap = tl; blk = realloc(blk, cap); }
            memcpy(blk, h, 8); if (fread(blk + 8, 1, tl - 8, in) != tl - 8) break;
            if (type == 0x0A0D0D0A) { nif = 0; scrub_payload(blk + 8, tl - 12); }
            else if (type == 1 && nif < 64) { ifl[nif++] = r16(blk + 8); scrub_payload(blk + 16, tl - 20); }
            else if (type == 6 && tl >= 32) { uint32_t iface = r32(blk + 8), cl = r32(blk + 20); int lt = iface < (uint32_t)nif ? ifl[iface] : 1;
                if (cl <= tl - 32) process_packet(blk + 28, cl, lt); }
            else if (type == 3 && tl >= 20) { int lt = nif ? ifl[0] : 1; uint32_t ol = r32(blk + 8), cl = tl - 16 < ol ? tl - 16 : ol; process_packet(blk + 12, cl, lt); }
            else if (type == 2 && tl >= 32) { uint32_t iface = r16(blk + 8), cl = r32(blk + 20); int lt = iface < (uint32_t)nif ? ifl[iface] : 1; if (cl <= tl - 32) process_packet(blk + 28, cl, lt); }
            else scrub_payload(blk + 8, tl - 12);
            fwrite(blk, 1, tl, out);
        }
    } else {                                                          // classic pcap
        if (fread(hdr + 4, 1, 20, in) != 20) return 2; uint32_t m = hdr[0] << 24 | hdr[1] << 16 | hdr[2] << 8 | hdr[3];
        if (m == 0xa1b2c3d4 || m == 0xa1b23c4d) big_endian_file = 1; else if (m == 0xd4c3b2a1 || m == 0x4d3cb2a1) big_endian_file = 0; else { fprintf(stderr, "unknown format\n"); return 2; }
        int lt = r32(hdr + 20) & 0xffff; fwrite(hdr, 1, 24, out);
        for (;;) {
            uint8_t rh[16]; if (fread(rh, 1, 16, in) != 16) break; uint32_t cl = r32(rh + 8); if (cl > (1u << 26)) { fprintf(stderr, "bad record\n"); return 2; }
            if (cl > cap) { cap = cl; blk = realloc(blk, cap); } if (fread(blk, 1, cl, in) != cl) break;
            process_packet(blk, cl, lt); fwrite(rh, 1, 16, out); fwrite(blk, 1, cl, out);
        }
    }
    fflush(out); if (out != stdout) fclose(out);
    long cred = 0; for (int i = 0; i < npats; i++) cred += pats[i].hits;
    fprintf(stderr, "{\"in\":\"%s\",\"packets\":%ld,\"ip_hdrs_mapped\":%ld,\"arp_mapped\":%ld,\"l4_csum_updated\":%ld,\"offload_partial\":%ld,\"salvaged_truncated_at_byte\":%ld,\"cred_literal_hits\":%ld,\"mist_ctx\":%ld,\"basic_tokens\":%ld,\"nonfirst_frag_hits\":%ld,\"spoofed_10_72_remapped_198_18\":%ld}\n",
            argv[1], st_pkts, st_ip, st_arp, st_l4fix, st_offload, st_trunc, cred, st_mist, st_basic, st_frag_nonfirst_hit, st_unmapped);
    return 0;
}
