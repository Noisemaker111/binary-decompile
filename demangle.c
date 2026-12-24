/* The one OS-library primitive Blood's std lacks: Itanium C++ symbol demangling.
   On Unix this calls libstdc++'s __cxa_demangle; on Windows (where MSVC's CRT lacks it) a small
   recursive-descent parser handles common Itanium C++ names so ELF inspection works there too. */
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#ifndef _WIN32
extern char *__cxa_demangle(const char *name, char *buf, size_t *len, int *status);

/* Writes the demangled form of `name` into `out` and returns its length; a result longer than
   `cap` is not written (call again with a larger buffer). Returns -1 when `name` is not a valid
   mangled name. */
int64_t bd_itanium_demangle(const uint8_t *name, size_t n, uint8_t *out, size_t cap) {
    char *copy = malloc(n + 1);
    if (!copy) abort();
    memcpy(copy, name, n);
    copy[n] = 0;
    int status = 0;
    char *text = __cxa_demangle(copy, NULL, NULL, &status);
    free(copy);
    if (status == -1) abort();
    if (status != 0 || !text) return -1;
    size_t len = strlen(text);
    if (len <= cap) memcpy(out, text, len);
    free(text);
    return (int64_t)len;
}
#else
typedef struct {
    const uint8_t *s;
    size_t len, at;
    char *buf;
    size_t out_len, out_cap;
    int depth;
} it_ctx;

static int it_push(it_ctx *c, const char *p, size_t n) {
    if (c->out_len + n + 1 > c->out_cap) {
        size_t next = c->out_cap ? c->out_cap * 2 : 256;
        while (next < c->out_len + n + 1) next *= 2;
        char *nb = realloc(c->buf, next);
        if (!nb) return -1;
        c->buf = nb;
        c->out_cap = next;
    }
    memcpy(c->buf + c->out_len, p, n);
    c->out_len += n;
    c->buf[c->out_len] = 0;
    return 0;
}

static int it_puts(it_ctx *c, const char *s) { return it_push(c, s, strlen(s)); }

static int it_source_name(it_ctx *c) {
    if (c->at >= c->len || c->s[c->at] < '1' || c->s[c->at] > '9') return -1;
    size_t n = 0;
    while (c->at < c->len && c->s[c->at] >= '0' && c->s[c->at] <= '9') {
        n = n * 10 + (size_t)(c->s[c->at++] - '0');
        if (n > c->len - c->at) return -1;
    }
    if (it_push(c, (const char *)(c->s + c->at), n) != 0) return -1;
    c->at += n;
    return 0;
}

static int it_type(it_ctx *c);

static int it_nested_name(it_ctx *c, int *is_const) {
    if (c->at >= c->len || c->s[c->at] != 'N') return -1;
    c->at++;
    while (c->at < c->len && (c->s[c->at] == 'r' || c->s[c->at] == 'V' || c->s[c->at] == 'K')) {
        if (c->s[c->at] == 'K' && is_const) *is_const = 1;
        c->at++;
    }
    int first = 1;
    size_t last_start = c->out_len, last_end = c->out_len;
    while (c->at < c->len && c->s[c->at] != 'E') {
        if (c->s[c->at] == 'I') {
            c->at++;
            if (it_puts(c, "<") != 0) return -1;
            int tf = 1;
            while (c->at < c->len && c->s[c->at] != 'E') {
                if (!tf && it_puts(c, ", ") != 0) return -1;
                if (it_type(c) != 0) return -1;
                tf = 0;
            }
            if (c->at >= c->len || c->s[c->at++] != 'E') return -1;
            if (it_puts(c, ">") != 0) return -1;
            continue;
        }
        if (!first && it_puts(c, "::") != 0) return -1;
        first = 0;
        if (c->s[c->at] >= '1' && c->s[c->at] <= '9') {
            last_start = c->out_len;
            if (it_source_name(c) != 0) return -1;
            last_end = c->out_len;
        } else if (c->at + 1 < c->len && (c->s[c->at] == 'C' || c->s[c->at] == 'D') &&
                   (c->s[c->at + 1] >= '0' && c->s[c->at + 1] <= '3')) {
            int dtor = c->s[c->at] == 'D';
            c->at += 2;
            if (dtor && it_puts(c, "~") != 0) return -1;
            if (last_end <= last_start) return -1;
            size_t ln = last_end - last_start;
            char *tmp = malloc(ln);
            if (!tmp) return -1;
            memcpy(tmp, c->buf + last_start, ln);
            int rc = it_push(c, tmp, ln);
            free(tmp);
            if (rc != 0) return -1;
        } else {
            return -1;
        }
    }
    if (c->at >= c->len || c->s[c->at++] != 'E' || first) return -1;
    return 0;
}

static int it_type(it_ctx *c) {
    if (c->depth > 32 || c->at >= c->len) return -1;
    c->depth++;
    int rc = 0;
    uint8_t ch = c->s[c->at];
    if (ch == 'P' || ch == 'R' || ch == 'O') {
        c->at++;
        rc = it_type(c);
        if (rc == 0) rc = it_puts(c, ch == 'P' ? "*" : ch == 'R' ? "&" : "&&");
    } else if (ch == 'K') {
        c->at++;
        rc = it_type(c);
        if (rc == 0) rc = it_puts(c, " const");
    } else if (ch == 'V') {
        c->at++;
        rc = it_type(c);
        if (rc == 0) rc = it_puts(c, " volatile");
    } else if (ch == 'N') {
        rc = it_nested_name(c, NULL);
    } else if (ch >= '1' && ch <= '9') {
        rc = it_source_name(c);
    } else {
        c->at++;
        const char *b = NULL;
        switch (ch) {
        case 'v': b = "void"; break;
        case 'w': b = "wchar_t"; break;
        case 'b': b = "bool"; break;
        case 'c': b = "char"; break;
        case 'a': b = "signed char"; break;
        case 'h': b = "unsigned char"; break;
        case 's': b = "short"; break;
        case 't': b = "unsigned short"; break;
        case 'i': b = "int"; break;
        case 'j': b = "unsigned int"; break;
        case 'l': b = "long"; break;
        case 'm': b = "unsigned long"; break;
        case 'x': b = "long long"; break;
        case 'y': b = "unsigned long long"; break;
        case 'f': b = "float"; break;
        case 'd': b = "double"; break;
        case 'e': b = "long double"; break;
        case 'z': b = "..."; break;
        default: rc = -1; break;
        }
        if (b) rc = it_puts(c, b);
    }
    c->depth--;
    return rc;
}

int64_t bd_itanium_demangle(const uint8_t *name, size_t n, uint8_t *out, size_t cap) {
    if (n < 3 || name[0] != '_' || name[1] != 'Z') return -1;
    it_ctx c = {name, n, 2, NULL, 0, 0, 0};
    int is_const = 0;
    int rc = 0;
    if (c.s[c.at] == 'N') {
        rc = it_nested_name(&c, &is_const);
    } else if (c.s[c.at] >= '1' && c.s[c.at] <= '9') {
        rc = it_source_name(&c);
    } else {
        rc = -1;
    }
    if (rc == 0 && c.at < c.len) {
        if (it_puts(&c, "(") != 0) rc = -1;
        if (rc == 0 && !(c.at + 1 == c.len && c.s[c.at] == 'v')) {
            int first = 1;
            while (rc == 0 && c.at < c.len) {
                if (!first && it_puts(&c, ", ") != 0) { rc = -1; break; }
                rc = it_type(&c);
                first = 0;
            }
        } else if (rc == 0) {
            c.at++;
        }
        if (rc == 0 && it_puts(&c, ")") != 0) rc = -1;
        if (rc == 0 && is_const && it_puts(&c, " const") != 0) rc = -1;
    }
    if (rc != 0 || c.at != c.len || !c.buf) {
        free(c.buf);
        return -1;
    }
    size_t len = c.out_len;
    if (len <= cap) memcpy(out, c.buf, len);
    free(c.buf);
    return (int64_t)len;
}
#endif
