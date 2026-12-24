/* The one OS-library primitive Blood's std lacks: the C++ runtime's Itanium demangler. */
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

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
