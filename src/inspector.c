#include "inspector.h"
#include <errno.h>
#include <limits.h>
#include <stdlib.h>
#include <string.h>

#define MAX_STATUS_LINE 4096U
#define MAX_STATUS_LINES 4096U
#define MAX_UID_FIELDS 4U

typedef enum {
    LINE_OK = 0,
    LINE_EOF = 1,
    LINE_ERROR = -1
} LineStatus;

bool parse_number(const char *text, unsigned long long *number) {
    if (text == NULL || number == NULL || *text == '\0') {
        return false;
    }
    for (const unsigned char *p = (const unsigned char *)text; *p != '\0'; p++) {
        if (*p < '0' || *p > '9') {
            return false;
        }
    }
    errno = 0;
    char *end = NULL;
    unsigned long long value = strtoull(text, &end, 10);
    if (errno != 0 || end == text || *end != '\0') {
        return false;
    }
    *number = value;
    return true;
}

static bool is_field_space(unsigned char ch) {
    return ch == ' ' || ch == '\t' || ch == '\r';
}

static void copy_text(char *dest, size_t size, const char *source) {
    if (size == 0 || dest == NULL) {
        return;
    }
    if (source == NULL) {
        dest[0] = '\0';
        return;
    }
    while (*source == ' ' || *source == '\t') {
        source++;
    }
    size_t len = strcspn(source, "\r\n");
    if (len >= size) {
        len = size - 1;
    }
    if (len > 0) {
        memcpy(dest, source, len);
    }
    dest[len] = '\0';
}

static LineStatus read_status_line(FILE *stream, char *buf, size_t size) {
    if (size == 0) {
        return LINE_ERROR;
    }
    size_t len = 0;
    while (true) {
        int ch = fgetc(stream);
        if (ch == EOF) {
            if (ferror(stream)) {
                return LINE_ERROR;
            }
            if (len == 0) {
                return LINE_EOF;
            }
            buf[len] = '\0';
            return LINE_OK;
        }
        if (ch == '\0') {
            return LINE_ERROR; /* Reject embedded NUL bytes in status records. */
        }
        if (ch == '\n') {
            buf[len] = '\0';
            return LINE_OK;
        }
        if (len + 1 >= size) {
            /* Drain oversized line to keep stream state bounded, then fail. */
            while ((ch = fgetc(stream)) != '\n' && ch != EOF) {
            }
            return LINE_ERROR;
        }
        buf[len++] = (char)ch;
    }
}

/* Returns 1 on token read, 0 at end of line, -1 if token exceeds out_size - 1. */
static int next_token(const char **cursor, char *out, size_t out_size) {
    if (cursor == NULL || *cursor == NULL || out == NULL || out_size == 0) {
        return -1;
    }
    const char *p = *cursor;
    while (*p != '\0' && is_field_space((unsigned char)*p)) {
        p++;
    }
    if (*p == '\0') {
        *cursor = p;
        return 0;
    }
    size_t len = 0;
    while (p[len] != '\0' && !is_field_space((unsigned char)p[len])) {
        if (len + 1 >= out_size) {
            return -1;
        }
        out[len] = p[len];
        len++;
    }
    out[len] = '\0';
    *cursor = p + len;
    return 1;
}

static bool parse_uid_line(const char *cursor, unsigned long *uid_out) {
    char token[32];
    size_t count = 0;
    int status;
    unsigned long real_uid = 0;

    while ((status = next_token(&cursor, token, sizeof token)) == 1) {
        unsigned long long value = 0;
        if (count >= MAX_UID_FIELDS || !parse_number(token, &value) || value > ULONG_MAX) {
            return false;
        }
        if (count == 0) {
            real_uid = (unsigned long)value;
        }
        count++;
    }
    if (status < 0 || count == 0) {
        return false;
    }
    *uid_out = real_uid;
    return true;
}

static bool parse_vmrss_line(const char *cursor, unsigned long long *rss_out) {
    char digits[32];
    char unit[8];
    char extra[8];
    unsigned long long value = 0;

    if (next_token(&cursor, digits, sizeof digits) != 1 ||
        next_token(&cursor, unit, sizeof unit) != 1 ||
        next_token(&cursor, extra, sizeof extra) != 0 ||
        strcmp(unit, "kB") != 0 ||
        !parse_number(digits, &value)) {
        return false;
    }
    *rss_out = value;
    return true;
}

bool read_status(FILE *stream, unsigned long pid, Process *result) {
    if (stream == NULL || result == NULL) {
        return false;
    }

    char line[MAX_STATUS_LINE];
    bool has_name = false;
    bool has_state = false;
    bool has_uid = false;
    Process process = {.pid = pid};
    size_t line_count = 0;
    LineStatus line_status;

    while ((line_status = read_status_line(stream, line, sizeof line)) == LINE_OK) {
        if (++line_count > MAX_STATUS_LINES) {
            return false;
        }
        if (strncmp(line, "Name:", 5) == 0) {
            if (has_name) {
                return false;
            }
            copy_text(process.name, sizeof process.name, line + 5);
            if (process.name[0] == '\0') {
                return false;
            }
            has_name = true;
        } else if (strncmp(line, "State:", 6) == 0) {
            if (has_state) {
                return false;
            }
            copy_text(process.state, sizeof process.state, line + 6);
            if (process.state[0] == '\0') {
                return false;
            }
            has_state = true;
        } else if (strncmp(line, "Uid:", 4) == 0) {
            if (has_uid || !parse_uid_line(line + 4, &process.uid)) {
                return false;
            }
            has_uid = true;
        } else if (strncmp(line, "VmRSS:", 6) == 0) {
            if (process.has_rss || !parse_vmrss_line(line + 6, &process.rss_kib)) {
                return false;
            }
            process.has_rss = true;
        }
    }

    if (line_status == LINE_ERROR || !has_name || !has_state || !has_uid) {
        return false;
    }
    *result = process;
    return true;
}

int compare_pid(const void *a, const void *b) {
    const Process *left = (const Process *)a;
    const Process *right = (const Process *)b;
    return (left->pid > right->pid) - (left->pid < right->pid);
}

int compare_rss(const void *a, const void *b) {
    const Process *left = (const Process *)a;
    const Process *right = (const Process *)b;
    if (left->has_rss != right->has_rss) {
        return left->has_rss ? -1 : 1;
    }
    if (left->rss_kib != right->rss_kib) {
        return left->rss_kib > right->rss_kib ? -1 : 1;
    }
    return compare_pid(a, b);
}

int compare_name(const void *a, const void *b) {
    const Process *left = (const Process *)a;
    const Process *right = (const Process *)b;
    int result = strcmp(left->name, right->name);
    return result != 0 ? result : compare_pid(a, b);
}

void json_string(FILE *stream, const char *text) {
    if (stream == NULL || text == NULL) {
        return;
    }
    if (fputc('"', stream) == EOF) {
        return;
    }
    /* ASCII-only JSON: non-ASCII bytes are escaped individually for valid output. */
    for (const unsigned char *p = (const unsigned char *)text; *p != '\0'; p++) {
        if (*p == '"' || *p == '\\') {
            if (fputc('\\', stream) == EOF || fputc((int)*p, stream) == EOF) {
                return;
            }
        } else if (*p < 0x20 || *p >= 0x7f) {
            if (fprintf(stream, "\\u%04x", (unsigned int)*p) < 0) {
                return;
            }
        } else {
            if (fputc((int)*p, stream) == EOF) {
                return;
            }
        }
    }
    (void)fputc('"', stream);
}
