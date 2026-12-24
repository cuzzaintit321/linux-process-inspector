#ifdef NDEBUG
#undef NDEBUG
#endif

#include "inspector.h"
#include <assert.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static bool parse_bytes(const char *data, size_t len, unsigned long pid, Process *process) {
    FILE *stream = tmpfile();
    assert(stream != NULL);
    if (len > 0) {
        size_t written = fwrite(data, 1, len, stream);
        assert(written == len);
    }
    rewind(stream);
    bool result = read_status(stream, pid, process);
    int closed = fclose(stream);
    assert(closed == 0);
    return result;
}

static bool parse(const char *text, Process *process) {
    return parse_bytes(text, strlen(text), 42, process);
}

static void test_parse_number(void) {
    unsigned long long number = 999;
    assert(parse_number("0", &number) && number == 0);
    assert(parse_number("123", &number) && number == 123);
    assert(parse_number("18446744073709551615", &number) && number == ULLONG_MAX);

    assert(!parse_number(NULL, &number));
    assert(!parse_number("123", NULL));
    assert(!parse_number("", &number));
    assert(!parse_number("-1", &number));
    assert(!parse_number("+1", &number));
    assert(!parse_number(" 1", &number));
    assert(!parse_number("1 ", &number));
    assert(!parse_number("12x", &number));
    assert(!parse_number("0x10", &number));
    assert(!parse_number("18446744073709551616", &number));
    assert(!parse_number("184467440737095516160", &number));
}

static void test_read_status_valid(void) {
    Process process;

    assert(parse("Name:\tdemo worker\nState:\tS (sleeping)\nUid:\t1000\t1000\t1000\t1000\nVmRSS:\t   2048 kB\n", &process));
    assert(process.pid == 42 && process.uid == 1000 && process.rss_kib == 2048 && process.has_rss);
    assert(strcmp(process.name, "demo worker") == 0);
    assert(strcmp(process.state, "S (sleeping)") == 0);

    /* Kernel thread without VmRSS and without trailing newline. */
    assert(parse("Name:\tkthread\nState:\tI (idle)\nUid:\t0\t0\t0\t0", &process));
    assert(process.uid == 0 && !process.has_rss);

    /* Zero RSS and CRLF endings. */
    assert(parse("Name:\tzero-rss\r\nState:\tS\r\nUid:\t0\r\nVmRSS:\t0 kB\r\n", &process));
    assert(process.has_rss && process.rss_kib == 0);
    assert(strcmp(process.name, "zero-rss") == 0);
    assert(strcmp(process.state, "S") == 0);

    /* Long Name and State safely truncate to buffer bounds without overflow. */
    char long_status[1024];
    char long_name[320];
    char long_state[120];
    memset(long_name, 'A', sizeof long_name - 1);
    long_name[sizeof long_name - 1] = '\0';
    memset(long_state, 'B', sizeof long_state - 1);
    long_state[sizeof long_state - 1] = '\0';
    int n = snprintf(long_status, sizeof long_status,
                     "Name:\t%s\nState:\t%s\nUid:\t100\n", long_name, long_state);
    assert(n > 0 && (size_t)n < sizeof long_status);
    assert(parse(long_status, &process));
    assert(strlen(process.name) == INSPECTOR_MAX_NAME - 1);
    assert(strlen(process.state) == INSPECTOR_MAX_STATE - 1);
}

static void test_read_status_rejections(void) {
    Process process;

    assert(!read_status(NULL, 1, &process));
    FILE *empty = tmpfile();
    assert(empty != NULL);
    assert(!read_status(empty, 1, NULL));
    assert(!read_status(empty, 1, &process));
    int closed = fclose(empty);
    assert(closed == 0);

    /* Missing required fields or whitespace-only fields. */
    assert(!parse("Name:\tincomplete\nState:\tR\n", &process));
    assert(!parse("State:\tR\nUid:\t0\n", &process));
    assert(!parse("Name:\tx\nUid:\t0\n", &process));
    assert(!parse("Name:\t   \nState:\tR\nUid:\t0\n", &process));
    assert(!parse("Name:\tx\nState:\t\t\nUid:\t0\n", &process));

    /* Malformed Uid and VmRSS values, including >31-char token truncation trap. */
    assert(!parse("Name:\tdemo\nState:\tS\nUid:\t-1\n", &process));
    assert(!parse("Name:\tdemo\nState:\tS\nUid:\t1000\tbad\n", &process));
    assert(!parse("Name:\tdemo\nState:\tS\nUid:\t1\t2\t3\t4\t5\n", &process));
    assert(!parse("Name:\tdemo\nState:\tS\nUid:\t00000000000000000000000000000001000\n", &process));
    assert(!parse("Name:\tdemo\nState:\tS\nUid:\t0\nVmRSS:\t12 MB\n", &process));
    assert(!parse("Name:\tdemo\nState:\tS\nUid:\t0\nVmRSS:\t12\n", &process));
    assert(!parse("Name:\tdemo\nState:\tS\nUid:\t0\nVmRSS:\t12 kB extra\n", &process));
    assert(!parse("Name:\tdemo\nState:\tS\nUid:\t0\nVmRSS:\t-12 kB\n", &process));
    assert(!parse("Name:\tdemo\nState:\tS\nUid:\t0\nVmRSS:\t000000000000000000000000000000012 kB\n", &process));

    /* Duplicate keys rejected. */
    assert(!parse("Name:\ta\nName:\tb\nState:\tS\nUid:\t0\n", &process));
    assert(!parse("Name:\ta\nState:\tS\nState:\tR\nUid:\t0\n", &process));
    assert(!parse("Name:\ta\nState:\tS\nUid:\t1000\nUid:\t0\n", &process));
    assert(!parse("Name:\ta\nState:\tS\nUid:\t0\nVmRSS:\t10 kB\nVmRSS:\t20 kB\n", &process));

    /* Embedded NUL bytes rejected even at EOF without newline. */
    const char nul_mid[] = "Name:\ta\0b\nState:\tS\nUid:\t0\n";
    assert(!parse_bytes(nul_mid, sizeof nul_mid - 1, 42, &process));
    const char nul_eof[] = "Name:\ta\nState:\tS\nUid:\t0\0x";
    assert(!parse_bytes(nul_eof, sizeof nul_eof - 1, 42, &process));

    /* Oversized line (>= 4096 bytes) rejected. */
    char huge[5000];
    memset(huge, 'X', sizeof huge);
    memcpy(huge, "Name:\t", 6);
    memcpy(huge + 4600, "\nState:\tS\nUid:\t0\n", 16);
    assert(!parse_bytes(huge, 4616, 42, &process));

    /* Excessive line count (> 4096 lines) rejected. */
    FILE *many = tmpfile();
    assert(many != NULL);
    fputs("Name:\tdemo\nState:\tS\nUid:\t0\n", many);
    for (int i = 0; i < 4200; i++) {
        fputs("Extra:\t1\n", many);
    }
    rewind(many);
    assert(!read_status(many, 42, &process));
    int closed_many = fclose(many);
    assert(closed_many == 0);
}

static void test_sorting(void) {
    Process items[4] = {
        {.pid = 10, .rss_kib = 50, .has_rss = true, .name = "beta"},
        {.pid = 2, .rss_kib = 50, .has_rss = true, .name = "alpha"},
        {.pid = 5, .has_rss = false, .name = "alpha"},
        {.pid = 1, .has_rss = false, .name = "\x80high"},
    };
    qsort(items, 4, sizeof *items, compare_rss);
    assert(items[0].pid == 2 && items[1].pid == 10 && items[2].pid == 1 && items[3].pid == 5);

    qsort(items, 4, sizeof *items, compare_pid);
    assert(items[0].pid == 1 && items[1].pid == 2 && items[2].pid == 5 && items[3].pid == 10);

    qsort(items, 4, sizeof *items, compare_name);
    assert(items[0].pid == 2 && items[1].pid == 5 && items[2].pid == 10 && items[3].pid == 1);
}

static void test_json_string(void) {
    FILE *stream = tmpfile();
    assert(stream != NULL);
    json_string(stream, "a\"b\\c\n\033\x7f\x80\xff");
    rewind(stream);
    char output[256] = {0};
    char *got = fgets(output, sizeof output, stream);
    assert(got != NULL);
    int closed_stream = fclose(stream);
    assert(closed_stream == 0);
    assert(strcmp(output, "\"a\\\"b\\\\c\\u000a\\u001b\\u007f\\u0080\\u00ff\"") == 0);

    /* Safe no-ops on NULL arguments. */
    json_string(NULL, "abc");
    FILE *empty = tmpfile();
    assert(empty != NULL);
    json_string(empty, NULL);
    int closed_empty = fclose(empty);
    assert(closed_empty == 0);
}

int main(void) {
    test_parse_number();
    test_read_status_valid();
    test_read_status_rejections();
    test_sorting();
    test_json_string();
    puts("PASS: numeric validation, status parsing, hardening guards, sorting, and JSON escaping");
    return 0;
}
