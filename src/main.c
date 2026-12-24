#define _POSIX_C_SOURCE 200809L

#include "inspector.h"
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <signal.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#define MAX_PROCESSES 100000UL
#define INITIAL_CAPACITY 128U

typedef struct {
    const char *proc_root;
    const char *name_filter;
    int (*comparator)(const void *, const void *);
    size_t limit;
    unsigned long uid_filter;
    bool filter_uid;
    bool json;
    bool show_help;
} Config;

static void usage(FILE *stream) {
    fputs("Linux Process Inspector\n"
          "Usage: process-inspector [--sort rss|pid|name] [--limit 25] "
          "[--name TEXT] [--uid UID] [--json] [--proc-root /proc]\n"
          "Read-only /proc snapshot; no command lines, signals, or environment variables.\n",
          stream);
}

static bool configure_signals(void) {
    struct sigaction sa;
    memset(&sa, 0, sizeof sa);
    sa.sa_handler = SIG_IGN;
    sigemptyset(&sa.sa_mask);
    /* Handle broken stdout pipes via EPIPE/ferror instead of abrupt termination. */
    return sigaction(SIGPIPE, &sa, NULL) == 0;
}

static void terminal_text(const char *source, char *dest, size_t size) {
    if (size == 0) {
        return;
    }
    if (source == NULL) {
        dest[0] = '\0';
        return;
    }
    size_t i;
    for (i = 0; i + 1 < size && source[i] != '\0'; i++) {
        unsigned char ch = (unsigned char)source[i];
        dest[i] = (ch >= 32 && ch < 127) ? (char)ch : '?';
    }
    dest[i] = '\0';
}

static bool parse_args(int argc, char **argv, Config *cfg) {
    const char *sort = "rss";
    *cfg = (Config){
        .proc_root = "/proc",
        .name_filter = NULL,
        .comparator = compare_rss,
        .limit = 25,
        .uid_filter = 0,
        .filter_uid = false,
        .json = false,
        .show_help = false,
    };

    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--help") == 0 || strcmp(argv[i], "-h") == 0) {
            cfg->show_help = true;
            return true;
        }
        if (strcmp(argv[i], "--json") == 0) {
            cfg->json = true;
            continue;
        }
        const char *option = argv[i];
        if (strcmp(option, "--sort") != 0 &&
            strcmp(option, "--limit") != 0 &&
            strcmp(option, "--name") != 0 &&
            strcmp(option, "--uid") != 0 &&
            strcmp(option, "--proc-root") != 0) {
            fprintf(stderr, "Unknown option: %s\n", option);
            return false;
        }
        if (++i >= argc) {
            fprintf(stderr, "Missing value for %s\n", option);
            return false;
        }
        if (strcmp(option, "--sort") == 0) {
            sort = argv[i];
        } else if (strcmp(option, "--name") == 0) {
            cfg->name_filter = argv[i];
        } else if (strcmp(option, "--proc-root") == 0) {
            if (argv[i][0] == '\0') {
                fputs("Proc root must not be empty\n", stderr);
                return false;
            }
            cfg->proc_root = argv[i];
        } else if (strcmp(option, "--limit") == 0) {
            unsigned long long limit = 0;
            if (!parse_number(argv[i], &limit) || limit < 1 || limit > 10000) {
                fputs("Limit must be 1–10000\n", stderr);
                return false;
            }
            cfg->limit = (size_t)limit;
        } else {
            unsigned long long uid_val = 0;
            if (!parse_number(argv[i], &uid_val) || uid_val > ULONG_MAX) {
                fputs("Invalid UID\n", stderr);
                return false;
            }
            cfg->uid_filter = (unsigned long)uid_val;
            cfg->filter_uid = true;
        }
    }

    if (strcmp(sort, "rss") == 0) {
        cfg->comparator = compare_rss;
    } else if (strcmp(sort, "pid") == 0) {
        cfg->comparator = compare_pid;
    } else if (strcmp(sort, "name") == 0) {
        cfg->comparator = compare_name;
    } else {
        fputs("Sort must be rss, pid, or name\n", stderr);
        return false;
    }
    return true;
}

static bool scan_processes(const Config *cfg, Process **items_out, size_t *count_out,
                           size_t *skipped_out, bool *capped_out) {
    int root_fd = open(cfg->proc_root, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (root_fd < 0) {
        perror("Cannot open proc root");
        return false;
    }
    DIR *directory = fdopendir(root_fd);
    if (directory == NULL) {
        perror("Cannot enumerate proc root");
        close(root_fd);
        return false;
    }
    int dir_fd = dirfd(directory);
    if (dir_fd < 0) {
        perror("Cannot inspect proc directory descriptor");
        closedir(directory);
        return false;
    }

    size_t count = 0;
    size_t capacity = INITIAL_CAPACITY;
    size_t skipped = 0;
    size_t inspected = 0;
    bool capped = false;
    bool enumeration_failed = false;

    Process *items = calloc(capacity, sizeof *items);
    if (items == NULL) {
        closedir(directory);
        fputs("Allocation failed\n", stderr);
        return false;
    }

    while (true) {
        errno = 0;
        struct dirent *entry = readdir(directory);
        if (entry == NULL) {
            enumeration_failed = (errno != 0);
            break;
        }
        unsigned long long pid = 0;
        if (!parse_number(entry->d_name, &pid) || pid == 0 || pid > ULONG_MAX) {
            continue;
        }
        if (inspected >= MAX_PROCESSES) {
            capped = true;
            break;
        }
        inspected++;

        int process_fd = openat(dir_fd, entry->d_name, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
        if (process_fd < 0) {
            skipped++;
            continue;
        }
        /* O_NONBLOCK prevents blocking if an untrusted entry was swapped with a FIFO before fstat. */
        int status_fd = openat(process_fd, "status", O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK);
        close(process_fd);
        if (status_fd < 0) {
            skipped++;
            continue;
        }

        struct stat metadata;
        if (fstat(status_fd, &metadata) != 0 || !S_ISREG(metadata.st_mode)) {
            close(status_fd);
            skipped++;
            continue;
        }

        FILE *stream = fdopen(status_fd, "r");
        if (stream == NULL) {
            close(status_fd);
            skipped++;
            continue;
        }

        Process process;
        bool valid = read_status(stream, (unsigned long)pid, &process);
        fclose(stream);
        if (!valid) {
            skipped++;
            continue;
        }

        if (cfg->name_filter != NULL && strstr(process.name, cfg->name_filter) == NULL) {
            continue;
        }
        if (cfg->filter_uid && process.uid != cfg->uid_filter) {
            continue;
        }

        if (count == capacity) {
            if (capacity > SIZE_MAX / 2 / sizeof *items) {
                free(items);
                closedir(directory);
                fputs("Process capacity overflow\n", stderr);
                return false;
            }
            size_t next = capacity * 2;
            Process *grown = realloc(items, next * sizeof *items);
            if (grown == NULL) {
                free(items);
                closedir(directory);
                fputs("Allocation failed\n", stderr);
                return false;
            }
            items = grown;
            capacity = next;
        }
        items[count++] = process;
    }

    closedir(directory);
    if (enumeration_failed) {
        free(items);
        fputs("Proc directory enumeration failed\n", stderr);
        return false;
    }

    *items_out = items;
    *count_out = count;
    *skipped_out = skipped;
    *capped_out = capped;
    return true;
}

static void print_json(const Process *items, size_t count, size_t shown,
                       size_t skipped, bool capped) {
    printf("{\"schema_version\":1,\"matched\":%zu,\"shown\":%zu,\"skipped\":%zu,"
           "\"scan_capped\":%s,\"name_encoding\":\"proc bytes escaped as Latin-1 code points\","
           "\"processes\":[",
           count, shown, skipped, capped ? "true" : "false");
    for (size_t i = 0; i < shown && !ferror(stdout); i++) {
        const Process *item = &items[i];
        if (i > 0) {
            fputc(',', stdout);
        }
        printf("{\"pid\":%lu,\"uid\":%lu,\"name\":", item->pid, item->uid);
        json_string(stdout, item->name);
        fputs(",\"state\":", stdout);
        json_string(stdout, item->state);
        if (item->has_rss) {
            printf(",\"rss_kib\":%llu}", item->rss_kib);
        } else {
            fputs(",\"rss_kib\":null}", stdout);
        }
    }
    fputs("]}\n", stdout);
}

static void print_table(const Process *items, size_t count, size_t shown,
                        size_t skipped, bool capped) {
    puts("LINUX PROCESS INSPECTOR");
    printf("%7s %7s %12s %-26s %s\n", "PID", "UID", "RSS KiB", "NAME", "STATE");
    for (size_t i = 0; i < shown && !ferror(stdout); i++) {
        char name[INSPECTOR_MAX_NAME];
        char state[INSPECTOR_MAX_STATE];
        char rss[32];
        const Process *item = &items[i];
        terminal_text(item->name, name, sizeof name);
        terminal_text(item->state, state, sizeof state);
        if (item->has_rss) {
            int written = snprintf(rss, sizeof rss, "%llu", item->rss_kib);
            if (written < 0 || (size_t)written >= sizeof rss) {
                (void)snprintf(rss, sizeof rss, "?");
            }
        } else {
            (void)snprintf(rss, sizeof rss, "-");
        }
        printf("%7lu %7lu %12s %-26.26s %s\n", item->pid, item->uid, rss, name, state);
    }
    printf("\n%zu shown / %zu matched | %zu skipped | scan capped: %s\n",
           shown, count, skipped, capped ? "yes" : "no");
    puts("One read-only sample. RSS is resident memory, not CPU usage or unique physical memory.");
}

int main(int argc, char **argv) {
    if (!configure_signals()) {
        perror("Cannot configure SIGPIPE handler");
        return 2;
    }

    Config cfg;
    if (!parse_args(argc, argv, &cfg)) {
        return 2;
    }
    if (cfg.show_help) {
        usage(stdout);
        if (fflush(stdout) == EOF || ferror(stdout)) {
            return 2;
        }
        return 0;
    }

    Process *items = NULL;
    size_t count = 0;
    size_t skipped = 0;
    bool capped = false;
    if (!scan_processes(&cfg, &items, &count, &skipped, &capped)) {
        return 2;
    }

    if (count > 1) {
        qsort(items, count, sizeof *items, cfg.comparator);
    }
    size_t shown = count < cfg.limit ? count : cfg.limit;
    if (cfg.json) {
        print_json(items, count, shown, skipped, capped);
    } else {
        print_table(items, count, shown, skipped, capped);
    }
    free(items);

    if (fflush(stdout) == EOF || ferror(stdout)) {
        return 2;
    }
    return (skipped > 0 || capped) ? 1 : 0;
}
