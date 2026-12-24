#ifndef INSPECTOR_H
#define INSPECTOR_H

#include <stdbool.h>
#include <stddef.h>
#include <stdio.h>

#define INSPECTOR_MAX_NAME 256
#define INSPECTOR_MAX_STATE 80

typedef struct {
    unsigned long pid;
    unsigned long uid;
    unsigned long long rss_kib;
    bool has_rss;
    char name[INSPECTOR_MAX_NAME];
    char state[INSPECTOR_MAX_STATE];
} Process;

bool parse_number(const char *text, unsigned long long *number);
bool read_status(FILE *stream, unsigned long pid, Process *result);
int compare_rss(const void *a, const void *b);
int compare_pid(const void *a, const void *b);
int compare_name(const void *a, const void *b);
void json_string(FILE *stream, const char *text);

#endif
