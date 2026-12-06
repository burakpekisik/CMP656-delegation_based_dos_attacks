/* Read only task names and kernel CPU masks inside the caller's PID namespace. */
#define _POSIX_C_SOURCE 200809L
#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

static int64_t clock_ns(clockid_t clock_id) {
    struct timespec ts;
    if (clock_gettime(clock_id, &ts) != 0) { perror("clock_gettime"); exit(2); }
    return (int64_t)ts.tv_sec * 1000000000LL + ts.tv_nsec;
}

static int numeric(const char *s) {
    if (!*s) return 0;
    for (; *s; s++) if (!isdigit((unsigned char)*s)) return 0;
    return 1;
}

static void json_string(const char *s) {
    putchar('"');
    for (; *s; s++) {
        unsigned char c = (unsigned char)*s;
        if (c == '"' || c == '\\') printf("\\%c", c);
        else if (c < 32 || c >= 127) printf("\\u%04x", c);
        else putchar(c);
    }
    putchar('"');
}

static int status(const char *path, char *name, size_t nname, char *mask, size_t nmask) {
    FILE *f = fopen(path, "r");
    if (!f) return -1;
    char *line = NULL;
    size_t capacity = 0;
    int have_name = 0, have_mask = 0;
    while (getline(&line, &capacity, f) >= 0) {
        char *value = NULL;
        if (!strncmp(line, "Name:", 5)) value = line + 5;
        else if (!strncmp(line, "Cpus_allowed_list:", 18)) value = line + 18;
        if (!value) continue;
        while (*value == ' ' || *value == '\t') value++;
        value[strcspn(value, "\r\n")] = 0;
        if (line[0] == 'N') {
            if (strlen(value) >= nname) { errno = EOVERFLOW; break; }
            strcpy(name, value); have_name = 1;
        } else {
            if (strlen(value) >= nmask) { errno = EOVERFLOW; break; }
            strcpy(mask, value); have_mask = 1;
        }
    }
    int failed = ferror(f) || !have_name || !have_mask;
    free(line); fclose(f);
    if (failed) { if (!errno) errno = EINVAL; return -1; }
    return 0;
}

int main(void) {
    int64_t start_wall = clock_ns(CLOCK_REALTIME), start_mono = clock_ns(CLOCK_MONOTONIC);
    char own_name[128] = {0}, own_mask[4096] = {0};
    if (status("/proc/self/status", own_name, sizeof own_name, own_mask, sizeof own_mask)) {
        perror("self status"); return 2;
    }
    DIR *processes = opendir("/proc");
    if (!processes) { perror("/proc"); return 2; }
    printf("{\"schema_version\":1,\"helper_pid\":%ld,\"helper_cpus\":", (long)getpid());
    json_string(own_mask);
    printf(",\"start_wall_ns\":%lld,\"start_monotonic_ns\":%lld,\"tasks\":[",
           (long long)start_wall, (long long)start_mono);
    unsigned long count = 0, vanished = 0, errors = 0;
    struct dirent *process;
    while ((process = readdir(processes))) {
        if (!numeric(process->d_name) || strtol(process->d_name, NULL, 10) == getpid()) continue;
        char path[512];
        if (snprintf(path, sizeof path, "/proc/%s/task", process->d_name) >= (int)sizeof path) { errors++; continue; }
        DIR *tasks = opendir(path);
        if (!tasks) { if (errno == ENOENT || errno == ESRCH) vanished++; else errors++; continue; }
        struct dirent *task;
        while ((task = readdir(tasks))) {
            if (!numeric(task->d_name)) continue;
            if (snprintf(path, sizeof path, "/proc/%s/task/%s/status", process->d_name, task->d_name) >= (int)sizeof path) { errors++; continue; }
            char name[128] = {0}, mask[4096] = {0};
            errno = 0;
            if (status(path, name, sizeof name, mask, sizeof mask)) {
                if (errno == ENOENT || errno == ESRCH) vanished++; else errors++;
                continue;
            }
            if (count++) putchar(',');
            printf("{\"pid\":%ld,\"tid\":%ld,\"name\":", strtol(process->d_name, NULL, 10), strtol(task->d_name, NULL, 10));
            json_string(name); printf(",\"allowed\":"); json_string(mask); putchar('}');
        }
        closedir(tasks);
    }
    closedir(processes);
    printf("],\"vanished_tasks\":%lu,\"read_errors\":%lu,\"end_wall_ns\":%lld,\"end_monotonic_ns\":%lld,\"helper_cpu_ns\":%lld}\n",
           vanished, errors, (long long)clock_ns(CLOCK_REALTIME), (long long)clock_ns(CLOCK_MONOTONIC),
           (long long)clock_ns(CLOCK_PROCESS_CPUTIME_ID));
    return errors || ferror(stdout) ? 2 : 0;
}
