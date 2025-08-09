#include "common.h"

static FILE *log_fp = NULL;

int is_printable(const char *str, int len) {
    const unsigned char *p = (const unsigned char *)str;
    const unsigned char *end = p + len;
    while (p < end) {
        if (!isprint(*p)) {
            return 0;
        }
        p++;
    }
    return 1;
}

void generate_password(char *buff, int len) {
    for (int i = 0; i < len; ++i) {
        char c;
        while (1) {
            c = MTA_get_rand_char();
            if (isprint((unsigned char)c)) break;
        }
        buff[i] = c;
    }
}

long long current_time_millis() {
    struct timeval tv;
    gettimeofday(&tv, NULL);
    long long millis = (long long)tv.tv_sec * 1000LL;
    millis += tv.tv_usec / 1000;
    return millis;
}


int next_client_id(void) {
    const char *file_path = "/mnt/mta/id_file";
    int file_desc = open(file_path, O_RDWR | O_CREAT, 0666);
    if (file_desc < 0) {
        perror("open id_file");
        exit(EXIT_FAILURE);
    }
    if (flock(file_desc, LOCK_EX) < 0) {
        perror("flock");
        close(file_desc);
        exit(EXIT_FAILURE);
    }
    struct stat file_info;
    if (fstat(file_desc, &file_info) < 0) {
        perror("fstat");
        flock(file_desc, LOCK_UN);
        close(file_desc);
        exit(EXIT_FAILURE);
    }
    if (file_info.st_size == 0) {
        if (dprintf(file_desc, "0\n") < 0) {
            perror("init id_file");
            flock(file_desc, LOCK_UN);
            close(file_desc);
            exit(EXIT_FAILURE);
        }
        fsync(file_desc);
    }

    lseek(file_desc, 0, SEEK_SET);
    char read_buf[32] = {0};
    ssize_t bytes_read = read(file_desc, read_buf, sizeof(read_buf) - 1);
    if (bytes_read < 0) {
        perror("read id_file");
        flock(file_desc, LOCK_UN);
        close(file_desc);
        exit(EXIT_FAILURE);
    }
    int current_id = atoi(read_buf);

    int updated_id = current_id + 1;
    lseek(file_desc, 0, SEEK_SET);
    if (dprintf(file_desc, "%d\n", updated_id) < 0) {
        perror("update id_file");
        flock(file_desc, LOCK_UN);
        close(file_desc);
        exit(EXIT_FAILURE);
    }
    ftruncate(file_desc, strlen(read_buf));

    flock(file_desc, LOCK_UN);
    close(file_desc);

    return updated_id;
}


void start_logger(const char *path) {
    log_fp = fopen(path, "a");
    if (!log_fp) {
        perror("fopen log file");
        exit(EXIT_FAILURE);
    }
}

void close_logger(void) {
    if (log_fp) {
        fclose(log_fp);
        log_fp = NULL;
    }
}


void log_client_msg(const char *log_level, int client_id, const char *format, ...) {
    va_list args;
    va_start(args, format);
    long long timestamp_ms = current_time_millis();
    fprintf(log_fp, "\n%lld [CLIENT #%d] [%s]", timestamp_ms, client_id, log_level);
    vfprintf(log_fp, format, args);
    fflush(log_fp);
    va_end(args);
}

void log_server_msg(const char *log_level, const char *format, ...) {
    va_list args;
    va_start(args, format);
    long long timestamp_ms = current_time_millis();
    fprintf(log_fp, "%lld [SERVER] [%s]", timestamp_ms, log_level);
    vfprintf(log_fp, format, args);
    fprintf(log_fp, "\n");
    fflush(log_fp);
    va_end(args);
}

void log_msg(const char *format, ...) {
    va_list args;
    va_start(args, format);
    vfprintf(log_fp, format, args);
    fprintf(log_fp, "\n");
    fflush(log_fp);
    va_end(args);
}
