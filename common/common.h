#ifndef COMMON_H
#define COMMON_H

#include <ctype.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <fcntl.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <unistd.h>
#include "mta_rand.h"

int is_printable(const char *str, int len);
void generate_password(char *buff, int len);
long long current_time_millis(void);
int next_client_id(void);
void start_logger(const char *path);
void close_logger(void);
void log_client_msg(const char *log_level, int client_id, const char *format, ...);
void log_server_msg(const char *log_level, const char *format, ...);
void log_msg(const char *format, ...);

#endif
