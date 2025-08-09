#include <stdio.h>
#include <stdarg.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <time.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <sys/select.h>
#include <unistd.h>
#include <syslog.h>
#include "common.h"
#include "mta_crypt.h"
#include "mta_rand.h"


#define PIPE_DIR "/mnt/mta"
#define CONFIG_FILE PIPE_DIR "/mtacrypt.conf"
#define ENCRYPTER_PIPE PIPE_DIR "/server_pipe"
#define LOG_FILE_PATH "/var/log/mtacrypt.log"
#define MAX_CLIENTS 16
#define BUF_LEN 512
#define MAX_PATH_LEN 256

int main() {
    start_logger(LOG_FILE_PATH);

    if (MTA_crypt_init() != MTA_CRYPT_RET_OK) {
        log_server_msg("ERROR", "MTA_crypt_init failed");
        exit(EXIT_FAILURE);
    }

    FILE *config_fp = fopen(CONFIG_FILE, "r");
    if (!config_fp) {
        log_server_msg("ERROR", "fopen %s failed: %s", CONFIG_FILE, strerror(errno));
        exit(EXIT_FAILURE);
    }
    log_msg("Reading %s...", CONFIG_FILE);

    int pass_len = 0;
    char config_line[BUF_LEN];
    while (fgets(config_line, sizeof(config_line), config_fp)) {
        if (sscanf(config_line, "PASSWORD_LENGTH=%d", &pass_len) == 1)
            break;
    }
    fclose(config_fp);

    if (pass_len <= 0) {
        log_server_msg("ERROR", "Invalid PASSWORD_LENGTH in %s", CONFIG_FILE);
        exit(EXIT_FAILURE);
    }
    log_msg("Password length set to %d", pass_len);

    char *plain_pass  = malloc(pass_len + 1);
    char *enc_pass = malloc(pass_len * 4 + 1);
    if (!plain_pass || !enc_pass) {
        log_server_msg("ERROR", "malloc failed");
        exit(EXIT_FAILURE);
    }

    char decrypter_pipes[MAX_CLIENTS][MAX_PATH_LEN];
    int has_decrypted = 0;
    int secret_len = pass_len / 8;
    int decrypter_count = 0;

    unsigned char *secret_key = malloc(secret_len + 1);
    if (!secret_key) {
        log_server_msg("ERROR", "malloc key failed");
        exit(EXIT_FAILURE);
    }

    generate_password(plain_pass, pass_len);
    MTA_get_rand_data(secret_key, secret_len);

    log_server_msg("INFO", "New password generated: %.*s, key: %.*s ,", pass_len, plain_pass, secret_len, (char*)secret_key);

    unsigned int enc_len;
    MTA_encrypt(secret_key, secret_len, plain_pass, pass_len, enc_pass, &enc_len);

    log_msg("After encryption: %.*s", enc_len, enc_pass);
    free(secret_key);

    if (mkfifo(ENCRYPTER_PIPE, 0666) < 0 && errno != EEXIST) {
        log_server_msg("ERROR", "mkfifo(%s): %s", ENCRYPTER_PIPE, strerror(errno));
        exit(EXIT_FAILURE);
    }
    log_msg("Listening on %s", ENCRYPTER_PIPE);

    int enc_pipe_fd = open(ENCRYPTER_PIPE, O_RDWR);
    if (enc_pipe_fd < 0) {
        log_server_msg("ERROR", "open(%s): %s", ENCRYPTER_PIPE, strerror(errno));
        exit(EXIT_FAILURE);
    }

    for (;;) {
        if (has_decrypted) {
            unsigned char *secret_key = malloc(secret_len + 1);
            if (!secret_key) {
                log_server_msg("ERROR", "malloc key failed");
                break;
            }

            generate_password(plain_pass, pass_len);
            MTA_get_rand_data(secret_key, secret_len);

            unsigned int enc_len;
            MTA_encrypt(secret_key, secret_len, plain_pass, pass_len, enc_pass, &enc_len);

            log_server_msg("INFO", "New password: %.*s, key: %.*s, Encrypted: %.*s", pass_len, plain_pass, secret_len, (char*)secret_key, enc_len, enc_pass);

            free(secret_key);
            has_decrypted = 0;
        }

        for (int i = 0; i < decrypter_count; i++) {
            int pipe_fd = open(decrypter_pipes[i], O_WRONLY);
            if (pipe_fd < 0) {
                log_server_msg("ERROR", "open(%s) for broadcast: %s", decrypter_pipes[i], strerror(errno));
                continue;
            }
            ssize_t bytes_written = write(pipe_fd, enc_pass, enc_len);
            if (bytes_written <= 0) {
                log_server_msg("ERROR", "write(%s) failed: %s", decrypter_pipes[i], strerror(errno));
            }
            close(pipe_fd);
        }

        while (1) {
            fd_set read_fds;
            FD_ZERO(&read_fds);
            FD_SET(enc_pipe_fd, &read_fds);
            if (select(enc_pipe_fd + 1, &read_fds, NULL, NULL, NULL) < 0) {
                if (errno == EINTR)
                    continue;
                    log_server_msg("ERROR", "select: %s", strerror(errno));
                continue;
            }
            if (!FD_ISSET(enc_pipe_fd, &read_fds))
                continue;

            char read_buf[BUF_LEN];
            ssize_t bytes_read = read(enc_pipe_fd, read_buf, sizeof(read_buf) - 1);
            if (bytes_read < 0) {
                log_server_msg("ERROR", "Error reading from encrypter pipe (fd=%d): %s", enc_pipe_fd, strerror(errno));
                break;
            }
            read_buf[bytes_read] = '\0';

            if (strncmp(read_buf, PIPE_DIR, strlen(PIPE_DIR)) == 0) {
                read_buf[strcspn(read_buf, "\r\n")] = '\0';
                int dec_id = atoi(strrchr(read_buf, '_') + 1);
                log_server_msg("INFO", "Received connection request from decrypter id %d, fifo name %s", dec_id, read_buf);

                if (decrypter_count < MAX_CLIENTS) {
                    strncpy(decrypter_pipes[decrypter_count++], read_buf, MAX_PATH_LEN);
                    int pipe_fd = open(read_buf, O_WRONLY);

                    if (pipe_fd >= 0) {
                        ssize_t bytes_written = write(pipe_fd, enc_pass, enc_len);
                        if (bytes_written < 0){
                            log_server_msg("ERROR", "Failed to write to new decrypter %d: %s", dec_id, strerror(errno));
                        }
                        close(pipe_fd);
                    } else {
                        log_server_msg("ERROR", "Could not open fifo %s for new decrypter: %s", read_buf, strerror(errno));
                    }
                }
                continue;
            }

            if (memcmp(read_buf, plain_pass, pass_len) == 0) {
                int dec_id = atoi(strrchr(read_buf, '_') + 1);
                log_server_msg("OK", "Password decrypted successfully by decrypter #%d", dec_id);
                has_decrypted = 1;
                break;
            }
        }
    }

    close(enc_pipe_fd);
    free(plain_pass);
    free(enc_pass);
    close_logger();
    return 0;
}
