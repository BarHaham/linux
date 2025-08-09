#include <stdio.h>
#include <stdarg.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
#include <syslog.h>
#include "common.h"
#include "mta_crypt.h"
#include "mta_rand.h"

#define PIPE_DIR "/mnt/mta"
#define MAIN_PIPE PIPE_DIR "/server_pipe"
#define LOG_FILE_PATH  "/var/log/mtacrypt.log"
#define BUF_LEN 512

int main() { 
    int client_id = next_client_id();
    start_logger(LOG_FILE_PATH);
    log_client_msg("INFO", client_id, "Sent connect request to server");
    if (MTA_crypt_init() != MTA_CRYPT_RET_OK) {
        log_client_msg("ERROR", client_id, "MTA_crypt_init failed");
        exit(EXIT_FAILURE);
    }
    char pipe_path[128];
    snprintf(pipe_path, sizeof(pipe_path), PIPE_DIR "/decrypter_pipe_%d", client_id);
    if (mkfifo(pipe_path, 0666) < 0 && errno != EEXIST) {
        log_client_msg("ERROR", client_id, "open(%s): %s", MAIN_PIPE, strerror(errno));
        exit(EXIT_FAILURE);
    }

    int main_fd = open(MAIN_PIPE, O_WRONLY | O_NONBLOCK);
    if (main_fd < 0) {
        log_client_msg("ERROR", client_id, "open(%s): %s", pipe_path, strerror(errno));
        exit(EXIT_FAILURE);
    }
    write(main_fd, pipe_path, strlen(pipe_path));
    close(main_fd);

    int pipe_fd = open(pipe_path, O_RDWR | O_NONBLOCK);
    if (pipe_fd < 0) {
        log_client_msg("ERROR", client_id, "open(%s): %s", pipe_path, strerror(errno));
        exit(EXIT_FAILURE);
    }

    char buffer[BUF_LEN];
    int first_msg = 1;

    while (1) {
        ssize_t nbytes = read(pipe_fd, buffer, sizeof(buffer));
        int key_len = (int)nbytes / 8;
        if (nbytes < 0) {
            if (errno == EAGAIN || errno == EINTR ) {
                usleep(100);
                continue;
            }
            log_client_msg("ERROR", client_id, "read(%s): %s", pipe_path, strerror(errno));
            usleep(100);
            continue;
        }

        if (nbytes == 0) {
            usleep(100);
            continue;
        }

        if (first_msg) {
            log_client_msg("INFO", client_id, "Received encrypted password");
            first_msg = 0;
        } else {
            log_client_msg("INFO", client_id, "Received new encrypted password %.*s", (int)nbytes, buffer);
        }
        unsigned int dec_len;
        char *dec_buf = malloc(nbytes + 1);
        char *key_guess = malloc(key_len + 1);
        if (!key_guess || !dec_buf) {
            log_client_msg("ERROR", client_id, "malloc failed");
            free(key_guess);
            free(dec_buf);
            continue;
        }
        int attempt_count = 0;
        while (1) {
            char tmp_buf[BUF_LEN];
            ssize_t read_now = read(pipe_fd, tmp_buf, sizeof(tmp_buf));
            if (read_now > 0) {
                memcpy(buffer, tmp_buf, read_now);
                nbytes = read_now;
                buffer[nbytes] = '\0';
                attempt_count = 0;
                log_client_msg("INFO", client_id, "Received new encrypted password %.*s", (int)nbytes, buffer);
                continue;
            }

            attempt_count++;
            MTA_get_rand_data(key_guess, key_len);

            if (MTA_decrypt(key_guess, key_len, buffer, (unsigned int)nbytes, dec_buf, &dec_len) == MTA_CRYPT_RET_OK
                && is_printable(dec_buf, dec_len)) {

                dec_buf[dec_len] = '\0';
                log_client_msg("INFO", client_id, "Decrypted password: %.*s, Key: %.*s (in %d iterations)", dec_len, dec_buf, key_len, key_guess, attempt_count);

                int back_fd = open(MAIN_PIPE, O_WRONLY | O_NONBLOCK);
                if (back_fd < 0) {
                    log_client_msg("ERROR", client_id, "Could not send password back to server: %s", strerror(errno));
                    usleep(100);
                    back_fd = open(MAIN_PIPE, O_WRONLY | O_NONBLOCK);
                }
                if (back_fd >= 0) {
                    char out_msg[BUF_LEN];
                    int out_len = snprintf(out_msg, BUF_LEN, "%.*s_%d", dec_len, dec_buf, client_id);
                    write(back_fd, out_msg, out_len);
                    close(back_fd);
                }

                break;
            }
        }

        free(dec_buf);
        free(key_guess);
    }

    close(pipe_fd);
    close_logger();
    return 0;
}
