#include <stdio.h>
#include <stdlib.h>
#include <pthread.h>
#include <string.h>
#include <unistd.h>
#include <ctype.h>
#include <time.h>

#include "mta_crypt.h"
#include "mta_rand.h"

#define BUFFERSIZE 1024
#define MAX_WORKERS 64

pthread_mutex_t sync_lock = PTHREAD_MUTEX_INITIALIZER;
pthread_cond_t cond_new_job = PTHREAD_COND_INITIALIZER;
pthread_cond_t cond_job_done = PTHREAD_COND_INITIALIZER;

int delay_seconds = -1;
char secured_data[BUFFERSIZE];
int pass_size = 0;
char original_data[BUFFERSIZE];
int is_solved = 0;
unsigned int secured_len;
int task_counter = 0;
int key_size = 0;
char final_output[BUFFERSIZE];

long current_timestamp() {
    struct timespec ts;
    clock_gettime(CLOCK_REALTIME, &ts);
    return ts.tv_sec;
}

void create_printable(char *buffer, int len) {
    do {
        MTA_get_rand_data(buffer, len);
    } while (!isprint(buffer[0]));
    for (int i = 0; i < len; i++) {
        while (!isprint(buffer[i])) {
            buffer[i] = MTA_get_rand_char();
        }
    }
}

void *worker_task(void *arg) {
    int thread_id = *(int *)arg;
    int last_seen = 0;
    char temp_encrypted[BUFFERSIZE];
    unsigned int temp_len;
    int attempts;

    while (1) {
        pthread_mutex_lock(&sync_lock);
        while (last_seen == task_counter) {
            pthread_cond_wait(&cond_new_job, &sync_lock);
        }

        last_seen = task_counter;
        memcpy(temp_encrypted, secured_data, secured_len);
        temp_len = secured_len;
        pthread_mutex_unlock(&sync_lock);

        attempts = 0;
        while (last_seen == task_counter && !is_solved) {
            char trial_key[BUFFERSIZE];
            char trial_output[BUFFERSIZE];
            unsigned int trial_len;
            MTA_get_rand_data(trial_key, key_size);
            attempts++;

            if (MTA_decrypt(trial_key, key_size, temp_encrypted, temp_len, trial_output, &trial_len) == MTA_CRYPT_RET_OK) {
                int is_printable = 1;
                for (unsigned int i = 0; i < trial_len; i++) {
                    if (!isprint(trial_output[i])) {
                        is_printable = 0;
                        break;
                    }
                }

                if (is_printable) {
                    pthread_mutex_lock(&sync_lock);
                    printf("%ld\t[CLIENT #%d] [INFO] After decryption(", current_timestamp(), thread_id);
                    for (unsigned int i = 0; i < trial_len; i++) putchar(isprint(trial_output[i]) ? trial_output[i] : '.');
                    printf("), key guessed(");
                    for (int i = 0; i < key_size; i++) putchar(isprint(trial_key[i]) ? trial_key[i] : '.');
                    printf("), sending to server after %d iterations\n", attempts);

                    if (!is_solved && memcmp(trial_output, original_data, pass_size) == 0) {
                        is_solved = 1;
                        memcpy(final_output, trial_output, pass_size);
                        pthread_cond_signal(&cond_job_done);
                    } else if (!is_solved) {
                        printf("%ld\t[SERVER] [ERROR] Wrong password received from client #%d (", current_timestamp(), thread_id);
                        for (unsigned int i = 0; i < trial_len; i++) putchar(isprint(trial_output[i]) ? trial_output[i] : '.');
                        printf("), should be (");
                        for (int i = 0; i < pass_size; i++) putchar(isprint(original_data[i]) ? original_data[i] : '.');
                        printf(")\n");
                    }
                    pthread_mutex_unlock(&sync_lock);
                }
            }
        }
    }
    return NULL;
}

void *main_task(void *arg) {
    int *delay_ptr = (int *)arg;
    delay_seconds = *delay_ptr;

    while (1) {
        pthread_mutex_lock(&sync_lock);
        is_solved = 0;
        task_counter++;

        create_printable(original_data, pass_size);
        char encryption_key[BUFFERSIZE];
        key_size = pass_size / 8;
        MTA_get_rand_data(encryption_key, key_size);
        MTA_encrypt(encryption_key, key_size, original_data, pass_size, secured_data, &secured_len);

        printf("%ld\t[SERVER] [INFO] New password generated: ", current_timestamp());
        for (int i = 0; i < pass_size; i++) putchar(isprint(original_data[i]) ? original_data[i] : '.');
        printf(", key: ");
        for (int i = 0; i < key_size; i++) putchar(isprint(encryption_key[i]) ? encryption_key[i] : '.');
        printf(", After encryption: ");
        for (unsigned int i = 0; i < secured_len; i++) putchar(isprint(secured_data[i]) ? secured_data[i] : '.');
        printf("\n");

        pthread_cond_broadcast(&cond_new_job);

        if (delay_seconds > 0) {
            struct timespec ts;
            clock_gettime(CLOCK_REALTIME, &ts);
            ts.tv_sec += delay_seconds;
            pthread_cond_timedwait(&cond_job_done, &sync_lock, &ts);
            if (!is_solved) {
                printf("%ld\t[SERVER] [ERROR] No password received during the configured timeout period (%d seconds), regenerating password\n", current_timestamp(), delay_seconds);
            }
        } else {
            while (!is_solved) {
                pthread_cond_wait(&cond_job_done, &sync_lock);
            }
        }

        if (is_solved) {
            printf("%ld\t[SERVER] [OK] Password decrypted successfully, is (", current_timestamp());
            for (int i = 0; i < pass_size; i++) putchar(isprint(final_output[i]) ? final_output[i] : '.');
            printf(")\n");
        }

        pthread_mutex_unlock(&sync_lock);
        sleep(1);
    }
    return NULL;
}

int main(int argc, char *argv[]) {
    int num_threads = 4;
    pass_size = 16;
    delay_seconds = -1;

    for (int i = 1; i < argc; i++) {
        if ((strcmp(argv[i], "-n") == 0 || strcmp(argv[i], "--num-of-decrypters") == 0) && i + 1 < argc) {
            num_threads = atoi(argv[++i]);
        } else if ((strcmp(argv[i], "-l") == 0 || strcmp(argv[i], "--password-length") == 0) && i + 1 < argc) {
            pass_size = atoi(argv[++i]);
        } else if ((strcmp(argv[i], "-t") == 0 || strcmp(argv[i], "--timeout") == 0) && i + 1 < argc) {
            delay_seconds = atoi(argv[++i]);
        } else {
            fprintf(stderr, "Usage: %s [-t timeout seconds] <-n|--num-of-decrypters <number>> <-l|--password-length <length>>\n", argv[0]);
            exit(1);
        }
    }

    if (pass_size % 8 != 0) {
        fprintf(stderr, "Password length must be a multiple of 8\n");
        exit(1);
    }

    if (MTA_crypt_init() != MTA_CRYPT_RET_OK) {
        fprintf(stderr, "Failed to initialize crypto lib\n");
        exit(1);
    }

    pthread_t main_thread;
    pthread_create(&main_thread, NULL, main_task, &delay_seconds);

    pthread_t workers[MAX_WORKERS];
    int worker_ids[MAX_WORKERS];
    for (int i = 0; i < num_threads; i++) {
        worker_ids[i] = i;
        pthread_create(&workers[i], NULL, worker_task, &worker_ids[i]);
    }

    pthread_join(main_thread, NULL);
    for (int i = 0; i < num_threads; i++) {
        pthread_cancel(workers[i]);
        pthread_join(workers[i], NULL);
    }

    return 0;
}