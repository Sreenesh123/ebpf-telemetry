#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

static double now_sec(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec + (double)ts.tv_nsec / 1e9;
}

static int run_exec_workload(int count)
{
    char *const args[] = { "/bin/true", NULL };
    double start = now_sec();

    for (int i = 0; i < count; i++) {
        pid_t pid = fork();
        if (pid < 0) {
            perror("fork");
            return 1;
        }
        if (pid == 0) {
            execv("/bin/true", args);
            _exit(127);
        }
        int status = 0;
        if (waitpid(pid, &status, 0) < 0) {
            perror("waitpid");
            return 1;
        }
    }

    double elapsed = now_sec() - start;
    printf("mode=exec iterations=%d elapsed_s=%.4f rate_per_s=%.2f\n",
           count, elapsed, (double)count / elapsed);
    return 0;
}

struct pipe_pair_args {
    int fds_ab[2];
    int fds_ba[2];
    int rounds;
};

static void *ping_worker(void *arg)
{
    struct pipe_pair_args *p = arg;
    char byte = 'x';
    for (int i = 0; i < p->rounds; i++) {
        if (write(p->fds_ab[1], &byte, 1) != 1)
            break;
        if (read(p->fds_ba[0], &byte, 1) != 1)
            break;
    }
    return NULL;
}

static void *pong_worker(void *arg)
{
    struct pipe_pair_args *p = arg;
    char byte = 0;
    for (int i = 0; i < p->rounds; i++) {
        if (read(p->fds_ab[0], &byte, 1) != 1)
            break;
        if (write(p->fds_ba[1], &byte, 1) != 1)
            break;
    }
    return NULL;
}

/* Exercises sched_wakeup / sched_switch across ping-pong threads without fork+exec. */
static int run_sched_workload(int pairs, int rounds)
{
    struct pipe_pair_args *args = calloc((size_t)pairs, sizeof(*args));
    pthread_t *pings = calloc((size_t)pairs, sizeof(*pings));
    pthread_t *pongs = calloc((size_t)pairs, sizeof(*pongs));
    if (!args || !pings || !pongs) {
        free(args);
        free(pings);
        free(pongs);
        return 1;
    }

    for (int i = 0; i < pairs; i++) {
        if (pipe(args[i].fds_ab) != 0 || pipe(args[i].fds_ba) != 0) {
            perror("pipe");
            return 1;
        }
        args[i].rounds = rounds;
    }

    double start = now_sec();
    for (int i = 0; i < pairs; i++) {
        pthread_create(&pongs[i], NULL, pong_worker, &args[i]);
        pthread_create(&pings[i], NULL, ping_worker, &args[i]);
    }
    for (int i = 0; i < pairs; i++) {
        pthread_join(pings[i], NULL);
        pthread_join(pongs[i], NULL);
        close(args[i].fds_ab[0]);
        close(args[i].fds_ab[1]);
        close(args[i].fds_ba[0]);
        close(args[i].fds_ba[1]);
    }
    double elapsed = now_sec() - start;

    long long total_wakeups = (long long)pairs * (long long)rounds * 2LL;
    printf("mode=sched pairs=%d rounds=%d wakeups=%lld elapsed_s=%.4f rate_per_s=%.2f\n",
           pairs, rounds, total_wakeups, elapsed, (double)total_wakeups / elapsed);

    free(args);
    free(pings);
    free(pongs);
    return 0;
}

int main(int argc, char **argv)
{
    if (argc >= 2 && strcmp(argv[1], "sched") == 0) {
        int pairs = (argc > 2) ? atoi(argv[2]) : 4;
        int rounds = (argc > 3) ? atoi(argv[3]) : 25000;
        return run_sched_workload(pairs > 0 ? pairs : 4, rounds > 0 ? rounds : 25000);
    }

    int count = (argc > 1) ? atoi(argv[1]) : 3000;
    if (argc >= 2 && strcmp(argv[1], "exec") == 0)
        count = (argc > 2) ? atoi(argv[2]) : 3000;

    return run_exec_workload(count > 0 ? count : 3000);
}
