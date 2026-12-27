/* Minimal background Mach-O wrapper for running wechat_sync.py under macOS launchd.
 *
 * Why a native .app wrapper?
 *   macOS Full Disk Access (FDA) is granted per executable/bundle identity.
 *   Wrapping the read-only sync engine in a dedicated LSBackgroundOnly .app bundle
 *   lets you grant FDA ONLY to WeChatSync.app rather than your entire Terminal or IDE.
 *
 * Compiled via macos/build_app.sh with -DPYTHON_BIN, -DSCRIPT_PATH, -DCONFIG_PATH.
 */
#include <errno.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/wait.h>
#include <unistd.h>

#ifndef PYTHON_BIN
#error "Define PYTHON_BIN at compile time via -DPYTHON_BIN=\"...\""
#endif

#ifndef SCRIPT_PATH
#error "Define SCRIPT_PATH at compile time via -DSCRIPT_PATH=\"...\""
#endif

#ifndef CONFIG_PATH
#error "Define CONFIG_PATH at compile time via -DCONFIG_PATH=\"...\""
#endif

static volatile pid_t g_child = -1;

static void forward_signal(int sig) {
    pid_t c = g_child;
    if (c > 0) {
        kill(c, sig);
    }
}

int main(void) {
    struct sigaction sa;
    sa.sa_handler = forward_signal;
    sigemptyset(&sa.sa_mask);
    sa.sa_flags = 0;
    sigaction(SIGTERM, &sa, NULL);
    sigaction(SIGINT, &sa, NULL);
    sigaction(SIGHUP, &sa, NULL);

    pid_t pid = fork();
    if (pid < 0) {
        perror("fork");
        return 1;
    }
    if (pid == 0) {
        char *const argv[] = {
            (char *)PYTHON_BIN,
            (char *)SCRIPT_PATH,
            (char *)"--config",
            (char *)CONFIG_PATH,
            (char *)"watch",
            NULL
        };
        execv(PYTHON_BIN, argv);
        perror("execv");
        _exit(127);
    }

    g_child = pid;
    int status = 0;
    while (waitpid(pid, &status, 0) < 0) {
        if (errno == EINTR) {
            continue;
        }
        perror("waitpid");
        return 1;
    }
    if (WIFEXITED(status)) {
        return WEXITSTATUS(status);
    }
    if (WIFSIGNALED(status)) {
        return 128 + WTERMSIG(status);
    }
    return 0;
}
