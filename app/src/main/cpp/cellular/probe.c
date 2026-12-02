#include "full_session.h"
#include "full_session_v5.h"
#include <string.h>
#include <fcntl.h>
#include <signal.h>
#include <stdlib.h>
#include <sys/prctl.h>
#include <unistd.h>

#if CELLULAR_EPS_ACCEPTANCE
int eps_acceptance(int control, int output);
#endif

int main(int argc, char **argv) {
    if (getuid() != 0 || geteuid() != 0) return 11;
    int full = argc == 2 && strcmp(argv[1], "full") == 0;
    int full_v5 = argc == 2 && strcmp(argv[1], "full-v5") == 0;
#if CELLULAR_EPS_ACCEPTANCE
    int eps = argc == 2 && strcmp(argv[1], "eps-acceptance") == 0;
    if (!eps && !full && !full_v5 && argc != 1) return 11;
#else
    if (!full && !full_v5 && argc != 1) return 11;
#endif
    prctl(PR_SET_NAME, "cellular_probe", 0, 0, 0);
    prctl(PR_SET_DUMPABLE, 0, 0, 0, 0);
    // Keep vendor diagnostics off both protocol and logcat-facing app streams.
    int output = fcntl(STDOUT_FILENO, F_DUPFD_CLOEXEC, 3);
    int sink = open("/dev/null", O_WRONLY | O_CLOEXEC);
    if (output < 0 || sink < 0 || dup2(sink, 1) < 0 || dup2(sink, 2) < 0) return 12;
    close(sink);
    signal(SIGUSR1, SIG_IGN);
#if CELLULAR_EPS_ACCEPTANCE
    if (eps) return eps_acceptance(STDIN_FILENO, output);
#endif
    uint32_t session_id;
    do { session_id = arc4random(); } while (!session_id);
    if (full_v5) return cellular_full_session_v5(STDIN_FILENO, output, session_id,
        CELLULAR_BACKEND_INDEX_VENDOR_DCI_LOG + 1);
    return full ? cellular_full_session(STDIN_FILENO, output, session_id, 1) :
        cellular_session(STDIN_FILENO, output, session_id);
}
