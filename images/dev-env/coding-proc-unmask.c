// coding-proc-unmask — detach the container runtime's masked /proc submounts in a kata dev
// container (U32).
//
// The dev-container Pod's /proc carries the container runtime's masking overmounts
// (/proc/interrupts, /proc/keys, /proc/timer_list, /proc/bus, /proc/fs, /proc/irq, /proc/sys).
// On the kata guest kernel 6.18.28 mount_too_revealing() refuses any user-namespace proc mount
// in a mount namespace whose visible /proc hides part of the real procfs ("VFS: Mount too
// revealing"), so rootless Docker's runc and rootless BuildKit cannot start build containers.
// This helper is installed setuid-root (4755) and called by the dev-container keep-alive init
// before dockerd/buildkitd start. It takes no path arguments: it reads /proc/self/mountinfo and
// detaches only submounts whose mount point is under /proc, deepest first. The Pod carries
// CAP_SYS_ADMIN in its bounding set, which the setuid-root exec gains for this fixed operation;
// the Pod itself stays non-privileged.
#define _GNU_SOURCE
#include <errno.h>
#include <stdio.h>
#include <string.h>
#include <sys/mount.h>
#include <unistd.h>

#define MAX_SUBMOUNTS 64
#define PATH_LEN 512

int main(int argc, char **argv) {
    if (argc > 1 && strcmp(argv[1], "--version") == 0) {
        puts("coding-proc-unmask 1");
        return 0;
    }
    if (geteuid() != 0) {
        fprintf(stderr, "coding-proc-unmask: must run setuid root (euid=%ld)\n", (long)geteuid());
        return 1;
    }
    FILE *mounts = fopen("/proc/self/mountinfo", "r");
    if (mounts == NULL) {
        perror("coding-proc-unmask: open /proc/self/mountinfo");
        return 1;
    }
    static char paths[MAX_SUBMOUNTS][PATH_LEN];
    int count = 0;
    char line[8192];
    while (fgets(line, sizeof line, mounts) != NULL) {
        unsigned long id = 0;
        unsigned long parent = 0;
        unsigned int major = 0;
        unsigned int minor = 0;
        char root[PATH_LEN];
        char mount_point[PATH_LEN];
        char options[PATH_LEN];
        if (sscanf(line, "%lu %lu %u:%u %511s %511s %511s", &id, &parent, &major, &minor, root,
                   mount_point, options) != 7) {
            continue;
        }
        if (strncmp(mount_point, "/proc/", 6) != 0) {
            continue;
        }
        if (count >= MAX_SUBMOUNTS) {
            fprintf(stderr, "coding-proc-unmask: too many /proc submounts\n");
            fclose(mounts);
            return 1;
        }
        snprintf(paths[count], PATH_LEN, "%s", mount_point);
        count++;
    }
    fclose(mounts);
    int failed = 0;
    for (int index = count - 1; index >= 0; index--) {
        if (umount2(paths[index], MNT_DETACH) != 0) {
            fprintf(stderr, "coding-proc-unmask: umount %s: %s\n", paths[index],
                    strerror(errno));
            failed = 1;
        } else {
            fprintf(stderr, "coding-proc-unmask: detached %s\n", paths[index]);
        }
    }
    return failed;
}
