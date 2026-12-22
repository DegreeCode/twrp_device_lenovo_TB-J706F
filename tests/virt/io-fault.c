// Guest-only device mapper target. The backing store must be the lab's RAM disk.
#include <fcntl.h>
#include <linux/dm-ioctl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/sysmacros.h>
#include <unistd.h>

static union {
    struct dm_ioctl io;
    unsigned char bytes[4096];
} request;

static void prepare(void) {
    memset(&request, 0, sizeof(request));
    request.io.version[0] = DM_VERSION_MAJOR;
    request.io.data_size = sizeof(request);
    request.io.data_start = sizeof(request.io);
    strcpy(request.io.name, "lab-boot");
}

static void apply(int fd, unsigned long op) {
    if (ioctl(fd, op, &request.io) < 0) {
        perror("lab device mapper");
        exit(1);
    }
}

static void target(size_t start, size_t length, const char *type, const char *params) {
    struct dm_target_spec *spec = (void *)(request.bytes + request.io.data_size);
    spec->sector_start = start;
    spec->length = length;
    strcpy(spec->target_type, type);
    strcpy((char *)(spec + 1), params);
    spec->next = (sizeof(*spec) + strlen(params) + 8) & ~7U;
    request.io.data_size += spec->next;
    request.io.target_count++;
}

int main(int argc, char **argv) {
    char path[128];
    FILE *file = fopen("/sys/class/block/loop0/loop/backing_file", "r");
    if (!file || !fgets(path, sizeof(path), file) || strcmp(path, "/tmp/disk-boot_a\n") ||
        access("/io-test.sh", F_OK) || argc != 2) return 1;
    fclose(file);
    int create = !strcmp(argv[1], "create");
    if (!create && strcmp(argv[1], "repair")) return 1;
    int fd = open("/dev/device-mapper", O_RDWR | O_CLOEXEC);
    if (fd < 0) {
        perror("open lab mapper");
        return 1;
    }
    prepare();
    if (create) {
        apply(fd, DM_DEV_CREATE);
        printf("/dev/block/dm-%u\n", minor(request.io.dev));
    }
    prepare();
    request.io.flags = DM_READONLY_FLAG;
    request.io.data_size = request.io.data_start;
    // One 1 MiB TWRP transfer succeeds before the next read or write fails.
    target(0, create ? 2048 : 8192, "linear", "7:0 0");
    if (create) target(2048, 6144, "error", "");
    apply(fd, DM_TABLE_LOAD);
    prepare();
    apply(fd, DM_DEV_SUSPEND); // Resume with the staged table.
    close(fd);
    return 0;
}
