// Guest-only fastboot TCP probe. No host or port arguments, no USB transport.
#include <arpa/inet.h>
#include <endian.h>
#include <fcntl.h>
#include <linux/loop.h>
#include <sys/ioctl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

static void transfer(int fd, void *buffer, size_t size, int send_data) {
    char *ptr = buffer;
    while (size) {
        ssize_t n = send_data ? write(fd, ptr, size) : read(fd, ptr, size);
        if (n <= 0) {
            perror("fastbootd transfer");
            exit(1);
        }
        ptr += n;
        size -= n;
    }
}

int main(int argc, char **argv) {
    if (argc == 2 && !strcmp(argv[1], "sector-size") && !access("/mock-lun", F_OK)) {
        // The guest has a dedicated loop device with a RAM file as its backing store.
        int loop = open("/dev/block/loop15", O_RDONLY | O_CLOEXEC);
        struct loop_info64 state;
        if (loop < 0 || ioctl(loop, LOOP_GET_STATUS64, &state) ||
            ioctl(loop, LOOP_SET_BLOCK_SIZE, 4096UL)) {
            perror("guest loop sector size");
            return 1;
        }
        close(loop);
        return 0;
    }
    if (argc != 3 || access("/slot-test.sh", F_OK) ||
        (strncmp(argv[1], "getvar:", 7) && strcmp(argv[1], "set_active:a") &&
         strcmp(argv[1], "set_active:b") && strcmp(argv[1], "set_active:c"))) return 2;
    struct sockaddr_in address = {.sin_family = AF_INET, .sin_port = htons(5554),
                                   .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
    alarm(45);
    int fd;
    for (;;) {
        fd = socket(AF_INET, SOCK_STREAM, 0);
        if (fd < 0) return 1;
        if (!connect(fd, (struct sockaddr *)&address, sizeof(address))) break;
        close(fd);
        usleep(200000);
    }
    char reply[256] = "FB01";
    transfer(fd, reply, 4, 1);
    transfer(fd, reply, 4, 0);
    if (memcmp(reply, "FB01", 4)) return 1;
    uint64_t size = htobe64(strlen(argv[1]));
    transfer(fd, &size, 8, 1);
    transfer(fd, argv[1], strlen(argv[1]), 1);
    transfer(fd, &size, 8, 0);
    size = be64toh(size);
    if (size < 4 || size >= sizeof(reply)) return 1;
    transfer(fd, reply, size, 0);
    reply[size] = 0;
    printf("%s -> %s\n", argv[1], reply);
    close(fd);
    return strcmp(reply, argv[2]) != 0;
}
