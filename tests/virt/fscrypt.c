// Compile statically for ARM64. Only operate on a newly generated guest disk.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <linux/fscrypt.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/random.h>
#include <sys/stat.h>
#include <unistd.h>
#include <sys/wait.h>

#define REQUIRE(expr) do { if (!(expr)) { \
    fprintf(stderr, "fscrypt check failed on line %d: %s\n", __LINE__, strerror(errno)); \
    exit(1); } } while (0)

static int volume;
static const char text[] = "j706f-guest-encrypted-data-on-temporary-ext4";
static const char path[] = "private/content";

static struct fscrypt_key_specifier add_key(const unsigned char *key) {
    struct fscrypt_add_key_arg *add = calloc(1, sizeof(*add) + 64);
    REQUIRE(add);
    add->key_spec.type = FSCRYPT_KEY_SPEC_TYPE_IDENTIFIER;
    add->raw_size = 64;
    memcpy(add->raw, key, 64);
    REQUIRE(ioctl(volume, FS_IOC_ADD_ENCRYPTION_KEY, add) == 0);
    struct fscrypt_key_specifier spec = add->key_spec;
    explicit_bzero(add, sizeof(*add) + 64);
    free(add);
    return spec;
}

static void remove_key(struct fscrypt_key_specifier spec) {
    struct fscrypt_remove_key_arg remove = {.key_spec = spec};
    REQUIRE(ioctl(volume, FS_IOC_REMOVE_ENCRYPTION_KEY, &remove) == 0);
    REQUIRE(remove.removal_status_flags == 0);
    struct fscrypt_get_key_status_arg status = {.key_spec = spec};
    REQUIRE(ioctl(volume, FS_IOC_GET_ENCRYPTION_KEY_STATUS, &status) == 0);
    REQUIRE(status.status == FSCRYPT_KEY_STATUS_ABSENT);
}

static void locked(void) {
    int fd = openat(volume, path, O_RDONLY | O_NOFOLLOW);
    REQUIRE(fd == -1 && (errno == ENOENT || errno == ENOKEY));
}

static void stage(int expected) {
    pid_t child = fork();
    REQUIRE(child >= 0);
    if (!child) {
        execl("/system/bin/j706f-stage", "j706f-stage", "--lab", (char*)NULL);
        _exit(127);
    }
    int status;
    REQUIRE(waitpid(child, &status, 0) == child && WIFEXITED(status));
    REQUIRE(WEXITSTATUS(status) == expected);
}

int main(void) {
    char backing[64];
    struct stat disk, mountpoint;
    FILE *f = fopen("/sys/class/block/loop18/loop/backing_file", "r");
    REQUIRE(f && fgets(backing, sizeof(backing), f) && !strcmp(backing, "/fscrypt.img\n"));
    fclose(f);
    volume = open("/tmp/lab-fbe", O_DIRECTORY | O_NOFOLLOW | O_RDONLY);
    REQUIRE(volume >= 0 && fstat(volume, &mountpoint) == 0);
    REQUIRE(stat("/dev/block/loop18", &disk) == 0 && S_ISBLK(disk.st_mode));
    REQUIRE(mountpoint.st_dev == disk.st_rdev);
    unsigned char key[64];
    REQUIRE(getrandom(key, sizeof(key), 0) == sizeof(key));
    struct fscrypt_key_specifier id = add_key(key);
    REQUIRE(mkdirat(volume, "private", 0700) == 0);
    int dir = openat(volume, "private", O_DIRECTORY | O_NOFOLLOW | O_RDONLY);
    struct fscrypt_policy_v2 policy = {
        .version = FSCRYPT_POLICY_V2,
        .contents_encryption_mode = FSCRYPT_MODE_AES_256_XTS,
        .filenames_encryption_mode = FSCRYPT_MODE_AES_256_CTS,
    };
    memcpy(policy.master_key_identifier, id.u.identifier, FSCRYPT_KEY_IDENTIFIER_SIZE);
    REQUIRE(dir >= 0 && ioctl(dir, FS_IOC_SET_ENCRYPTION_POLICY, &policy) == 0);
    struct fscrypt_get_policy_ex_arg got = {.policy_size = sizeof(got.policy)};
    REQUIRE(ioctl(dir, FS_IOC_GET_ENCRYPTION_POLICY_EX, &got) == 0);
    REQUIRE(!memcmp(&policy, &got.policy.v2, sizeof(policy)));
    close(dir);
    int fd = openat(volume, path, O_WRONLY | O_CREAT | O_EXCL, 0600);
    REQUIRE(fd >= 0 && write(fd, text, sizeof(text)) == sizeof(text));
    REQUIRE(fsync(fd) == 0 && close(fd) == 0 && syncfs(volume) == 0);
    remove_key(id);
    locked();
    stage(1);
    REQUIRE(access("/tmp/j706f-export.bin", F_OK) != 0);
    puts("PASS fscrypt v2 locked without the ephemeral key");
    unsigned char unrelated[64];
    REQUIRE(getrandom(unrelated, sizeof(unrelated), 0) == sizeof(unrelated));
    struct fscrypt_key_specifier wrong = add_key(unrelated);
    explicit_bzero(unrelated, sizeof(unrelated));
    REQUIRE(memcmp(wrong.u.identifier, id.u.identifier, FSCRYPT_KEY_IDENTIFIER_SIZE));
    locked();
    errno = 0;
    int denied = openat(volume, "private/unexpected", O_WRONLY | O_CREAT | O_EXCL, 0600);
    REQUIRE(denied == -1 && errno == ENOKEY);
    stage(1);
    REQUIRE(access("/tmp/j706f-export.bin", F_OK) != 0);
    remove_key(wrong);
    locked();
    puts("PASS unrelated key denied access and new file creation");
    struct fscrypt_key_specifier restored = add_key(key);
    explicit_bzero(key, sizeof(key));
    REQUIRE(!memcmp(restored.u.identifier, id.u.identifier, FSCRYPT_KEY_IDENTIFIER_SIZE));
    struct stat missing;
    REQUIRE(fstatat(volume, "private/unexpected", &missing, 0) < 0 && errno == ENOENT);
    char data[sizeof(text)];
    fd = openat(volume, path, O_RDONLY | O_NOFOLLOW);
    REQUIRE(fd >= 0 && read(fd, data, sizeof(data)) == sizeof(data));
    REQUIRE(!memcmp(data, text, sizeof(text)));
    close(fd);
    stage(0);
    stage(1); // Do not overwrite a published copy.
    fd = open("/tmp/j706f-export.bin", O_RDONLY | O_NOFOLLOW);
    REQUIRE(fd >= 0 && read(fd, data, sizeof(data)) == sizeof(data));
    REQUIRE(!memcmp(data, text, sizeof(text)));
    close(fd);
    puts("PASS encrypted probe staged only with active key");
    remove_key(restored);
    locked();
    close(volume);
    puts("PASS fscrypt v2 exact readback and final key eviction");
    return 0;
}
