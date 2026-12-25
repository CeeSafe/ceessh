/* The system's calls whose C types differ between Linux and macOS, with one set of types for CeeSafe, which takes one
 * declaration for a C name on every system; and what only macOS has: PAM, which checks passwords there. */
#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <poll.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <termios.h>
#include <time.h>
#include <unistd.h>

int32_t ceessh_poll(void *entries, size_t count, int32_t timeout);
int32_t ceessh_monotonic(int64_t *seconds, int64_t *nanoseconds);
uint32_t ceessh_umask(uint32_t mask);
int32_t ceessh_initgroups(const char *user, uint32_t group);
int32_t ceessh_getgrouplist(const char *user, uint32_t group, uint32_t *into, int32_t *count);
int32_t ceessh_setgroup(uint32_t group);
int32_t ceessh_name_session(const char *user);
int32_t ceessh_check_password(const char *user, const char *password, const char *host);
int32_t ceessh_check_account(const char *user, const char *host);
void ceessh_confine_ready(void);
int32_t ceessh_confine(void);
void ceessh_time_text(int64_t seconds, char *into);
int32_t ceessh_set_open(const char *path, uint64_t device, uint64_t inode, uint32_t user, uint32_t group, int32_t mode);
uint32_t ceessh_major(uint64_t number);
uint32_t ceessh_minor(uint64_t number);

/* link.cee and terminal.cee write these structs. */
#if defined(__APPLE__)
_Static_assert(sizeof(struct msghdr) == 48 && offsetof(struct msghdr, msg_control) == 32, "struct msghdr");
_Static_assert(CMSG_LEN(16) == 28, "struct cmsghdr");
_Static_assert(sizeof(struct termios) == 72 && offsetof(struct termios, c_cc) == 32, "struct termios");
#elif defined(__linux__)
_Static_assert(sizeof(struct msghdr) == 56 && offsetof(struct msghdr, msg_control) == 32, "struct msghdr");
_Static_assert(CMSG_LEN(16) == 32, "struct cmsghdr");
_Static_assert(sizeof(struct termios) == 60 && offsetof(struct termios, c_cc) == 17, "struct termios");
#endif

int32_t ceessh_poll(void *entries, size_t count, int32_t timeout) {
    return poll((struct pollfd *)entries, (nfds_t)count, timeout);
}

int32_t ceessh_monotonic(int64_t *seconds, int64_t *nanoseconds) {
    struct timespec now = {0, 0};
    int result = clock_gettime(CLOCK_MONOTONIC, &now);
    *seconds = now.tv_sec;
    *nanoseconds = now.tv_nsec;
    return result;
}

void ceessh_time_text(int64_t seconds, char *into) {
    time_t when = (time_t)seconds;
    (void)ctime_r(&when, into);
}

/* Sets the owner (UINT32_MAX for as it is) and the permissions (-1 for as they are) of the file `path`, if that still is
 * the one with these numbers, which the caller has open: whatever else has come to have the name stays as it is.
 * 0, or 1 for a file that is another now, or 2 when it may not be done. */
int32_t ceessh_set_open(const char *path, uint64_t device, uint64_t inode, uint32_t user, uint32_t group, int32_t mode) {
    int how = O_NOFOLLOW | O_NONBLOCK | O_NOCTTY | O_CLOEXEC;
    int fd = open(path, O_RDONLY | how);
    if (fd < 0 && errno == EACCES) fd = open(path, O_WRONLY | how);
    if (fd < 0) return errno == EACCES || errno == EPERM ? 2 : 1;
    struct stat s;
    int32_t result = 0;
    if (fstat(fd, &s) != 0 || (uint64_t)s.st_dev != device || (uint64_t)s.st_ino != inode) {
        result = 1;
    } else if ((user != UINT32_MAX || group != UINT32_MAX) && fchown(fd, (uid_t)user, (gid_t)group) != 0) {
        result = 2;
    } else if (mode >= 0 && fchmod(fd, (mode_t)mode) != 0) {
        result = 2;
    }
    (void)close(fd);
    return result;
}

/* The two halves of a device file's number, as the system's own macros take it apart. */
uint32_t ceessh_major(uint64_t number) {
#if defined(__APPLE__)
    return (uint32_t)(number >> 24) & 0xff;
#else
    return (uint32_t)((number >> 8) & 0xfff) | (uint32_t)((number >> 32) & ~(uint64_t)0xfff);
#endif
}

uint32_t ceessh_minor(uint64_t number) {
#if defined(__APPLE__)
    return (uint32_t)number & 0xffffff;
#else
    return (uint32_t)(number & 0xff) | (uint32_t)((number >> 12) & ~(uint64_t)0xff);
#endif
}

uint32_t ceessh_umask(uint32_t mask) { return umask((mode_t)mask); }

int32_t ceessh_setgroup(uint32_t group) {
    gid_t one = group;
    return setgroups(1, &one);
}

#if defined(__APPLE__)
#include <dlfcn.h>
#include <sandbox.h>
#include <security/pam_appl.h>
#include <stdlib.h>

int32_t ceessh_initgroups(const char *user, uint32_t group) { return initgroups(user, (int)group); }

int32_t ceessh_getgrouplist(const char *user, uint32_t group, uint32_t *into, int32_t *count) {
    return getgrouplist(user, (int)group, (int *)into, count);
}

/* `getlogin` asks the session, which must be this process's own before it has another name. */
int32_t ceessh_name_session(const char *user) {
    (void)setsid();
    return setlogin(user);
}

/* Answers PAM's questions that hide what is typed with the password, and any other with nothing. */
static int ceessh_answer(int count, const struct pam_message **asked, struct pam_response **answers, void *password) {
    if (count <= 0 || count > PAM_MAX_NUM_MSG) {
        return PAM_CONV_ERR;
    }
    struct pam_response *all = calloc((size_t)count, sizeof *all);
    if (all == NULL) {
        return PAM_BUF_ERR;
    }
    for (int i = 0; i < count; i++) {
        if (asked[i]->msg_style == PAM_PROMPT_ECHO_OFF && password != NULL) {
            all[i].resp = strdup((const char *)password);
        }
    }
    *answers = all;
    return PAM_SUCCESS;
}

/* The service is the system's own SSH server's: its rules, such as who may log in from afar, hold here too. */
static int32_t ceessh_pam(const char *user, const char *password, const char *host) {
    struct pam_conv talk = {ceessh_answer, (void *)(uintptr_t)password};
    pam_handle_t *pam = NULL;
    int result = pam_start("sshd", user, &talk, &pam);
    if (result != PAM_SUCCESS) {
        return result;
    }
    (void)pam_set_item(pam, PAM_RHOST, host);
    if (password != NULL) {
        result = pam_authenticate(pam, PAM_DISALLOW_NULL_AUTHTOK);
    }
    if (result == PAM_SUCCESS) {
        result = pam_acct_mgmt(pam, 0);
    }
    (void)pam_end(pam, result);
    return result;
}

int32_t ceessh_check_password(const char *user, const char *password, const char *host) {
    return ceessh_pam(user, password, host);
}

int32_t ceessh_check_account(const char *user, const char *host) { return ceessh_pam(user, NULL, host); }

/* Before a chroot, where the library that makes the sandbox could not be found. */
void ceessh_confine_ready(void) { (void)dlopen("/usr/lib/libsandbox.1.dylib", RTLD_NOW); }

/* No file, no new connection and no other program from here on; what is open stays usable. The rules are written out: a
 * process that asks for the system's own "pure-computation" is ended by macOS 27. */
int32_t ceessh_confine(void) {
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wdeprecated-declarations"
    char *why = NULL;
    int result = sandbox_init("(version 1)(deny default)", 0, &why);
    if (result != 0) {
        sandbox_free_error(why);
    }
    return result;
#pragma clang diagnostic pop
}
#else
int32_t ceessh_initgroups(const char *user, uint32_t group) { return initgroups(user, (gid_t)group); }

int32_t ceessh_getgrouplist(const char *user, uint32_t group, uint32_t *into, int32_t *count) {
    return getgrouplist(user, (gid_t)group, (gid_t *)into, count);
}

int32_t ceessh_name_session(const char *user) {
    (void)user;
    return 0;
}

int32_t ceessh_check_password(const char *user, const char *password, const char *host) {
    (void)user;
    (void)password;
    (void)host;
    return -1;
}

int32_t ceessh_check_account(const char *user, const char *host) {
    (void)user;
    (void)host;
    return -1;
}

void ceessh_confine_ready(void) {}

int32_t ceessh_confine(void) { return -1; }
#endif
