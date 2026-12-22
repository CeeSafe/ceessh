/* The generated runtime includes <linux/vm_sockets.h> where a musl sysroot has no Linux headers (CEESAFE_GAPS.md, 5).
   ceessh opens no virtio sockets; these are the names the runtime's functions for them use. */
#ifndef CEESSH_VM_SOCKETS_H
#define CEESSH_VM_SOCKETS_H
#include <sys/socket.h>
struct sockaddr_vm {
    sa_family_t svm_family;
    unsigned short svm_reserved1;
    unsigned int svm_port;
    unsigned int svm_cid;
    unsigned char svm_zero[sizeof(struct sockaddr) - sizeof(sa_family_t) - sizeof(unsigned short) - 2 * sizeof(unsigned int)];
};
#endif
