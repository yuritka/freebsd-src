/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 Yuri Tkachenko
 */

#include <sys/param.h>
#include <sys/socket.h>
#include <sys/jail.h>
#include <sys/un.h>
#include <sys/wait.h>

#include <netinet/in.h>

#include <err.h>
#include <fcntl.h>
#include <jail.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

/* Create the resource after attaching, so its file credential is jailed. */
static int
open_resource(const char *type)
{
	struct sockaddr_in in;
	struct sockaddr_un un;
	int fd;

	if (strcmp(type, "file") == 0) {
		fd = open("/held", O_CREAT | O_RDWR, 0600);
		if (fd < 0)
			err(1, "open");
	} else if (strcmp(type, "uds") == 0) {
		fd = socket(AF_UNIX, SOCK_DGRAM, 0);
		if (fd < 0)
			err(1, "UNIX socket");
		memset(&un, 0, sizeof(un));
		un.sun_family = AF_UNIX;
		strlcpy(un.sun_path, "/held.sock", sizeof(un.sun_path));
		un.sun_len = SUN_LEN(&un);
		if (bind(fd, (struct sockaddr *)&un, un.sun_len) < 0)
			err(1, "UNIX bind");
	} else if (strcmp(type, "tcp") == 0) {
		fd = socket(AF_INET, SOCK_STREAM, 0);
		if (fd < 0)
			err(1, "TCP socket");
		memset(&in, 0, sizeof(in));
		in.sin_len = sizeof(in);
		in.sin_family = AF_INET;
		in.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
		if (bind(fd, (struct sockaddr *)&in, sizeof(in)) < 0)
			err(1, "TCP bind");
		if (listen(fd, 1) < 0)
			err(1, "listen");
	} else {
		errx(1, "unknown resource type: %s", type);
	}
	return (fd);
}

int
main(int argc, char **argv)
{
	union {
		struct cmsghdr align;
		char bytes[CMSG_SPACE(sizeof(int))];
	} control;
	struct msghdr msg;
	struct cmsghdr *cm;
	struct iovec iov;
	sigset_t set;
	pid_t child;
	char byte;
	int fd, jid, signo, status, sv[2];

	if (argc != 3)
		errx(1, "usage: %s jail-name file|uds|tcp", argv[0]);
	jid = jail_getid(argv[1]);
	if (jid < 0)
		errx(1, "jail_getid");
	if (socketpair(AF_UNIX, SOCK_DGRAM, 0, sv) < 0)
		err(1, "socketpair");
	sigemptyset(&set);
	sigaddset(&set, SIGTERM);
	if (sigprocmask(SIG_BLOCK, &set, NULL) < 0)
		err(1, "sigprocmask");
	memset(&control, 0, sizeof(control));
	memset(&msg, 0, sizeof(msg));
	byte = 'F';
	iov.iov_base = &byte;
	iov.iov_len = sizeof(byte);
	msg.msg_iov = &iov;
	msg.msg_iovlen = 1;
	msg.msg_control = control.bytes;
	msg.msg_controllen = sizeof(control.bytes);
	child = fork();
	if (child < 0)
		err(1, "fork");
	if (child == 0) {
		close(sv[0]);
		if (jail_attach(jid) < 0)
			err(1, "jail_attach");
		fd = open_resource(argv[2]);
		cm = CMSG_FIRSTHDR(&msg);
		cm->cmsg_level = SOL_SOCKET;
		cm->cmsg_type = SCM_RIGHTS;
		cm->cmsg_len = CMSG_LEN(sizeof(fd));
		memcpy(CMSG_DATA(cm), &fd, sizeof(fd));
		if (sendmsg(sv[1], &msg, 0) != 1)
			err(1, "sendmsg");
		_exit(0);
	}
	close(sv[1]);
	/* One descriptor message fits in the queue without a concurrent read. */
	if (waitpid(child, &status, 0) < 0)
		err(1, "waitpid");
	if (!WIFEXITED(status) || WEXITSTATUS(status) != 0)
		errx(1, "jailed child failed");
	if (recvmsg(sv[0], &msg, 0) != 1)
		err(1, "recvmsg");
	cm = CMSG_FIRSTHDR(&msg);
	if ((msg.msg_flags & MSG_CTRUNC) != 0 || cm == NULL ||
	    cm->cmsg_level != SOL_SOCKET || cm->cmsg_type != SCM_RIGHTS ||
	    cm->cmsg_len != CMSG_LEN(sizeof(fd)))
		errx(1, "invalid descriptor message");
	memcpy(&fd, CMSG_DATA(cm), sizeof(fd));
	close(sv[0]);
	printf("%d %d\n", (int)getpid(), fd);
	fflush(stdout);
	if (sigwait(&set, &signo) != 0)
		errx(1, "sigwait");
	if (close(fd) < 0)
		err(1, "close");
	return (0);
}
