/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 Yuri Tkachenko
 */

#include <sys/param.h>
#include <sys/queue.h>
#include <sys/socket.h>
#include <sys/sysctl.h>
#include <sys/user.h>

#include <atf-c.h>
#include <errno.h>
#include <fcntl.h>
#include <libprocstat.h>
#include <stddef.h>
#include <unistd.h>

_Static_assert(sizeof(struct kinfo_file) == KINFO_FILE_SIZE,
    "kinfo_file ABI size changed");
_Static_assert(offsetof(struct kinfo_file, kf_cred_jid) ==
    offsetof(struct kinfo_file, kf_status) + 2 * sizeof(uint16_t),
    "credential JID must occupy the common spare integer");
_Static_assert(offsetof(struct kinfo_file, kf_cred_jid) == 340,
    "credential JID ABI offset changed");
_Static_assert(offsetof(struct kinfo_file, kf_cap_rights) == 344,
    "capability rights ABI offset changed");
_Static_assert(offsetof(struct kinfo_file, kf_path) == 368,
    "path ABI offset changed");

ATF_TC_WITHOUT_HEAD(credential_records);
ATF_TC_BODY(credential_records, tc)
{
	struct procstat *procstat;
	struct kinfo_proc *kp;
	struct filestat_list *files;
	struct filestat *fst, synthetic;
	struct kinfo_file *kif;
	unsigned int count;
	uint16_t saved_status;
	int fd, jid;

	fd = open("/dev/null", O_RDONLY);
	ATF_REQUIRE(fd >= 0);
	procstat = procstat_open_sysctl();
	ATF_REQUIRE(procstat != NULL);
	kp = procstat_getprocs(procstat, KERN_PROC_PID, getpid(), &count);
	ATF_REQUIRE(kp != NULL && count == 1);
	files = procstat_getfiles(procstat, kp, 0);
	ATF_REQUIRE(files != NULL);
	STAILQ_FOREACH(fst, files, next) {
		if (fst->fs_fd == fd)
			break;
	}
	ATF_REQUIRE(fst != NULL);
	ATF_REQUIRE_EQ(0, procstat_get_file_cred_jid(procstat, fst, &jid));
	ATF_CHECK_EQ(kp->ki_jid, jid);

	/* Exercise old-format and unavailable records using the saved export. */
	kif = fst->fs_typedep;
	saved_status = kif->kf_status;
	kif->kf_status &= ~(KF_CRED_JID_SUPPORTED | KF_CRED_JID_VALID);
	jid = -1;
	errno = EBUSY;
	ATF_CHECK_EQ(EOPNOTSUPP,
	    procstat_get_file_cred_jid(procstat, fst, &jid));
	ATF_CHECK_EQ(-1, jid);
	ATF_CHECK_EQ(EBUSY, errno);
	kif->kf_status |= KF_CRED_JID_SUPPORTED;
	ATF_CHECK_EQ(ENOENT,
	    procstat_get_file_cred_jid(procstat, fst, &jid));
	ATF_CHECK_EQ(-1, jid);
	kif->kf_status = saved_status;

	synthetic = *fst;
	synthetic.fs_fd = -1;
	synthetic.fs_typedep = NULL;
	ATF_CHECK_EQ(ENOENT,
	    procstat_get_file_cred_jid(procstat, &synthetic, &jid));
	synthetic.fs_fd = fd;
	synthetic.fs_uflags = PS_FST_UFLAG_MMAP;
	ATF_CHECK_EQ(ENOENT,
	    procstat_get_file_cred_jid(procstat, &synthetic, &jid));

	procstat_freefiles(procstat, files);
	procstat_freeprocs(procstat, kp);
	procstat_close(procstat);
	close(fd);
}

ATF_TC_WITHOUT_HEAD(kvm_unsupported);
ATF_TC_BODY(kvm_unsupported, tc)
{
	struct procstat *procstat;
	struct filestat fst = {0};
	int jid;

	/* /dev/null opens a KVM handle without kernel-memory privileges. */
	procstat = procstat_open_kvm(NULL, "/dev/null");
	ATF_REQUIRE(procstat != NULL);
	jid = -1;
	ATF_CHECK_EQ(EOPNOTSUPP,
	    procstat_get_file_cred_jid(procstat, &fst, &jid));
	ATF_CHECK_EQ(-1, jid);
	procstat_close(procstat);
}

ATF_TP_ADD_TCS(tp)
{

	ATF_TP_ADD_TC(tp, credential_records);
	ATF_TP_ADD_TC(tp, kvm_unsupported);
	return (atf_no_error());
}
