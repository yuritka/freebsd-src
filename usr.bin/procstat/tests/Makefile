ATF_TESTS_SH+=	procstat_test cred_jid_test
ATF_TESTS_C+=	cred_jid_api_test
LIBADD.cred_jid_api_test=	procstat

PROGS+=		while1 cred_jid_helper
LIBADD.cred_jid_helper=	jail

BINDIR=		${TESTSDIR}

.include <bsd.test.mk>
