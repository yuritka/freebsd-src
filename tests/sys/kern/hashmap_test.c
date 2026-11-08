#include <sys/types.h>
#include <sys/param.h>
#include <sys/jail.h>
#include <sys/socket.h>
#include <sys/wait.h>

#include <atf-c.h>
#include <errno.h>
#include <jail.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

ATF_TC_WITH_CLEANUP(hashmap_test);
ATF_TC_HEAD(hashmap_test, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "Hashmap test to learn freebsd kernel hashmap");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(hashmap_test, tc)
{

}
ATF_TC_CLEANUP(hashmap_test, tc)
{
	
}


ATF_TP_ADD_TCS(tp)
{
	ATF_TP_ADD_TC(tp, hashmap_test);
	return (atf_no_error());
}
