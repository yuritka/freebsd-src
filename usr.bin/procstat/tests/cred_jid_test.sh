#
# SPDX-License-Identifier: BSD-2-Clause
#
# Copyright (c) 2026 Yuri Tkachenko
#

atf_test_case arguments
arguments_head()
{
	atf_set "descr" "Reject invalid credential jail filter arguments"
}
arguments_body()
{
	atf_check -s exit:64 -o ignore -e match:"requires an argument" \
	    procstat files --cred-jid
	for value in '' abc -1 1x 2147483648; do
		atf_check -s exit:1 -o ignore \
		    -e match:"invalid credential jail ID" \
		    procstat files --cred-jid "$value" $$
	done
	atf_check -s exit:1 -o ignore -e match:"unknown option" \
	    procstat files --cre 0 $$
	atf_check -s exit:64 -o ignore -e ignore \
	    procstat files -c 0 $$
}

retention_head()
{
	atf_set "descr" "Find a host-held descriptor retaining a dying jail"
	atf_set "require.user" "root"
	atf_set "require.progs" "jail jls procstat ps"
	atf_set "timeout" "30"
}

retention_cleanup()
{
	if [ -f holder.pid ]; then
		kill -TERM "$(cat holder.pid)" 2>/dev/null || true
	fi
	if [ -f jail.name ]; then
		jail -r "$(cat jail.name)" 2>/dev/null || true
	fi
}

# Wait for asynchronous work, but don't leave a failed test hanging.
wait_for_holder()
{
	for attempt in $(jot 50); do
		if [ -s holder.out ]; then
			return
		fi
		if ! kill -0 "$holder" 2>/dev/null; then
			cat holder.err >&2
			atf_fail "descriptor holder exited before becoming ready"
		fi
		sleep 0.1
	done
	cat holder.err >&2
	atf_fail "descriptor holder did not become ready"
}

retention_body()
{
	type=$1
	[ "$(sysctl -n security.jail.jailed)" = 0 ] || \
	    atf_skip "requires the host prison"
	if [ "$type" = tcp ]; then
		[ "$(sysctl -n kern.features.inet 2>/dev/null)" = 1 ] || \
		    atf_skip "requires IPv4"
	fi

	name="procstat_cred_$$"
	echo "$name" >jail.name
	mkdir root
	atf_check -o save:jail.jid jail -i -c "name=$name" \
	    "path=$(pwd)/root" "host.hostname=$name" persist \
	    ip4=inherit ip6=disable
	jid=$(cat jail.jid)
	"$(atf_get_srcdir)/cred_jid_helper" "$name" "$type" \
	    >holder.out 2>holder.err &
	holder=$!
	echo "$holder" >holder.pid
	wait_for_holder
	read reported_pid fd <holder.out
	[ "$reported_pid" = "$holder" ] || atf_fail "unexpected holder PID"
	atf_check -o match:'^[[:space:]]*0[[:space:]]*$' \
	    ps -p "$holder" -o jid=

	# The host holder must expose exactly the received jailed descriptor.
	atf_check -o save:files.out \
	    procstat files --cred-jid "$jid" "$holder"
	atf_check awk -v pid="$holder" -v jid="$jid" -v fd="$fd" '
	    NR == 1 { if ($3 != "CRED_JID") exit 1; next }
	    { if ($1 != pid || $3 != jid || $4 != fd) exit 1; count++ }
	    END { if (count != 1) exit 1 }
	' files.out
	atf_check -o save:noheader.out \
	    procstat -h files --cred-jid="$jid" "$holder"
	atf_check -o inline:"1\n" awk 'END { print NR }' noheader.out
	atf_check -o save:caps.out \
	    procstat files -C --cred-jid "$jid" "$holder"
	atf_check -o match:CAPABILITIES head -n 1 caps.out
	atf_check awk -v jid="$jid" -v fd="$fd" '
	    NR > 1 { if ($3 != jid || $4 != fd) exit 1; count++ }
	    END { if (count != 1) exit 1 }
	' caps.out
	atf_check -o save:multiple.out \
	    procstat -h files --cred-jid "$jid" "$holder" "$holder"
	atf_check -o inline:"2\n" awk 'END { print NR }' multiple.out

	# Host credentials on inherited descriptors must remain distinguishable.
	atf_check -o save:host.out \
	    procstat -h files --cred-jid 0 "$holder"
	atf_check awk -v fd="$fd" '
	    { if ($3 != 0 || $4 == fd) exit 1; count++ }
	    END { if (count == 0) exit 1 }
	' host.out
	atf_check -o save:files.json \
	    procstat --libxo json files --cred-jid "$jid" "$holder"
	atf_check -o match:'"credential_jid":[[:space:]]*'"$jid"'([,}]|[[:space:]])' \
	    cat files.json

	atf_check jail -r "$name"
	atf_check -o match:dying jls -d -j "$jid" -n jid dying
	atf_check -o save:dying.out procstat -a files --cred-jid "$jid"
	atf_check awk -v pid="$holder" -v fd="$fd" '
	    NR > 1 && $1 == pid && $4 == fd { found = 1 }
	    END { exit !found }
	' dying.out

	kill -TERM "$holder"
	wait "$holder" || atf_fail "descriptor holder failed"
	rm holder.pid
	for attempt in $(jot 50); do
		if ! jls -d -n jid | grep -q "^jid=$jid$"; then
			atf_check -o empty \
			    procstat -a -h files --cred-jid "$jid"
			return
		fi
		sleep 0.1
	done
	atf_fail "prison remained after the retained descriptor was closed"
}

atf_test_case file_retention cleanup
file_retention_head() { retention_head; }
file_retention_body() { retention_body file; }
file_retention_cleanup() { retention_cleanup; }

atf_test_case uds_retention cleanup
uds_retention_head() { retention_head; }
uds_retention_body() { retention_body uds; }
uds_retention_cleanup() { retention_cleanup; }

atf_test_case tcp_retention cleanup
tcp_retention_head() { retention_head; }
tcp_retention_body() { retention_body tcp; }
tcp_retention_cleanup() { retention_cleanup; }

atf_init_test_cases()
{
	atf_add_test_case arguments
	atf_add_test_case file_retention
	atf_add_test_case uds_retention
	atf_add_test_case tcp_retention
}
