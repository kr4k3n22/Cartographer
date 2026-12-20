##! Cartographer: log the TCP/IP header values of SYN and SYN-ACK packets (tcp_syn.log).
##!
##! The initial TTL, window size, window scale, MSS and TCP options a host puts in its SYN or
##! SYN-ACK differ between operating systems and stay the same from one connection to the next.
##! Cartographer reads this log to suggest a host's operating system family (ADR 0035). Only
##! header values are logged; no payload. One line per distinct host and header combination
##! per hour keeps the log small.
##!
##! Load it on a sensor with:  zeek -i eth0 local /path/to/tcp-syn.zeek
##! or add "@load /path/to/tcp-syn.zeek" to site/local.zeek.

module CartographerSYN;

export {
	redef enum Log::ID += { LOG };

	type Info: record {
		ts: time &log;
		uid: string &log;
		id: conn_id &log;
		## The host that sent this packet (orig_h for a SYN, resp_h for a SYN-ACK).
		host: addr &log;
		is_orig: bool &log;
		ttl: count &log;
		df: bool &log;
		win_size: count &log;
		win_scale: int &log;
		mss: count &log;
		sack_ok: bool &log;
		ts_opt: bool &log;
		size: count &log;
	};
}

global seen: set[addr, bool, count, count, int, count, bool] &read_expire=1hr;

event zeek_init()
	{
	Log::create_stream(LOG, [$columns=Info, $path="tcp_syn"]);
	}

event connection_SYN_packet(c: connection, pkt: SYN_packet)
	{
	local h = pkt$is_orig ? c$id$orig_h : c$id$resp_h;
	local tsopt = pkt?$TSval;
	if ( [h, pkt$is_orig, pkt$ttl, pkt$win_size, pkt$win_scale, pkt$MSS, tsopt] in seen )
		return;
	add seen[h, pkt$is_orig, pkt$ttl, pkt$win_size, pkt$win_scale, pkt$MSS, tsopt];
	Log::write(LOG, [$ts=network_time(), $uid=c$uid, $id=c$id, $host=h, $is_orig=pkt$is_orig,
	                 $ttl=pkt$ttl, $df=pkt$DF, $win_size=pkt$win_size, $win_scale=pkt$win_scale,
	                 $mss=pkt$MSS, $sack_ok=pkt$SACK_OK, $ts_opt=tsopt, $size=pkt$size]);
	}
