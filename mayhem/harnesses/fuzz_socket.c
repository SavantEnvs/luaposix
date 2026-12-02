/* posix.sys.socket: sockaddr tables (AF_UNIX/INET/INET6/NETLINK/PACKET) -> struct sockaddr via
 * bind/connect/sendto, setsockopt/getsockopt option marshalling, send/recv/recvfrom buffers, and
 * numeric-only getaddrinfo. Sockets are harness-owned and loopback-only: the datagram sockets that
 * take fuzzed addresses are bound to "lo" (best effort) and no fuzzed name ever reaches DNS
 * (AI_NUMERICHOST|AI_NUMERICSERV are always set). */
#include "lp_fuzz.h"
#include <net/if.h>
#include <netdb.h>
#include <sys/socket.h>

int luaopen_posix_sys_socket(lua_State *L);

static const char *const sa_keys[] = { "family", "port", "addr", "path", "pid", "groups",
	"ifindex", "flowinfo", "scope_id", NULL };
static const char *const hint_keys[] = { "family", "socktype", "protocol", "flags", NULL };

static void push_sockaddr(lua_State *L, lp_in *in)
{
	static const int fam[] = { AF_UNIX, AF_INET, AF_INET6, AF_NETLINK, AF_PACKET, AF_UNSPEC };
	if (lp_u8(in) > 240) { lp_push_any(L, in, sa_keys, 2); return; }
	lua_newtable(L);
	uint8_t f = lp_u8(in);
	if (f < 240) lua_pushinteger(L, fam[f % 6]); else lp_push_any(L, in, NULL, 1);
	lua_setfield(L, -2, "family");
	int n = lp_u8(in) % 6;
	for (int i = 0; i < n && !lp_empty(in); i++) {
		const char *k = sa_keys[1 + lp_pick(in, 8)];
		uint8_t how = lp_u8(in);
		if (!strcmp(k, "addr") && how < 128) {
			static const char *const addrs[] = { "127.0.0.1", "::1", "0.0.0.0", "::", "127.0.0.2" };
			lua_pushstring(L, addrs[how % 5]);
		} else if (how < 200 && (!strcmp(k, "addr") || !strcmp(k, "path")))
			lp_push_string(L, in);
		else if (how < 220)
			lua_pushinteger(L, lp_int(in));
		else
			lp_push_any(L, in, NULL, 1);
		lua_setfield(L, -2, k);
	}
}

static int dgram_lo(int family)
{
	int s = socket(family, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
	if (s >= 0) setsockopt(s, SOL_SOCKET, SO_BINDTODEVICE, "lo", 3);
	return s;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	lp_in in = { data, size };
	lp_fdsnap snap;
	lp_fd_snapshot(&snap);

	int addr_fds[2] = { dgram_lo(AF_INET), dgram_lo(AF_INET6) };
	int sp[2] = { -1, -1 }, dp[2] = { -1, -1 };
	socketpair(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0, sp);
	socketpair(AF_UNIX, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0, dp);
	int tcp = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
	int opt_fds[5] = { sp[0], dp[0], tcp, addr_fds[0], addr_fds[1] };
	int io_fds[4] = { sp[0], sp[1], dp[0], dp[1] };

	lua_State *L = lp_newstate();
	int S = lp_require(L, "posix.sys.socket", luaopen_posix_sys_socket);

	static const int levels[] = { SOL_SOCKET, IPPROTO_IP, IPPROTO_IPV6, IPPROTO_TCP, IPPROTO_UDP };
	for (int ops = 0; ops < 16 && !lp_empty(&in); ops++) {
		int base;
		switch (lp_u8(&in) % 9) {
		case 0: case 1:    /* bind/connect(lo dgram, sockaddr) */
			base = lp_begin(L, S, (lp_u8(&in) & 1) ? "bind" : "connect");
			lua_pushinteger(L, addr_fds[lp_pick(&in, 2)]);
			push_sockaddr(L, &in);
			break;
		case 2:            /* sendto(lo dgram, data, sockaddr) */
			base = lp_begin(L, S, "sendto");
			lua_pushinteger(L, addr_fds[lp_pick(&in, 2)]);
			lp_push_stringish(L, &in);
			push_sockaddr(L, &in);
			break;
		case 3: {          /* setsockopt(fd, level, opt, v1 [, v2]) — not on the lo-bound sockets */
			int fd = opt_fds[lp_pick(&in, 3)];
			uint8_t lv = lp_u8(&in);
			base = lp_begin(L, S, "setsockopt");
			lua_pushinteger(L, fd);
			if (lv < 240) lua_pushinteger(L, levels[lv % 5]); else lua_pushinteger(L, lp_int(&in));
			lua_pushinteger(L, (lp_u8(&in) < 230) ? (lua_Integer)(lp_u8(&in) % 80) : lp_int(&in));
			int extra = 1 + lp_pick(&in, 2);
			for (int i = 0; i < extra; i++) lp_push_any(L, &in, NULL, 1);
			break;
		}
		case 4: {          /* getsockopt(fd, level, opt) */
			uint8_t lv = lp_u8(&in);
			base = lp_begin(L, S, "getsockopt");
			lua_pushinteger(L, opt_fds[lp_pick(&in, 5)]);
			if (lv < 240) lua_pushinteger(L, levels[lv % 5]); else lua_pushinteger(L, lp_int(&in));
			lua_pushinteger(L, (lp_u8(&in) < 230) ? (lua_Integer)(lp_u8(&in) % 80) : lp_int(&in));
			break;
		}
		case 5:            /* send(fd, data) */
			base = lp_begin(L, S, "send");
			lua_pushinteger(L, io_fds[lp_pick(&in, 4)]);
			lp_push_stringish(L, &in);
			break;
		case 6:            /* recv / recvfrom(fd, count) */
			base = lp_begin(L, S, (lp_u8(&in) & 1) ? "recv" : "recvfrom");
			lua_pushinteger(L, io_fds[lp_pick(&in, 4)]);
			lp_push_intish(L, &in);
			break;
		case 7: {          /* getaddrinfo(host, service, hints) — numeric only */
			base = lp_begin(L, S, "getaddrinfo");
			if (lp_u8(&in) < 30) lua_pushnil(L); else lp_push_string(L, &in);
			if (lp_u8(&in) < 30) lua_pushnil(L); else lp_push_string(L, &in);
			lua_newtable(L);
			for (int i = 1; i < 4; i++)
				if (lp_u8(&in) & 1) { lua_pushinteger(L, lp_int(&in)); lua_setfield(L, -2, hint_keys[i - 1]); }
			lua_pushinteger(L, (lp_int(&in) & 0x7ff) | AI_NUMERICHOST | AI_NUMERICSERV);
			lua_setfield(L, -2, "flags");
			break;
		}
		default:           /* getsockname / getpeername */
			base = lp_begin(L, S, (lp_u8(&in) & 1) ? "getsockname" : "getpeername");
			lua_pushinteger(L, opt_fds[lp_pick(&in, 5)]);
			break;
		}
		lp_call(L, base);
		lp_end(L, base);
	}
	lua_close(L);
	lp_fd_restore(&snap);
	return 0;
}
