/* posix.poll: poll(fd-table, 0) table validation and pollfd marshalling (static vs heap pollfd
 * array, events/revents tables), and rpoll(fd, 0). Timeouts are always 0 so nothing blocks; poll
 * only inspects fds, so fuzzed fd numbers are allowed as table keys. */
#include "lp_fuzz.h"

int luaopen_posix_poll(lua_State *L);

static const char *const ev_keys[] = { "IN", "PRI", "OUT", "ERR", "HUP", "NVAL", NULL };

static void push_events(lua_State *L, lp_in *in)
{
	if (lp_u8(in) > 240) { lp_push_any(L, in, ev_keys, 1); return; }
	lua_newtable(L);
	int n = lp_u8(in) % 7;
	for (int i = 0; i < n; i++) {
		if (lp_u8(in) < 240) lua_pushboolean(L, lp_u8(in) & 1); else lp_push_any(L, in, NULL, 0);
		lua_setfield(L, -2, ev_keys[lp_pick(in, 6)]);
	}
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	lp_in in = { data, size };
	lp_fdsnap snap;
	lp_fd_snapshot(&snap);
	int fds[4] = { -1, -1, -1, -1 };
	pipe2(fds, O_NONBLOCK | O_CLOEXEC);
	pipe2(fds + 2, O_NONBLOCK | O_CLOEXEC);
	if (fds[3] >= 0 && write(fds[3], "x", 1) < 0) { /* leave one pipe readable */ }

	lua_State *L = lp_newstate();
	int P = lp_require(L, "posix.poll", luaopen_posix_poll);

	for (int ops = 0; ops < 8 && !lp_empty(&in); ops++) {
		int base;
		if (lp_u8(&in) % 4) {
			base = lp_begin(L, P, "poll");
			lua_newtable(L);
			int n = lp_u8(&in);               /* crosses the 16-entry static pollfd array */
			if (n > 64) n %= 24;
			for (int i = 0; i < n && !lp_empty(&in); i++) {
				uint8_t k = lp_u8(&in);
				if (k < 160) lua_pushinteger(L, fds[k % 4]);
				else if (k < 250) lua_pushinteger(L, lp_int(&in));
				else lp_push_any(L, &in, NULL, 0);
				if (lua_isnil(L, -1)) { lua_pop(L, 1); continue; }
				if (lp_u8(&in) < 240) {
					lua_newtable(L);
					push_events(L, &in);
					lua_setfield(L, -2, "events");
					if (lp_u8(&in) & 1) { push_events(L, &in); lua_setfield(L, -2, "revents"); }
				} else
					lp_push_any(L, &in, ev_keys, 1);
				lua_rawset(L, -3);
			}
			lua_pushinteger(L, 0);   /* never block */
		} else {
			base = lp_begin(L, P, "rpoll");
			lua_pushinteger(L, fds[lp_pick(&in, 4)]);
			lua_pushinteger(L, 0);
		}
		lp_call(L, base);
		lp_end(L, base);
	}
	lua_close(L);
	lp_fd_restore(&snap);
	return 0;
}
