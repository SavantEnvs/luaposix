/* posix.time: strptime(s, fmt) -> PosixTm, PosixTm tables (fuzzed or round-tripped) through
 * strftime/mktime, and gmtime/localtime on fuzzed times. */
#include "lp_fuzz.h"

int luaopen_posix_time(lua_State *L);

static const char *const tm_keys[] = { "tm_sec", "tm_min", "tm_hour", "tm_mday", "tm_mon",
	"tm_year", "tm_wday", "tm_yday", "tm_isdst", "tm_gmtoff", "tm_zone", NULL };

/* A PosixTm-shaped table with mostly integer fields (tm_zone mostly a string). */
static void push_tm(lua_State *L, lp_in *in)
{
	if (lp_u8(in) > 245) { lp_push_any(L, in, tm_keys, 2); return; }
	lua_newtable(L);
	int n = lp_u8(in) % 12;
	for (int i = 0; i < n && !lp_empty(in); i++) {
		int k = lp_pick(in, 11);
		if (k == 10) lp_push_stringish(L, in); else lp_push_intish(L, in);
		lua_setfield(L, -2, tm_keys[k]);
	}
	if (lp_u8(in) > 250) { lp_push_any(L, in, NULL, 1); lua_setfield(L, -2, "bogus"); }
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	lp_in in = { data, size };
	lua_State *L = lp_newstate();
	int T = lp_require(L, "posix.time", luaopen_posix_time);
	int have_tm = 0, tmidx = 0;

	for (int ops = 0; ops < 16 && !lp_empty(&in); ops++) {
		int base;
		switch (lp_u8(&in) % 6) {
		case 0: case 1: {  /* tm = strptime(s, fmt): keep the result for later ops */
			base = lp_begin(L, T, "strptime");
			lp_push_stringish(L, &in);
			lp_push_stringish(L, &in);
			if (lp_call(L, base) == 0 && lua_type(L, base + 1) == LUA_TTABLE) {
				if (have_tm) lua_remove(L, tmidx);
				lua_settop(L, base + 1);
				tmidx = lua_gettop(L);
				have_tm = 1;
			} else
				lp_end(L, base);
			continue;
		}
		case 2:            /* strftime(fmt, tm) */
			base = lp_begin(L, T, "strftime");
			lp_push_stringish(L, &in);
			if (have_tm && (lp_u8(&in) & 1)) lua_pushvalue(L, tmidx); else push_tm(L, &in);
			break;
		case 3:            /* mktime(tm) */
			base = lp_begin(L, T, "mktime");
			if (have_tm && (lp_u8(&in) & 1)) lua_pushvalue(L, tmidx); else push_tm(L, &in);
			break;
		case 4:            /* gmtime / localtime(t) */
			base = lp_begin(L, T, (lp_u8(&in) & 1) ? "gmtime" : "localtime");
			lp_push_intish(L, &in);
			break;
		default:           /* time() then gmtime of it is deterministic only in shape; use strftime on fuzzed tm */
			base = lp_begin(L, T, "strftime");
			lp_push_stringish(L, &in);
			push_tm(L, &in);
			break;
		}
		lp_call(L, base);
		lp_end(L, base);
	}
	lua_close(L);
	return 0;
}
