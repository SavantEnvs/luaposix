/*
 * lp_fuzz.h — shared helpers for the luaposix fuzz harnesses.
 *
 * luaposix has no parser of its own: untrusted data enters as Lua arguments (strings, integers,
 * tables) that the C bindings marshal into buffers, offsets and structs before calling libc. Each
 * harness therefore creates a fresh Lua state per input (so no state survives between inputs),
 * loads the posix module(s) it needs through the public `luaopen_posix_*` entry points, and calls
 * the module's public Lua functions with arguments decoded from the fuzz input, always through
 * lua_pcall (luaposix reports bad arguments by raising Lua errors).
 *
 * File descriptors handed to luaposix are always harness-owned (pipes, socketpairs, temp files,
 * ptys created for this input); every fd opened during an input is closed afterwards.
 */
#ifndef LP_FUZZ_H
#define LP_FUZZ_H

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <linux/close_range.h>

#include <lua.h>
#include <lauxlib.h>
#include <lualib.h>

/* ---- input decoder --------------------------------------------------------------------- */
typedef struct {
	const uint8_t *d;
	size_t n;
} lp_in;

static inline int lp_empty(lp_in *in) { return in->n == 0; }

static inline uint8_t lp_u8(lp_in *in)
{
	if (!in->n) return 0;
	in->n--;
	return *in->d++;
}

static inline uint64_t lp_u64(lp_in *in, int nbytes)
{
	uint64_t v = 0;
	for (int i = 0; i < nbytes; i++) v = (v << 8) | lp_u8(in);
	return v;
}

static inline unsigned lp_pick(lp_in *in, unsigned n) { return n ? lp_u8(in) % n : 0; }

/* A length-prefixed byte string (may contain NULs); returns a pointer into the input. */
static inline const char *lp_bytes(lp_in *in, size_t *len)
{
	size_t want = lp_u8(in);
	if (want == 255) want = (size_t)lp_u64(in, 2);
	if (want > in->n) want = in->n;
	const char *p = (const char *)in->d;
	in->d += want;
	in->n -= want;
	*len = want;
	return p;
}

/* An "interesting" Lua integer: boundary values, small values, or raw 64-bit values. */
static inline lua_Integer lp_int(lp_in *in)
{
	static const lua_Integer special[] = {
		0, 1, -1, 2, 3, 7, 8, 16, 255, 256, 1024, 4096, 65535, 65536,
		INT_MAX, INT_MIN, (lua_Integer)INT_MAX + 1, (lua_Integer)UINT32_MAX,
		LLONG_MAX, LLONG_MIN, LLONG_MAX - 1, LLONG_MIN + 1,
	};
	switch (lp_u8(in) % 4) {
	case 0: return special[lp_pick(in, sizeof special / sizeof special[0])];
	case 1: return (int8_t)lp_u8(in);
	case 2: return (int16_t)lp_u64(in, 2);
	default: return (lua_Integer)lp_u64(in, 8);
	}
}

/* ---- Lua value builders ---------------------------------------------------------------- */
static void lp_push_any(lua_State *L, lp_in *in, const char *const *keys, int depth);

static inline void lp_push_string(lua_State *L, lp_in *in)
{
	size_t len;
	const char *p = lp_bytes(in, &len);
	lua_pushlstring(L, p, len);
}

/* A table whose string keys come from `keys` (the field names the binding reads), plus a few
 * integer keys; values are arbitrary. */
static inline void lp_push_table(lua_State *L, lp_in *in, const char *const *keys, int depth)
{
	int nkeys = 0;
	while (keys && keys[nkeys]) nkeys++;
	int n = lp_u8(in) % 12;
	lua_createtable(L, 0, n);
	for (int i = 0; i < n && !lp_empty(in); i++) {
		uint8_t k = lp_u8(in);
		if (nkeys && k < 200)
			lua_pushstring(L, keys[k % nkeys]);
		else
			lua_pushinteger(L, lp_int(in));
		lp_push_any(L, in, keys, depth - 1);
		lua_rawset(L, -3);
	}
}

/* An arbitrary Lua value (nil/boolean/integer/number/string/table). */
static void lp_push_any(lua_State *L, lp_in *in, const char *const *keys, int depth)
{
	uint8_t t = lp_u8(in) % 10;
	if (depth <= 0 && t >= 8) t = 2;
	switch (t) {
	case 0: lua_pushnil(L); break;
	case 1: lua_pushboolean(L, lp_u8(in) & 1); break;
	case 2: case 3: case 4: lua_pushinteger(L, lp_int(in)); break;
	case 5: lua_pushnumber(L, (lua_Number)lp_int(in) / ((lp_u8(in) & 7) + 1)); break;
	case 6: case 7: lp_push_string(L, in); break;
	default: lp_push_table(L, in, keys, depth); break;
	}
}

/* Mostly an integer, sometimes nil (omitted optional argument) or another type. */
static inline void lp_push_intish(lua_State *L, lp_in *in)
{
	uint8_t t = lp_u8(in);
	if (t < 200) lua_pushinteger(L, lp_int(in));
	else if (t < 230) lua_pushnil(L);
	else lp_push_any(L, in, NULL, 1);
}

/* Mostly a string, sometimes another type. */
static inline void lp_push_stringish(lua_State *L, lp_in *in)
{
	if (lp_u8(in) < 230) lp_push_string(L, in);
	else lp_push_any(L, in, NULL, 1);
}

/* ---- Lua state ------------------------------------------------------------------------- */
/* Embedding allocator: refuses single allocations above 64 MiB so a fuzzed size (e.g. a huge read
 * count) becomes a Lua memory error that pcall catches, as it would in any embedding with a bounded
 * allocator, instead of an out-of-memory abort of the fuzzer. */
#define LP_ALLOC_MAX ((size_t)64 << 20)
static void *lp_alloc(void *ud, void *ptr, size_t osize, size_t nsize)
{
	(void)ud; (void)osize;
	if (nsize == 0) { free(ptr); return NULL; }
	if (nsize > LP_ALLOC_MAX) return NULL;
	return realloc(ptr, nsize);
}

static inline lua_State *lp_newstate(void)
{
	lua_State *L = lua_newstate(lp_alloc, NULL);
	if (L) luaL_openlibs(L);
	return L;
}

/* Load a posix module with its public opener; leaves the module table at the returned index. */
static inline int lp_require(lua_State *L, const char *name, lua_CFunction open)
{
	luaL_requiref(L, name, open, 0);
	return lua_gettop(L);
}

/* Call mod[fn] with the `nargs` values on top of the stack (pushed AFTER lp_begin). */
static inline int lp_begin(lua_State *L, int mod, const char *fn)
{
	int base = lua_gettop(L);
	lua_getfield(L, mod, fn);
	return base;
}

static inline int lp_call(lua_State *L, int base)
{
	int nargs = lua_gettop(L) - base - 1;
	int rc = lua_pcall(L, nargs, LUA_MULTRET, 0);
	return rc;
}

static inline void lp_end(lua_State *L, int base) { lua_settop(L, base); }

/* ---- fd hygiene ------------------------------------------------------------------------ */
#define LP_MAXFD 1024
typedef struct { unsigned char open[LP_MAXFD]; } lp_fdsnap;

static inline void lp_fd_snapshot(lp_fdsnap *s)
{
	for (int fd = 0; fd < LP_MAXFD; fd++)
		s->open[fd] = fcntl(fd, F_GETFD) != -1;
}

/* Close every fd opened since the snapshot. */
static inline void lp_fd_restore(const lp_fdsnap *s)
{
	for (int fd = 0; fd < LP_MAXFD; fd++)
		if (!s->open[fd] && fcntl(fd, F_GETFD) != -1)
			close(fd);
	/* the fuzzer never owns fds this high; F_DUPFD-style calls may have created some */
	close_range(LP_MAXFD, ~0U, 0);
}

/* A per-process scratch directory under $TMPDIR (default /tmp). */
static inline const char *lp_scratch(void)
{
	static char dir[PATH_MAX];
	if (!dir[0]) {
		const char *t = getenv("TMPDIR");
		snprintf(dir, sizeof dir, "%s/lpfuzzXXXXXX", (t && *t) ? t : "/tmp");
		if (!mkdtemp(dir)) { perror("mkdtemp"); abort(); }
	}
	return dir;
}

#endif
