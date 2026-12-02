/* String-input helpers: posix.libgen basename/dirname, posix.fnmatch, posix.glob, posix.stdlib
 * realpath/setenv/getenv/mkstemp/mkdtemp. Strings may contain NULs or be empty. Paths that create
 * files (mkstemp/mkdtemp templates, glob patterns) are confined to a per-process scratch directory
 * that is emptied after every input; setenv names carry the LPFUZZ_ prefix and are unset afterwards. */
#include "lp_fuzz.h"
#include <dirent.h>
#include <glob.h>
#include <sys/stat.h>

int luaopen_posix_libgen(lua_State *L);
int luaopen_posix_fnmatch(lua_State *L);
int luaopen_posix_glob(lua_State *L);
int luaopen_posix_stdlib(lua_State *L);

extern char **environ;

/* scratch/t/ + fuzzed component with '/' mapped to '_' (stays inside the scratch dir) */
static void push_scratch_path(lua_State *L, lp_in *in, const char *dir)
{
	size_t len;
	const char *p = lp_bytes(in, &len);
	luaL_Buffer b;
	luaL_buffinit(L, &b);
	luaL_addstring(&b, dir);
	luaL_addchar(&b, '/');
	for (size_t i = 0; i < len; i++) luaL_addchar(&b, p[i] == '/' ? '_' : p[i]);
	luaL_pushresult(&b);
}

static void clean_dir(const char *dir)
{
	DIR *d = opendir(dir);
	if (!d) return;
	struct dirent *e;
	char p[PATH_MAX * 2];
	while ((e = readdir(d))) {
		if (!strcmp(e->d_name, ".") || !strcmp(e->d_name, "..")) continue;
		snprintf(p, sizeof p, "%s/%s", dir, e->d_name);
		if (unlink(p) != 0) rmdir(p);
	}
	closedir(d);
}

static void clean_env(void)
{
	for (int again = 1; again;) {
		again = 0;
		for (char **e = environ; e && *e; e++)
			if (!strncmp(*e, "LPFUZZ_", 7)) {
				char name[512];
				size_t n = strcspn(*e, "=");
				if (n >= sizeof name) n = sizeof name - 1;
				memcpy(name, *e, n);
				name[n] = 0;
				if (unsetenv(name) == 0) { again = 1; break; }
			}
	}
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	lp_in in = { data, size };
	lp_fdsnap snap;
	lp_fd_snapshot(&snap);
	static char dir[PATH_MAX];
	if (!dir[0]) { snprintf(dir, sizeof dir, "%s/t", lp_scratch()); mkdir(dir, 0700); }

	lua_State *L = lp_newstate();
	int G = lp_require(L, "posix.libgen", luaopen_posix_libgen);
	int N = lp_require(L, "posix.fnmatch", luaopen_posix_fnmatch);
	int B = lp_require(L, "posix.glob", luaopen_posix_glob);
	int S = lp_require(L, "posix.stdlib", luaopen_posix_stdlib);

	for (int ops = 0; ops < 16 && !lp_empty(&in); ops++) {
		int base;
		switch (lp_u8(&in) % 9) {
		case 0:            /* basename / dirname(s) */
			base = lp_begin(L, G, (lp_u8(&in) & 1) ? "basename" : "dirname");
			lp_push_stringish(L, &in);
			break;
		case 1: case 2:    /* fnmatch(pattern, string [, flags]) */
			base = lp_begin(L, N, "fnmatch");
			lp_push_stringish(L, &in);
			lp_push_stringish(L, &in);
			if (lp_u8(&in) & 1) lp_push_intish(L, &in);
			break;
		case 3:            /* glob(scratch pattern [, flags]) */
			base = lp_begin(L, B, "glob");
			push_scratch_path(L, &in, dir);
			/* luaposix documents flags as an OR of GLOB_ERR|GLOB_MARK|GLOB_NOCHECK only; other
			 * bits (GLOB_ALTDIRFUNC, GLOB_DOOFFS, GLOB_APPEND) break glob(3)'s preconditions. */
			if (lp_u8(&in) & 1)
				lua_pushinteger(L, lp_u8(&in) & (GLOB_ERR | GLOB_MARK | GLOB_NOCHECK));
			break;
		case 4:            /* realpath(s) — read-only */
			base = lp_begin(L, S, "realpath");
			lp_push_stringish(L, &in);
			break;
		case 5: {          /* setenv(LPFUZZ_name, value|nil [, overwrite]) */
			size_t len;
			const char *p = lp_bytes(&in, &len);
			base = lp_begin(L, S, "setenv");
			lua_pushstring(L, "LPFUZZ_");
			lua_pushlstring(L, p, len);
			lua_concat(L, 2);
			if (lp_u8(&in) < 220) lp_push_stringish(L, &in); else lua_pushnil(L);
			if (lp_u8(&in) & 1) lp_push_any(L, &in, NULL, 0);
			break;
		}
		case 6: {          /* getenv(LPFUZZ_name) / getenv() */
			base = lp_begin(L, S, "getenv");
			if (lp_u8(&in) & 1) {
				size_t len;
				const char *p = lp_bytes(&in, &len);
				lua_pushstring(L, "LPFUZZ_");
				lua_pushlstring(L, p, len);
				lua_concat(L, 2);
			}
			break;
		}
		default:           /* mkstemp / mkdtemp(scratch template) */
			base = lp_begin(L, S, (lp_u8(&in) & 1) ? "mkstemp" : "mkdtemp");
			push_scratch_path(L, &in, dir);
			break;
		}
		lp_call(L, base);
		lp_end(L, base);
	}
	lua_close(L);
	lp_fd_restore(&snap);
	clean_dir(dir);
	clean_env();
	return 0;
}
