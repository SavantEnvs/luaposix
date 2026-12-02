/* posix.fcntl + posix.sys.stat: fcntl command dispatch (allow-listed commands whose third argument
 * is an int or a flock table) including flock table <-> struct flock marshalling, posix_fadvise,
 * open() of a scratch file with fuzzed flags/mode, fstat/stat/lstat (pushstat) and the S_IS*
 * predicates. Commands that take a pointer as an int, or that could wait, are not offered. */
#include "lp_fuzz.h"

int luaopen_posix_fcntl(lua_State *L);
int luaopen_posix_sys_stat(lua_State *L);

static const char *const fl_keys[] = { "l_type", "l_whence", "l_start", "l_len", "l_pid", NULL };
static const char *const is_fns[] = { "S_ISBLK", "S_ISCHR", "S_ISDIR", "S_ISFIFO", "S_ISLNK",
	"S_ISREG", "S_ISSOCK" };

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	static const int cmds[] = { F_DUPFD, F_DUPFD_CLOEXEC, F_GETFD, F_SETFD, F_GETFL, F_SETFL,
		F_GETLK, F_SETLK, F_GETPIPE_SZ, F_SETPIPE_SZ };
	lp_in in = { data, size };
	lp_fdsnap snap;
	lp_fd_snapshot(&snap);

	char file[PATH_MAX], opath[PATH_MAX];
	snprintf(file, sizeof file, "%s/file", lp_scratch());
	snprintf(opath, sizeof opath, "%s/opened", lp_scratch());
	int fds[3] = { -1, -1, -1 };
	fds[0] = open(file, O_RDWR | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
	if (fds[0] >= 0 && write(fds[0], "luaposix", 8) < 0) { /* best effort content */ }
	pipe2(fds + 1, O_NONBLOCK | O_CLOEXEC);

	lua_State *L = lp_newstate();
	int F = lp_require(L, "posix.fcntl", luaopen_posix_fcntl);
	int S = lp_require(L, "posix.sys.stat", luaopen_posix_sys_stat);

	for (int ops = 0; ops < 16 && !lp_empty(&in); ops++) {
		int base, fd = fds[lp_pick(&in, 3)];
		switch (lp_u8(&in) % 7) {
		case 0: case 1: {  /* fcntl(fd, cmd, arg|flock) */
			int cmd = cmds[lp_pick(&in, sizeof cmds / sizeof cmds[0])];
			base = lp_begin(L, F, "fcntl");
			lua_pushinteger(L, fd);
			lua_pushinteger(L, cmd);
			if ((cmd == F_GETLK || cmd == F_SETLK) && lp_u8(&in) < 240) {
				lua_newtable(L);
				for (int k = 0; k < 5; k++)
					if (lp_u8(&in) & 1) { lp_push_intish(L, &in); lua_setfield(L, -2, fl_keys[k]); }
			} else if (lp_u8(&in) < 240)
				lp_push_intish(L, &in);
			else
				lp_push_any(L, &in, fl_keys, 1);
			break;
		}
		case 2:            /* posix_fadvise(fd, offset, len, advice) */
			base = lp_begin(L, F, "posix_fadvise");
			lua_pushinteger(L, fd);
			lp_push_intish(L, &in);
			lp_push_intish(L, &in);
			lp_push_intish(L, &in);
			break;
		case 3:            /* open(scratch path, flags [, mode]) */
			base = lp_begin(L, F, "open");
			lua_pushstring(L, opath);
			lp_push_intish(L, &in);
			if (lp_u8(&in) & 1) lp_push_intish(L, &in);
			break;
		case 4:            /* fstat(fd [, field]) */
			base = lp_begin(L, S, "fstat");
			lua_pushinteger(L, fd);
			break;
		case 5:            /* stat/lstat(path) — read-only on any path */
			base = lp_begin(L, S, (lp_u8(&in) & 1) ? "stat" : "lstat");
			if (lp_u8(&in) & 1) lua_pushstring(L, file); else lp_push_stringish(L, &in);
			break;
		default:           /* S_IS*(mode) */
			base = lp_begin(L, S, is_fns[lp_pick(&in, 7)]);
			lp_push_intish(L, &in);
			break;
		}
		lp_call(L, base);
		lp_end(L, base);
	}
	lua_close(L);
	lp_fd_restore(&snap);
	unlink(opath);
	return 0;
}
