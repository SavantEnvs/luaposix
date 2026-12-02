/* posix.unistd write/read/lseek/ftruncate + posix.errno on harness-owned fds.
 * Reaches Pwrite's nbytes/offset bounds logic (upstream fix 6a4a477225) with nbytes and offset
 * chosen independently of #buf, including negative, huge and nil values. */
#include "lp_fuzz.h"

int luaopen_posix_unistd(lua_State *L);
int luaopen_posix_errno(lua_State *L);

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	lp_in in = { data, size };
	lp_fdsnap snap;
	lp_fd_snapshot(&snap);

	int fds[4] = { -1, -1, -1, -1 }, p[2];
	if (pipe2(p, O_NONBLOCK | O_CLOEXEC) == 0) { fds[0] = p[0]; fds[1] = p[1]; }
	fds[2] = open("/dev/null", O_RDWR | O_CLOEXEC);
	char path[PATH_MAX];
	snprintf(path, sizeof path, "%s/fileXXXXXX", lp_scratch());
	fds[3] = mkstemp(path);
	if (fds[3] >= 0) unlink(path);

	lua_State *L = lp_newstate();
	int U = lp_require(L, "posix.unistd", luaopen_posix_unistd);
	int E = lp_require(L, "posix.errno", luaopen_posix_errno);

	for (int ops = 0; ops < 16 && !lp_empty(&in); ops++) {
		int base, fd = fds[lp_pick(&in, 4)];
		switch (lp_u8(&in) % 6) {
		case 0: case 1: {  /* write(fd, buf [, nbytes [, offset]]) */
			int nargs = 2 + lp_pick(&in, 3);
			base = lp_begin(L, U, "write");
			lua_pushinteger(L, fd);
			lp_push_stringish(L, &in);
			if (nargs > 2) lp_push_intish(L, &in);
			if (nargs > 3) lp_push_intish(L, &in);
			break;
		}
		case 2:            /* read(fd, count) */
			base = lp_begin(L, U, "read");
			lua_pushinteger(L, fd);
			lp_push_intish(L, &in);
			break;
		case 3:            /* lseek(fd, offset, whence) */
			base = lp_begin(L, U, "lseek");
			lua_pushinteger(L, fd);
			lp_push_intish(L, &in);
			lp_push_intish(L, &in);
			break;
		case 4:            /* ftruncate(tmpfile, length) */
			base = lp_begin(L, U, "ftruncate");
			lua_pushinteger(L, fds[3]);
			lp_push_intish(L, &in);
			break;
		default:           /* errno([n]) / set_errno(n) */
			if (lp_u8(&in) & 1) {
				base = lp_begin(L, E, "errno");
				if (lp_u8(&in) & 1) lp_push_intish(L, &in);
			} else {
				base = lp_begin(L, E, "set_errno");
				lp_push_intish(L, &in);
			}
			break;
		}
		lp_call(L, base);
		lp_end(L, base);
	}
	lua_close(L);
	lp_fd_restore(&snap);
	return 0;
}
