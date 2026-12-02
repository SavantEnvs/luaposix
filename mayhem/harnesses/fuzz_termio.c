/* posix.termio: termios tables -> struct termios (flags, speeds, cc[] over NCCS) via tcsetattr,
 * tcgetattr, winsize tables via tcsetwinsize/tcgetwinsize, and tcflush/tcflow, on a fresh pty pair
 * per input (plus a pipe, which exercises the ENOTTY paths). tcdrain/tcsendbreak are left out: they
 * can wait on the line. */
#include "lp_fuzz.h"

int luaopen_posix_termio(lua_State *L);

static const char *const tio_keys[] = { "iflag", "oflag", "cflag", "lflag", "ispeed", "ospeed",
	"cc", NULL };
static const char *const ws_keys[] = { "ws_row", "ws_col", "ws_xpixel", "ws_ypixel", NULL };

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	lp_in in = { data, size };
	lp_fdsnap snap;
	lp_fd_snapshot(&snap);

	int fds[4] = { -1, -1, -1, -1 };
	int m = posix_openpt(O_RDWR | O_NOCTTY | O_NONBLOCK | O_CLOEXEC);
	if (m >= 0 && grantpt(m) == 0 && unlockpt(m) == 0) {
		const char *sn = ptsname(m);
		fds[0] = m;
		if (sn) fds[1] = open(sn, O_RDWR | O_NOCTTY | O_NONBLOCK | O_CLOEXEC);
	}
	pipe2(fds + 2, O_NONBLOCK | O_CLOEXEC);

	lua_State *L = lp_newstate();
	int T = lp_require(L, "posix.termio", luaopen_posix_termio);

	for (int ops = 0; ops < 12 && !lp_empty(&in); ops++) {
		int base, fd = fds[lp_pick(&in, 4)];
		switch (lp_u8(&in) % 6) {
		case 0: case 1: {  /* tcsetattr(fd, act, termios) */
			base = lp_begin(L, T, "tcsetattr");
			lua_pushinteger(L, fd);
			lp_push_intish(L, &in);
			if (lp_u8(&in) > 245) { lp_push_any(L, &in, tio_keys, 2); break; }
			lua_newtable(L);
			int n = lp_u8(&in) % 8;
			for (int i = 0; i < n && !lp_empty(&in); i++) {
				int k = lp_pick(&in, 7);
				if (k == 6) {
					lua_newtable(L);
					int c = lp_u8(&in) % 40;
					for (int j = 0; j < c && !lp_empty(&in); j++) {
						lua_pushinteger(L, (lp_u8(&in) < 240) ? (lua_Integer)(lp_u8(&in) % 34) : lp_int(&in));
						lp_push_intish(L, &in);
						lua_rawset(L, -3);
					}
				} else
					lp_push_intish(L, &in);
				lua_setfield(L, -2, tio_keys[k]);
			}
			break;
		}
		case 2:            /* tcgetattr(fd) */
			base = lp_begin(L, T, "tcgetattr");
			lua_pushinteger(L, fd);
			break;
		case 3:            /* tcsetwinsize(fd, winsize) */
			base = lp_begin(L, T, "tcsetwinsize");
			lua_pushinteger(L, fd);
			if (lp_u8(&in) > 245) { lp_push_any(L, &in, ws_keys, 2); break; }
			lua_newtable(L);
			for (int k = 0; k < 4; k++)
				if (lp_u8(&in) & 1) { lp_push_intish(L, &in); lua_setfield(L, -2, ws_keys[k]); }
			break;
		case 4:            /* tcgetwinsize(fd) */
			base = lp_begin(L, T, "tcgetwinsize");
			lua_pushinteger(L, fd);
			break;
		default:           /* tcflush / tcflow(fd, n) */
			base = lp_begin(L, T, (lp_u8(&in) & 1) ? "tcflush" : "tcflow");
			lua_pushinteger(L, fd);
			lp_push_intish(L, &in);
			break;
		}
		lp_call(L, base);
		lp_end(L, base);
	}
	lua_close(L);
	lp_fd_restore(&snap);
	return 0;
}
