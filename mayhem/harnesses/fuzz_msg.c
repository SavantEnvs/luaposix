/* posix.sys.msg: msgrcv (fuzzed buffer size, type and MSG_NOERROR) and msgctl IPC_STAT/IPC_SET
 * (msqid tables <-> struct msqid_ds) on a private SysV queue created for this input and removed
 * afterwards. IPC_NOWAIT is always set so nothing blocks.
 *
 * posix.sys.msg.msgsnd is NOT called: at this upstream revision every msgsnd call reads past its
 * buffer whatever the arguments (Pmsgsnd passes sizeof(long) + #text as msgsz, but msgsz is the
 * size of mtext alone, so msgsnd(2) reads 8 bytes beyond the lalloc'd msgbuf — ASan reports a
 * heap-buffer-overflow on the very first call, even msgsnd(id, 0, "")). Calling it would crash
 * every input before msgrcv/msgctl are reached. Instead the harness queues the fuzzed messages
 * itself with a correctly sized msgsnd(2), so msgrcv has data to copy out. */
#include "lp_fuzz.h"
#include <sys/ipc.h>
#include <sys/msg.h>

int luaopen_posix_sys_msg(lua_State *L);

static const char *const perm_keys[] = { "uid", "gid", "mode", NULL };

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	lp_in in = { data, size };
	int id = msgget(IPC_PRIVATE, IPC_CREAT | 0600);

	/* queue up to 4 fuzzed messages (type, text) */
	int nmsg = lp_u8(&in) % 5;
	for (int i = 0; i < nmsg && id >= 0; i++) {
		struct { long mtype; char mtext[512]; } m;
		size_t len;
		const char *p = lp_bytes(&in, &len);
		if (len > sizeof m.mtext) len = sizeof m.mtext;
		m.mtype = 1 + (lp_u8(&in) % 4);
		memcpy(m.mtext, p, len);
		msgsnd(id, &m, len, IPC_NOWAIT);
	}

	lua_State *L = lp_newstate();
	int M = lp_require(L, "posix.sys.msg", luaopen_posix_sys_msg);

	for (int ops = 0; ops < 16 && !lp_empty(&in); ops++) {
		int base;
		switch (2 + lp_u8(&in) % 3) {
		case 2:            /* msgrcv(id, size, type, flags|IPC_NOWAIT) */
			base = lp_begin(L, M, "msgrcv");
			lua_pushinteger(L, id);
			lp_push_intish(L, &in);
			lp_push_intish(L, &in);
			lua_pushinteger(L, (lp_u8(&in) & 1) ? (IPC_NOWAIT | MSG_NOERROR) : IPC_NOWAIT);
			break;
		case 3:            /* msgctl(id, IPC_STAT) */
			base = lp_begin(L, M, "msgctl");
			lua_pushinteger(L, id);
			lua_pushinteger(L, IPC_STAT);
			break;
		default: {         /* msgctl(id, IPC_SET, {msg_qbytes=, msg_perm={uid,gid,mode}}) */
			base = lp_begin(L, M, "msgctl");
			lua_pushinteger(L, id);
			lua_pushinteger(L, IPC_SET);
			if (lp_u8(&in) > 245) { lp_push_any(L, &in, perm_keys, 2); break; }
			lua_newtable(L);
			if (lp_u8(&in) & 1) { lp_push_intish(L, &in); lua_setfield(L, -2, "msg_qbytes"); }
			if (lp_u8(&in) & 1) {
				lua_newtable(L);
				for (int k = 0; k < 3; k++)
					if (lp_u8(&in) & 1) { lp_push_intish(L, &in); lua_setfield(L, -2, perm_keys[k]); }
				lua_setfield(L, -2, "msg_perm");
			}
			if (lp_u8(&in) > 250) { lp_push_any(L, &in, NULL, 1); lua_setfield(L, -2, "bogus"); }
			break;
		}
		}
		lp_call(L, base);
		lp_end(L, base);
	}
	lua_close(L);
	if (id >= 0) msgctl(id, IPC_RMID, NULL);
	return 0;
}
