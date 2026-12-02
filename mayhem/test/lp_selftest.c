/* lp_selftest — a Lua 5.4 interpreter with every luaposix C module registered in package.preload,
 * so mayhem/test/selftest.lua can `require "posix.<module>"` against the luaposix code built from
 * this tree. Usage: lp_selftest script.lua */
#include <stdio.h>
#include <lua.h>
#include <lauxlib.h>
#include <lualib.h>

int luaopen_posix_ctype(lua_State *L);
int luaopen_posix_dirent(lua_State *L);
int luaopen_posix_errno(lua_State *L);
int luaopen_posix_fcntl(lua_State *L);
int luaopen_posix_fnmatch(lua_State *L);
int luaopen_posix_glob(lua_State *L);
int luaopen_posix_grp(lua_State *L);
int luaopen_posix_libgen(lua_State *L);
int luaopen_posix_poll(lua_State *L);
int luaopen_posix_pwd(lua_State *L);
int luaopen_posix_sched(lua_State *L);
int luaopen_posix_signal(lua_State *L);
int luaopen_posix_stdio(lua_State *L);
int luaopen_posix_stdlib(lua_State *L);
int luaopen_posix_sys_msg(lua_State *L);
int luaopen_posix_sys_resource(lua_State *L);
int luaopen_posix_sys_socket(lua_State *L);
int luaopen_posix_sys_stat(lua_State *L);
int luaopen_posix_sys_statvfs(lua_State *L);
int luaopen_posix_sys_time(lua_State *L);
int luaopen_posix_sys_times(lua_State *L);
int luaopen_posix_sys_utsname(lua_State *L);
int luaopen_posix_sys_wait(lua_State *L);
int luaopen_posix_syslog(lua_State *L);
int luaopen_posix_termio(lua_State *L);
int luaopen_posix_time(lua_State *L);
int luaopen_posix_unistd(lua_State *L);
int luaopen_posix_utime(lua_State *L);

static const luaL_Reg mods[] = {
	{"posix.ctype", luaopen_posix_ctype},
	{"posix.dirent", luaopen_posix_dirent},
	{"posix.errno", luaopen_posix_errno},
	{"posix.fcntl", luaopen_posix_fcntl},
	{"posix.fnmatch", luaopen_posix_fnmatch},
	{"posix.glob", luaopen_posix_glob},
	{"posix.grp", luaopen_posix_grp},
	{"posix.libgen", luaopen_posix_libgen},
	{"posix.poll", luaopen_posix_poll},
	{"posix.pwd", luaopen_posix_pwd},
	{"posix.sched", luaopen_posix_sched},
	{"posix.signal", luaopen_posix_signal},
	{"posix.stdio", luaopen_posix_stdio},
	{"posix.stdlib", luaopen_posix_stdlib},
	{"posix.sys.msg", luaopen_posix_sys_msg},
	{"posix.sys.resource", luaopen_posix_sys_resource},
	{"posix.sys.socket", luaopen_posix_sys_socket},
	{"posix.sys.stat", luaopen_posix_sys_stat},
	{"posix.sys.statvfs", luaopen_posix_sys_statvfs},
	{"posix.sys.time", luaopen_posix_sys_time},
	{"posix.sys.times", luaopen_posix_sys_times},
	{"posix.sys.utsname", luaopen_posix_sys_utsname},
	{"posix.sys.wait", luaopen_posix_sys_wait},
	{"posix.syslog", luaopen_posix_syslog},
	{"posix.termio", luaopen_posix_termio},
	{"posix.time", luaopen_posix_time},
	{"posix.unistd", luaopen_posix_unistd},
	{"posix.utime", luaopen_posix_utime},
	{NULL, NULL}
};

int main(int argc, char **argv)
{
	if (argc < 2) { fprintf(stderr, "usage: %s script.lua\n", argv[0]); return 2; }
	lua_State *L = luaL_newstate();
	luaL_openlibs(L);
	luaL_getsubtable(L, LUA_REGISTRYINDEX, LUA_PRELOAD_TABLE);
	for (const luaL_Reg *m = mods; m->name; m++) {
		lua_pushcfunction(L, m->func);
		lua_setfield(L, -2, m->name);
	}
	lua_pop(L, 1);
	if (luaL_dofile(L, argv[1]) != LUA_OK) {
		fprintf(stderr, "lp_selftest: %s\n", lua_tostring(L, -1));
		lua_close(L);
		return 1;
	}
	lua_close(L);
	return 0;
}
