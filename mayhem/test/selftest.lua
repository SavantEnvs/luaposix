-- Known-answer tests for the luaposix C modules (run by mayhem/test.sh through lp_selftest).
-- Each check prints "ok <n> <name>" or "not ok <n> <name>: <detail>" (TAP style); test.sh counts them.
-- The cases follow upstream's spec/*.yaml examples where those are deterministic.

local n = 0
local function check(name, fn)
  n = n + 1
  local ok, err = pcall(fn)
  if ok then
    print(("ok %d %s"):format(n, name))
  else
    print(("not ok %d %s: %s"):format(n, name, tostring(err)))
  end
end
local function eq(a, b, what)
  if a ~= b then
    error(("%s: expected %s, got %s"):format(what or "value", tostring(b), tostring(a)), 2)
  end
end
local function skip(name, why)
  n = n + 1
  print(("ok %d %s # SKIP %s"):format(n, name, why))
end

local unistd  = require "posix.unistd"
local errno   = require "posix.errno"
local libgen  = require "posix.libgen"
local fnmatch = require "posix.fnmatch"
local ptime   = require "posix.time"
local stdlib  = require "posix.stdlib"
local poll    = require "posix.poll"
local socket  = require "posix.sys.socket"
local fcntl   = require "posix.fcntl"
local stat    = require "posix.sys.stat"
local glob    = require "posix.glob"
local msg     = require "posix.sys.msg"
local termio  = require "posix.termio"
local ctype   = require "posix.ctype"

-- unistd write/read ---------------------------------------------------------------------------
check("write whole buffer to a pipe and read it back", function()
  local r, w = unistd.pipe()
  eq(unistd.write(w, "hello world"), 11, "write")
  eq(unistd.read(r, 64), "hello world", "read")
  unistd.close(r); unistd.close(w)
end)

check("write nbytes from an offset", function()
  local r, w = unistd.pipe()
  eq(unistd.write(w, "hello", 3, 1), 3, "write")
  eq(unistd.read(r, 64), "ell", "read")
  unistd.close(r); unistd.close(w)
end)

check("write the tail of a buffer with nil nbytes", function()
  local r, w = unistd.pipe()
  eq(unistd.write(w, "abcdef", nil, 3), 3, "write")
  eq(unistd.read(r, 64), "def", "read")
  unistd.close(r); unistd.close(w)
end)

check("write past the end of the buffer is rejected", function()
  local r, w = unistd.pipe()
  local ok, err, code = unistd.write(w, "hello", 9, 1)
  eq(ok, nil, "result")
  eq(err, "write: invalid attempt to access offset 10 in a buffer of length 5", "message")
  eq(code, errno.EINVAL, "errno")
  unistd.close(r); unistd.close(w)
end)

check("write with zero nbytes writes nothing", function()
  local r, w = unistd.pipe()
  eq(unistd.write(w, "hello", 0), 0, "write")
  unistd.close(r); unistd.close(w)
end)

check("lseek and ftruncate a temp file", function()
  local fd, path = stdlib.mkstemp("/tmp/lpselftestXXXXXX")
  os.remove(path)
  eq(unistd.write(fd, "0123456789"), 10, "write")
  eq(unistd.lseek(fd, 2, unistd.SEEK_SET), 2, "lseek")
  eq(unistd.read(fd, 3), "234", "read")
  eq(unistd.ftruncate(fd, 4), 0, "ftruncate")
  eq(unistd.lseek(fd, 0, unistd.SEEK_END), 4, "size")
  unistd.close(fd)
end)

check("errno returns message and number", function()
  local m, e = errno.errno(errno.ENOENT)
  eq(m, "No such file or directory", "message")
  eq(e, errno.ENOENT, "number")
end)

-- libgen / fnmatch / glob ------------------------------------------------------------------
check("basename", function()
  eq(libgen.basename("/usr/lib/liblua.a"), "liblua.a")
  eq(libgen.basename("/"), "/")
end)
check("dirname", function()
  eq(libgen.dirname("/usr/lib/liblua.a"), "/usr/lib")
  eq(libgen.dirname("file"), ".")
end)
check("fnmatch", function()
  eq(fnmatch.fnmatch("*.c", "posix.c"), 0, "match")
  eq(fnmatch.fnmatch("*.c", "posix.h"), fnmatch.FNM_NOMATCH, "nomatch")
  eq(fnmatch.fnmatch("*", ".hidden", fnmatch.FNM_PERIOD), fnmatch.FNM_NOMATCH, "FNM_PERIOD")
end)
check("glob in a temp dir", function()
  local d = stdlib.mkdtemp("/tmp/lpglobXXXXXX")
  for _, f in ipairs { "a.lua", "b.lua", "c.txt" } do
    local fd = fcntl.open(d .. "/" .. f, fcntl.O_CREAT + fcntl.O_WRONLY, 384)
    unistd.close(fd)
  end
  local g = glob.glob(d .. "/*.lua", 0)
  table.sort(g)
  eq(#g, 2, "count")
  eq(g[1], d .. "/a.lua", "first")
  eq(g[2], d .. "/b.lua", "second")
  for _, f in ipairs { "a.lua", "b.lua", "c.txt" } do os.remove(d .. "/" .. f) end
  unistd.rmdir(d)
end)

-- time ---------------------------------------------------------------------------------------
check("strftime of a PosixTm", function()
  eq(ptime.strftime("%Y-%m-%d %H:%M:%S", { tm_year = 120, tm_mon = 0, tm_mday = 2, tm_hour = 3,
     tm_min = 4, tm_sec = 5 }), "2020-01-02 03:04:05")
end)
check("strptime parses fields", function()
  local tm, rest = ptime.strptime("2020-01-02 03:04", "%Y-%m-%d %H:%M")
  eq(tm.tm_year, 120, "year"); eq(tm.tm_mon, 0, "mon"); eq(tm.tm_mday, 2, "mday")
  eq(tm.tm_hour, 3, "hour"); eq(tm.tm_min, 4, "min")
  eq(rest, 17, "next index")
end)
check("gmtime of the epoch", function()
  local tm = ptime.gmtime(86400 + 3661)
  eq(tm.tm_year, 70, "year"); eq(tm.tm_mday, 2, "mday"); eq(tm.tm_hour, 1, "hour")
  eq(tm.tm_min, 1, "min"); eq(tm.tm_sec, 1, "sec")
end)
check("mktime in UTC", function()
  stdlib.setenv("TZ", "UTC")
  ptime.tzset()
  eq(ptime.mktime { tm_year = 120, tm_mon = 0, tm_mday = 2, tm_hour = 0 }, 1577923200)
end)

-- stdlib ---------------------------------------------------------------------------------------
check("setenv / getenv round trip", function()
  stdlib.setenv("LP_SELFTEST", "value=1")
  eq(stdlib.getenv("LP_SELFTEST"), "value=1", "getenv")
  eq(stdlib.getenv().LP_SELFTEST, "value=1", "environ table")
  stdlib.setenv("LP_SELFTEST", nil)
  eq(stdlib.getenv("LP_SELFTEST"), nil, "unset")
end)
check("realpath", function()
  eq(stdlib.realpath("/usr/../usr/./lib"), "/usr/lib")
end)

-- poll -------------------------------------------------------------------------------------------
check("poll reports a readable pipe", function()
  local r, w = unistd.pipe()
  unistd.write(w, "x")
  local fds = { [r] = { events = { IN = true } }, [w] = { events = { OUT = true } } }
  eq(poll.poll(fds, 0), 2, "ready count")
  eq(fds[r].revents.IN, true, "IN")
  eq(fds[w].revents.OUT, true, "OUT")
  eq(poll.rpoll(r, 0), 1, "rpoll")
  unistd.close(r); unistd.close(w)
end)

-- socket -----------------------------------------------------------------------------------------
check("socketpair send / recv", function()
  local a, b = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM, 0)
  eq(socket.send(a, "ping"), 4, "send")
  eq(socket.recv(b, 16), "ping", "recv")
  unistd.close(a); unistd.close(b)
end)
check("getaddrinfo numeric host", function()
  local res = socket.getaddrinfo("127.0.0.1", "8080",
    { family = socket.AF_INET, socktype = socket.SOCK_STREAM, flags = socket.AI_NUMERICHOST })
  eq(res[1].family, socket.AF_INET, "family")
  eq(res[1].addr, "127.0.0.1", "addr")
  eq(res[1].port, 8080, "port")
end)
check("bind + getsockname on loopback", function()
  local s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, 0)
  eq(socket.bind(s, { family = socket.AF_INET, addr = "127.0.0.1", port = 0 }), 0, "bind")
  local sa = socket.getsockname(s)
  eq(sa.addr, "127.0.0.1", "addr")
  assert(sa.port > 0, "port assigned")
  unistd.close(s)
end)
check("setsockopt / getsockopt SO_RCVTIMEO", function()
  local s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, 0)
  eq(socket.setsockopt(s, socket.SOL_SOCKET, socket.SO_REUSEADDR, 1), 0, "set")
  eq(socket.getsockopt(s, socket.SOL_SOCKET, socket.SO_REUSEADDR), 1, "get")
  unistd.close(s)
end)

-- fcntl / stat -----------------------------------------------------------------------------------
check("fcntl F_SETLK / F_GETLK and fstat", function()
  local fd, path = stdlib.mkstemp("/tmp/lpselftestXXXXXX")
  eq(unistd.write(fd, "abc"), 3, "write")
  local lk = { l_type = fcntl.F_WRLCK, l_whence = unistd.SEEK_SET, l_start = 0, l_len = 0 }
  eq(fcntl.fcntl(fd, fcntl.F_SETLK, lk), 0, "setlk")
  local q = { l_type = fcntl.F_WRLCK, l_whence = unistd.SEEK_SET, l_start = 0, l_len = 0 }
  eq(fcntl.fcntl(fd, fcntl.F_GETLK, q), 0, "getlk")
  eq(q.l_type, fcntl.F_UNLCK, "own lock does not conflict")
  local st = stat.fstat(fd)
  eq(st.st_size, 3, "size")
  eq(stat.S_ISREG(st.st_mode) ~= 0, true, "S_ISREG")
  eq(stat.S_ISDIR(st.st_mode), 0, "S_ISDIR")
  unistd.close(fd)
  os.remove(path)
end)

-- termio -------------------------------------------------------------------------------------------
do
  local m = stdlib.openpt(fcntl.O_RDWR + fcntl.O_NOCTTY)
  if not m then
    skip("tcsetattr / tcgetattr on a pty", "no pty")
  else
    check("tcsetattr / tcgetattr on a pty", function()
      stdlib.grantpt(m); stdlib.unlockpt(m)
      local s = fcntl.open(stdlib.ptsname(m), fcntl.O_RDWR + fcntl.O_NOCTTY)
      local t = termio.tcgetattr(s)
      t.cc[termio.VMIN] = 7
      eq(termio.tcsetattr(s, termio.TCSANOW, t), 0, "set")
      eq(termio.tcgetattr(s).cc[termio.VMIN], 7, "VMIN")
      eq(termio.tcsetwinsize(s, { ws_row = 24, ws_col = 80, ws_xpixel = 0, ws_ypixel = 0 }), 0, "setwinsize")
      local ws = termio.tcgetwinsize(s)
      eq(ws.ws_row, 24, "rows"); eq(ws.ws_col, 80, "cols")
      unistd.close(s)
    end)
    unistd.close(m)
  end
end

-- sys.msg ---------------------------------------------------------------------------------------------
do
  local id = msg.msgget and msg.msgget(msg.IPC_PRIVATE, msg.IPC_CREAT + 384)
  if not id then
    skip("msgsnd / msgrcv round trip", "no SysV message queues")
  else
    check("msgsnd / msgrcv round trip", function()
      eq(msg.msgsnd(id, 42, "payload", msg.IPC_NOWAIT), 0, "msgsnd")
      local mtype, text = msg.msgrcv(id, 64, 0, msg.IPC_NOWAIT)
      eq(mtype, 42, "mtype")
      eq(text, "payload", "text")
    end)
    msg.msgctl(id, msg.IPC_RMID)
  end
end

-- ctype ---------------------------------------------------------------------------------------------
check("ctype predicates", function()
  eq(ctype.isgraph("A") ~= 0, true, "isgraph A")
  eq(ctype.isgraph(" "), 0, "isgraph space")
  eq(ctype.isprint(" ") ~= 0, true, "isprint space")
  eq(ctype.isprint("\n"), 0, "isprint newline")
end)

print(("1..%d"):format(n))
