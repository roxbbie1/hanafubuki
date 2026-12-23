-- NCR SCAN v4: one-shot automatic recon for any Roblox game. Run it, wait, send the files.
-- Read only: it never fires a remote, never require()s a game module, never presses a button, never changes the game.
-- Options, set before running (all optional):
--   getgenv().NCR_LISTEN = 20   seconds spent watching what the server sends (0 = off)
--   getgenv().NCR_SPY = 60      seconds spent logging the game's OWN remote calls while you play (0 = off, default).
--                               This one installs a __namecall hook, which some anti-cheats detect.
local env = (getgenv and getgenv()) or _G
if env.NCRScanRunning then print("[NCR SCAN] already running") return end
local Players = game:GetService("Players")
local RS = game:GetService("ReplicatedStorage")
local lp = Players.LocalPlayer

local MAX_SECTION = 8000 -- lines per section
local SCRIPT_BUDGET = 180 -- seconds for all decompiling
local MAX_SOURCE_FILE = 900000 -- characters per source file

local PARTS = {}
do
	-- static analysis over ctx.sources. Reads text only: nothing is required, fired or touched.
	local MAX_SITES = 6000      -- call sites kept in total
	local MAX_DEPTH = 5         -- wrapper-of-a-wrapper chain
	local MAX_CALLERS = 600     -- callers expanded per wrapper
	local MAX_VARIANTS = 30     -- argument lists printed per remote
	local MAX_CONSTS = 25       -- constants printed per module
	local MAX_CONFIG = 500      -- config lines in total

	local ctxRef = nil
	local function breathe(cost)
		for _ = 1, cost or 1 do ctxRef.breathe() end
	end

	local GETTERS = {Event = true, Func = true, Function = true, Remote = true, GetRemote = true, getRemote = true,
		RemoteEvent = true, RemoteFunction = true, GetEvent = true, GetFunction = true, getEvent = true,
		getFunction = true, UnreliableEvent = true, Unreliable = true}

	local function trim(s) return (s:match("^%s*(.-)%s*$")) end

	local function shortPath(p)
		p = p:gsub("^ReplicatedStorage%.", "RS.")
		p = p:gsub("^Players%.[^%.]+%.PlayerScripts", "PlayerScripts")
		p = p:gsub("^Players%.[^%.]+%.PlayerGui", "PlayerGui")
		return p
	end

	local function newFile(src)
		return {src = src.source, path = shortPath(src.path), name = src.name, class = src.class}
	end

	-- ===== line and function index (only built for files that need it) =====
	local function index(f)
		if f.starts then return f end
		local src, starts, lines = f.src, {}, {}
		local pos, n, len = 1, 0, #src
		while pos <= len + 1 do
			local nl = src:find("\n", pos, true) or (len + 1)
			n = n + 1
			starts[n] = pos
			lines[n] = src:sub(pos, nl - 1)
			pos = nl + 1
			if n % 400 == 0 then breathe(4) end
		end
		local funcs, lineFunc, stack = {}, {}, {}
		for i = 1, n do
			local line = lines[i]
			local top = stack[#stack]
			local indent = #(line:match("^[ \t]*"))
			if top and indent <= top.indent and line:find("^end%f[^%w_]", indent + 1) then
				lineFunc[i] = top
				top.stop = i
				stack[#stack] = nil
			else
				if line:find("function", 1, true) and not line:find("^%s*%-%-") then
					local code = line:gsub("%s*%-%- upvalues.*$", "")
					local before, name, params = code:match("^(.-)%f[%w_]function%s*([%w_%.:]*)%s*(%b())%s*$")
					if not before then
						before, name, params = code:match("^(.-)%f[%w_]function%s*([%w_%.:]*)%s*(%b())%s*:%s*[%w_%.%?]+%s*$")
					end
					if before then
						if name == "" then name = before:match("([%w_%.]+)%s*=%s*$") end
						local fn = {start = i, stop = n, indent = indent, name = name, parent = stack[#stack], params = {}, vararg = false, file = f,
							isLocal = before:find("local%s") ~= nil}
						if name and name:find(":", 1, true) then fn.params[1] = "self" end
						for p in params:sub(2, -2):gmatch("[^,]+") do
							p = trim(p:gsub(":.*$", ""))
							if p == "..." then fn.vararg = true else fn.params[#fn.params + 1] = p end
						end
						funcs[#funcs + 1] = fn
						stack[#stack + 1] = fn
					end
				end
				lineFunc[i] = stack[#stack]
			end
		end
		f.starts, f.lines, f.funcs, f.lineFunc = starts, lines, funcs, lineFunc
		return f
	end

	local function lineOf(f, pos)
		local lo, hi = 1, #f.starts
		while lo < hi do
			local mid = math.floor((lo + hi + 1) / 2)
			if f.starts[mid] <= pos then lo = mid else hi = mid - 1 end
		end
		return lo
	end

	local function isComment(f, line)
		return f.lines[line]:find("^%s*%-%-") ~= nil
	end

	-- ===== expression helpers =====
	-- position just after the closing quote of the string that opens at i
	local function skipString(s, i)
		local q = s:sub(i, i)
		local j = i + 1
		while true do
			local k = s:find("[\\\n" .. q .. "]", j)
			if not k then return #s + 1 end
			if s:sub(k, k) ~= "\\" then return k + 1 end
			j = k + 2
		end
	end

	-- splits the bracketed list that opens at s[open]; stops at its closing bracket
	local function splitList(s, open)
		local args, depth, i, from = {}, 0, open + 1, open + 1
		local limit = math.min(#s, open + 3000)
		while i <= limit do
			local k = s:find("[%(%)%[%]{}\"',%-]", i)
			if not k or k > limit then break end
			local c = s:sub(k, k)
			if c == '"' or c == "'" then
				i = skipString(s, k)
			elseif c == "-" then
				if s:sub(k + 1, k + 1) == "-" then i = (s:find("\n", k, true) or limit) + 1 else i = k + 1 end
			elseif c == "(" or c == "[" or c == "{" then
				depth = depth + 1
				i = k + 1
			elseif c == ")" or c == "]" or c == "}" then
				if depth == 0 then
					local last = trim(s:sub(from, k - 1))
					if last ~= "" then args[#args + 1] = last end
					return args, k
				end
				depth = depth - 1
				i = k + 1
			else
				if depth == 0 then args[#args + 1] = trim(s:sub(from, k - 1)) from = k + 1 end
				i = k + 1
			end
		end
		args[#args + 1] = "..(cut)"
		return args, limit
	end

	-- the expression that ends at line[stop] (receiver of a method call)
	local function exprBefore(line, stop)
		local i = stop
		while i >= 1 do
			local c = line:sub(i, i)
			if c == ")" or c == "]" then
				local depth, open = 0, (c == ")") and "(" or "["
				while i >= 1 do
					local d = line:sub(i, i)
					if d == c then depth = depth + 1 elseif d == open then depth = depth - 1 end
					i = i - 1
					if depth == 0 then break end
				end
			elseif c:match("[%w_]") then
				while i >= 1 and line:sub(i, i):match("[%w_]") do i = i - 1 end
				local p = line:sub(i, i)
				if p == "." or p == ":" then i = i - 1 else break end
			else
				break
			end
		end
		return line:sub(i + 1, stop)
	end

	local function literal(s)
		return s:match('^"([^"\\]*)"$') or s:match("^'([^'\\]*)'$")
	end

	-- assignments by target text: {line, rhs, scope, isLocal}
	local function assigns(f)
		if f.assigns then return f.assigns end
		local map = {}
		for i, line in ipairs(f.lines) do
			if line:find("=", 1, true) then
				local isLocal, lhs, rhs = true, line:match("^%s*local%s+([%w_]+)%s*=%s*(.+)$")
				if not lhs then
					isLocal = false
					lhs, rhs = line:match("^%s*([%a_][%w_%.]*)%s*=%s*([^=].*)$")
				end
				if not lhs then
					lhs, rhs = line:match("^%s*local%s+([%w_]+)%s*:%s*[%w_%.%?]+%s*=%s*(.+)$")
					isLocal = lhs ~= nil
				end
				if lhs then
					local list = map[lhs]
					if not list then list = {} map[lhs] = list end
					list[#list + 1] = {line = i, rhs = trim((rhs:gsub("%s*%-%- upvalues.*$", ""))), scope = f.lineFunc[i], isLocal = isLocal}
				end
			end
			if i % 400 == 0 then breathe(4) end
		end
		f.assigns = map
		return map
	end

	local function encloses(outer, inner)
		if outer == nil then return true end
		while inner do
			if inner == outer then return true end
			inner = inner.parent
		end
		return false
	end

	local function paramOwner(scope, name)
		while scope do
			for i, p in ipairs(scope.params) do
				if p == name then return scope, i end
			end
			scope = scope.parent
		end
		return nil
	end

	-- the last assignment to name that is visible from (line, scope)
	local function visibleAssign(f, name, line, scope)
		local list = assigns(f)[name]
		if not list then return nil end
		for i = #list, 1, -1 do
			local a = list[i]
			if a.line <= line and encloses(a.scope, scope) then return a, list end
		end
		return nil, list
	end

	local resolveRemote

	-- a string argument: {name=} | {param=fn, index=} | {why=}
	local function resolveString(f, expr, line, scope, depth)
		local lit = literal(expr)
		if lit then return {name = lit} end
		if depth > 6 then return {why = "alias chain too long"} end
		if expr:match("^[%a_][%w_]*$") then
			local owner, idx = paramOwner(scope, expr)
			local a = visibleAssign(f, expr, line, scope)
			if a and (not owner or (a.scope and encloses(owner, a.scope))) then
				return resolveString(f, a.rhs, a.line - 1, a.scope, depth + 1)
			end
			if owner then return {param = owner, index = idx} end
			return {why = "name comes from variable " .. expr}
		end
		local root = expr:match("^([%a_][%w_]*)%.")
		if root and paramOwner(scope, root) then return {why = "name is a field of a parameter (" .. expr .. ")"} end
		return {why = "name is computed (" .. expr:sub(1, 60) .. ")"}
	end

	local function remoteParent(f, expr, line, scope)
		if expr:find("Remote") or expr:find("ReplicatedStorage") or expr:find("Events?%f[%W]") then return true end
		local root = expr:match("^([%a_][%w_]*)")
		local a = root and visibleAssign(f, root, line, scope)
		return a ~= nil and (a.rhs:find("Remote") ~= nil or a.rhs:find("ReplicatedStorage") ~= nil)
	end

	resolveRemote = function(st, f, expr, line, scope, depth)
		expr = trim(expr)
		while expr:sub(1, 1) == "(" and expr:sub(-1) == ")" do expr = trim(expr:sub(2, -2)) end
		if depth > 6 then return {why = "alias chain too long"} end
		local open = expr:sub(-1) == ")" and expr:match("^.*()%b()$")
		if open then
			local callee = expr:sub(1, open - 1)
			local args = splitList(expr, open)
			local method = callee:match("[%.:]([%w_]+)$") or callee:match("^([%w_]+)$") or ""
			local arg = args[1]
			if arg then
				if method == "WaitForChild" or method == "FindFirstChild" then
					local r = resolveString(f, arg, line, scope, depth + 1)
					if r.name then r.class = "" end
					return r
				end
				local lit = literal(arg)
				if lit and (GETTERS[method] or st.known[lit]) then return {name = lit, class = method} end
				if not lit and GETTERS[method] then
					local r = resolveString(f, arg, line, scope, depth + 1)
					r.class = method
					return r
				end
			end
			return {why = "returned by " .. expr:sub(1, 70)}
		end
		local bracket = expr:match("^(.-)%[[^%[%]]*%]$")
		if bracket then
			local inner = expr:sub(#bracket + 2, -2)
			local r = resolveString(f, trim(inner), line, scope, depth + 1)
			if r.name or r.param then
				if remoteParent(f, bracket, line, scope) then return r end
			end
			return {why = "indexed remote " .. expr:sub(1, 60)}
		end
		if expr:match("^[%a_][%w_%.]*$") then
			local simple = not expr:find(".", 1, true)
			local owner, idx
			if simple then owner, idx = paramOwner(scope, expr) end
			local a, list = visibleAssign(f, expr, line, scope)
			if owner and not (a and a.scope and encloses(owner, a.scope)) then
				return {param = owner, index = idx, isRemoteParam = true}
			end
			if a then
				local r = a.rhs ~= "nil" and resolveRemote(st, f, a.rhs, a.line - 1, a.scope, depth + 1)
				if r and (r.name or r.param) then return r end
			end
			-- forward declared (local x = nil, set later in some function): accept only one possible name
			if list then
				local found, count, last = {}, 0, nil
				local declScope = a and a.scope or nil
				for _, other in ipairs(list) do
					if other.rhs ~= "nil" and other ~= a and encloses(declScope, other.scope) then
						local r = resolveRemote(st, f, other.rhs, other.line - 1, other.scope, depth + 1)
						if r.name and not found[r.name] then found[r.name] = true count = count + 1 last = r end
					end
				end
				if count == 1 then return last end
				if count > 1 then
					local names = {}
					for n in pairs(found) do names[#names + 1] = n end
					table.sort(names)
					return {why = expr .. " is assigned several remotes: " .. table.concat(names, ", ")}
				end
			end
			if not simple then
				local parent, leaf = expr:match("^(.*)%.([%w_]+)$")
				if remoteParent(f, parent, line, scope) then return {name = leaf, class = ""} end
			end
			return {why = "cannot trace " .. expr}
		end
		return {why = "cannot read receiver " .. expr:sub(1, 60)}
	end

	-- ===== wrapper callers =====
	local function moduleVar(f)
		if f.modvar == nil then
			local v
			local tail = f.src:sub(-300)
			v = tail:match("\nreturn%s+([%a_][%w_]*)%s*$")
				or tail:match("\nreturn%s+table%.freeze%(([%a_][%w_]*)%)%s*$")
				or tail:match("\nreturn%s+%(?setmetatable%(([%a_][%w_]*)")
			f.modvar = v or false
		end
		return f.modvar
	end

	local function parts(p)
		local out = {}
		for c in p:gmatch("[^%.]+") do out[#out + 1] = c end
		return out
	end

	-- does the require() expression written in file `from` point at module file `target`
	local function requireHits(from, expr, target)
		expr = expr:gsub('game:GetService%(%s*["\'](%w+)["\']%s*%)', "%1")
		expr = expr:gsub(':WaitForChild%(%s*["\']([^"\']+)["\'][^%)]*%)', ".%1")
		expr = expr:gsub(':FindFirstChild%(%s*["\']([^"\']+)["\'][^%)]*%)', ".%1")
		local e, t = parts(expr), parts(target.path)
		if e[1] == "script" then
			local cur = parts(from.path)
			for i = 2, #e do
				if e[i] == "Parent" then cur[#cur] = nil else cur[#cur + 1] = e[i] end
			end
			return table.concat(cur, ".") == target.path
		end
		if #e < 2 then return false end
		if e[1] == "game" then table.remove(e, 1) end
		local first = 2
		if #e - first + 1 > #t then return false end
		for i = 0, #e - first do
			if e[#e - i] ~= t[#t - i] then return false end
		end
		return true
	end

	local function aliasesOf(f, target)
		if not f.requires then
			local list = {}
			for name, expr in f.src:gmatch("local%s+([%a_][%w_]*)%s*=%s*require(%b())") do
				list[#list + 1] = {name = name, expr = expr:sub(2, -2)}
			end
			f.requires = list
		end
		local out = {}
		for _, r in ipairs(f.requires) do
			if requireHits(f, r.expr, target) then out[#out + 1] = r.name end
		end
		return out
	end

	-- calls of `text(` in file f; filter(scope, line) decides visibility
	local function callsOf(f, text, filter, out)
		local pos = 1
		while #out < MAX_CALLERS do
			local s, e = f.src:find(text .. "(", pos, true)
			if not s then break end
			pos = e + 1
			local prev = s > 1 and f.src:sub(s - 1, s - 1) or ""
			if not prev:match("[%w_%.:]") then
				index(f)
				local line = lineOf(f, s)
				local head = f.lines[line]:sub(1, s - f.starts[line])
				if not head:find("function%s+$") and not isComment(f, line) and filter(f.lineFunc[line], line) then
					local args = splitList(f.src, e)
					out[#out + 1] = {f = f, line = line, scope = f.lineFunc[line], args = args}
				end
			end
		end
	end

	local function always() return true end

	local function callers(st, fn)
		if fn.callers then return fn.callers end
		local out, f = {}, fn.file
		fn.callers = out
		local name = fn.name
		if not name then return out end
		local obj, sep, member = name:match("^([%a_][%w_%.]*)([%.:])([%w_]+)$")
		local exported = {}
		if not obj then
			callsOf(f, name, function(scope) return encloses(fn.parent, scope) end, out)
			for target in f.src:gmatch("\n%s*([%a_][%w_]*%.[%a_][%w_]*)%s*=%s*" .. name .. "%f[^%w_]") do
				local o, m = target:match("^(.-)%.(.+)$")
				exported[#exported + 1] = {o, m}
			end
		else
			callsOf(f, obj .. sep .. member, always, out)
			exported[#exported + 1] = {obj, member}
		end
		local mv = moduleVar(f)
		for _, ex in ipairs(exported) do
			local o, m = ex[1], ex[2]
			if not obj then callsOf(f, o .. "." .. m, always, out) end
			if mv and o == mv then
				for _, other in ipairs(st.files) do
					if other ~= f and other.src:find(m, 1, true) and other.src:find("require", 1, true) then
						for _, alias in ipairs(aliasesOf(other, f)) do
							callsOf(other, alias .. "." .. m, always, out)
							-- local Call = Base.Call
							for loc in other.src:gmatch("local%s+([%a_][%w_]*)%s*=%s*" .. alias .. "%." .. m .. "%f[^%w_%(]") do
								callsOf(other, loc, always, out)
							end
						end
					end
					breathe()
				end
			end
		end
		breathe(3)
		return out
	end

	-- ===== call sites =====
	local function isForward(f, arg)
		if arg == "..." then return true end
		local v = arg:match("^table%.unpack%(%s*([%a_][%w_]*)")
		if not v then return false end
		return f.src:find("local " .. v .. " = table%.pack%(%.%.%.%)") ~= nil
	end

	local function emit(st, site, name, class)
		local r = st.remotes[name]
		if not r then
			r = {name = name, class = class or "", methods = {}, variants = {}, order = {}, calls = 0, listens = {}, listenSeen = {}}
			st.remotes[name] = r
		end
		r.methods[site.method] = true
		local shown = {}
		for i, a in ipairs(site.args) do
			a = a.text:gsub("%s+", " ")
			if not literal(a) then
				-- decompiler temporaries carry no meaning: collapse so equal calls group together
				local out, i2 = {}, 1
				while i2 <= #a do
					local q = a:find("[\"']", i2)
					local chunk = a:sub(i2, (q or #a + 1) - 1):gsub("%f[%w_][uva]%d+%f[^%w_]", "?")
					out[#out + 1] = chunk
					if not q then break end
					local after = skipString(a, q)
					out[#out + 1] = a:sub(q, after - 1)
					i2 = after
				end
				a = table.concat(out)
			end
			if #a > 70 then a = a:sub(1, 67) .. "..." end
			shown[i] = a
		end
		local key = table.concat(shown, ", ")
		local v = r.variants[key]
		if not v then
			v = {key = key, n = 0, where = {}, seen = {}}
			r.variants[key] = v
			r.order[#r.order + 1] = v
		end
		local where = site.f.path .. ":" .. site.line .. (site.via and ("  via " .. site.via) or "")
		if not v.seen[where] then
			v.seen[where] = true
			v.n = v.n + 1
			r.calls = r.calls + 1
			if #v.where < 3 then v.where[#v.where + 1] = where end
		end
	end

	local function unresolved(st, site, why)
		local key = site.f.path .. ":" .. site.line .. why
		if st.unresolvedSeen[key] then return end
		st.unresolvedSeen[key] = true
		local shown = {}
		for i, a in ipairs(site.args) do shown[i] = a.text:sub(1, 40) end
		st.unresolved[#st.unresolved + 1] = ("%s:%d  :%s(%s)  -- %s%s"):format(site.f.path, site.line, site.method,
			table.concat(shown, ", "):sub(1, 110), why, site.via and ("  via " .. site.via) or "")
	end

	-- site = {f, line, method, args = {{text=, scope=, line=}}, target = resolution, via}
	local process
	process = function(st, site, depth)
		if st.count >= MAX_SITES then st.dropped = st.dropped + 1 return end
		st.count = st.count + 1
		breathe()
		local target = site.target
		-- which named function do we have to look through: the one owning the name, else one owning an argument
		local fn = target.param
		if not fn then
			for _, a in ipairs(site.args) do
				local owner
				if isForward(a.f, a.text) then
					owner = a.scope
					while owner and not owner.vararg do owner = owner.parent end
				elseif a.text:match("^[%a_][%w_]*$") then
					owner = paramOwner(a.scope, a.text)
					local asg = owner and visibleAssign(a.f, a.text, a.line, a.scope)
					if asg and asg.scope and encloses(owner, asg.scope) then owner = nil end
				end
				if owner and owner.name then fn = owner break end
			end
		end
		local found = fn and fn.name and depth < MAX_DEPTH and callers(st, fn) or nil
		if found and #found > 0 then
			local via = fn.name
			if via:find(".", 1, true) or via:find(":", 1, true) then
				via = (fn.file.name or "?") .. "." .. via:match("([%w_]+)$")
			end
			for _, c in ipairs(found) do
				local t = target
				if target.param == fn then
					local given = c.args[target.index]
					if not given then
						t = {why = "caller passes no name"}
					elseif target.isRemoteParam then
						t = resolveRemote(st, c.f, given, c.line, c.scope, 0)
					else
						t = resolveString(c.f, given, c.line, c.scope, 0)
					end
					t.class = target.class
				end
				local args = {}
				for _, a in ipairs(site.args) do
					local idx
					if isForward(a.f, a.text) and encloses(fn, a.scope) then
						for j = #fn.params + 1, #c.args do
							args[#args + 1] = {text = c.args[j], scope = c.scope, line = c.line, f = c.f}
						end
						idx = 0
					elseif a.text:match("^[%a_][%w_]*$") then
						local owner, i = paramOwner(a.scope, a.text)
						if owner == fn then idx = i end
					end
					if not idx then
						args[#args + 1] = a
					elseif idx > 0 then
						args[#args + 1] = {text = c.args[idx] or "nil", scope = c.scope, line = c.line, f = c.f}
					end
				end
				process(st, {f = c.f, line = c.line, method = site.method, args = args, target = t, via = site.via or via}, depth + 1)
			end
			return
		end
		if target.name then
			emit(st, site, target.name, target.class)
		elseif target.param then
			local who = target.param.name or "an anonymous callback"
			unresolved(st, site, "name is parameter " .. tostring(target.param.params[target.index]) .. " of " .. who .. ", no caller found")
		else
			unresolved(st, site, target.why or "?")
		end
	end

	local function siteArgs(f, list, line)
		local out = {}
		for i, a in ipairs(list) do out[i] = {text = a, scope = f.lineFunc[line], line = line, f = f} end
		return out
	end

	local function directSites(st, f)
		for _, method in ipairs({"FireServer", "InvokeServer"}) do
			local pos = 1
			while true do
				local s, e = f.src:find(method, pos, true)
				if not s then break end
				pos = e + 1
				local sep = s > 1 and f.src:sub(s - 1, s - 1) or ""
				if sep == ":" or sep == "." then
					index(f)
					local line = lineOf(f, s)
					local text = f.lines[line]
					local col = s - f.starts[line] + 1
					local recv = exprBefore(text, col - 2)
					local args
					if f.src:sub(e + 1, e + 1) == "(" then
						args = splitList(f.src, e + 1)
					else
						-- pcall(remote.InvokeServer, remote, ...)
						local open = text:sub(1, col):match(".*()pcall%(")
						if open then
							args = splitList(f.src, f.starts[line] + open + 4)
							table.remove(args, 1)
							table.remove(args, 1)
						end
					end
					if args and recv ~= "" and not isComment(f, line) then
						local target = resolveRemote(st, f, recv, line, f.lineFunc[line], 0)
						process(st, {f = f, line = line, method = method, args = siteArgs(f, args, line), target = target}, 0)
					end
				end
			end
		end
	end

	-- wrapper objects built from a table naming the remote: x = Ctor({ remote = "Name" }) ... x:Send(...)
	local function objectSites(st, f)
		if not (f.src:find('[Rr]emote%s*=%s*"')) then return end
		index(f)
		local objects, any = {}, false
		for i, line in ipairs(f.lines) do
			local lhs, name = line:match('([%a_][%w_%.]*)%s*=%s*[%a_][%w_%.]*%(%s*{[^}]-%f[%w_][Rr]emote%s*=%s*"([%w_]+)"')
			if lhs then
				objects[lhs] = objects[lhs] or {}
				table.insert(objects[lhs], {line = i, name = name, scope = f.lineFunc[i]})
				any = true
			end
		end
		if not any then return end
		for obj, list in pairs(objects) do
			local pattern = obj:gsub("%.", "%%.")
			local pos = 1
			while true do
				local s, e, method = f.src:find("%f[%w_]" .. pattern .. ":([%w_]+)%(", pos)
				if not s then break end
				pos = e + 1
				if method:find("^Send") or method:find("^Invoke") or method:find("^Fire") or method:find("^Call") or method:find("^Request") then
					local line = lineOf(f, s)
					local scope = f.lineFunc[line]
					local name, names = nil, {}
					for _, o in ipairs(list) do
						if encloses(o.scope, scope) and o.line <= line then name = o.name end
						names[o.name] = true
					end
					if not name then
						local only = next(names)
						if only and next(names, only) == nil then name = only end
					end
					local args = splitList(f.src, e)
					for _ = 1, st.skip[method] or 0 do table.remove(args, 1) end
					process(st, {f = f, line = line, method = method, args = siteArgs(f, args, line),
						target = name and {name = name, class = ""} or {why = "object " .. obj .. " has several remotes"},
						via = obj .. ":" .. method .. " (remote= table)"}, 0)
				end
			end
		end
	end

	-- how many leading arguments a Send-style method keeps for itself: function M.SendX(self, p, q, ...)
	local function methodSkips(st)
		for _, f in ipairs(st.files) do
			if f.src:find("InvokeServer", 1, true) or f.src:find("FireServer", 1, true) then
				for method, params in f.src:gmatch("function%s+[%a_][%w_]*[%.:](Send[%w_]*)(%b())") do
					local n = 0
					for p in params:sub(2, -2):gmatch("[^,]+") do if trim(p) ~= "..." then n = n + 1 end end
					if params:find("...", 1, true) and n > 1 then st.skip[method] = n - 1 end
				end
			end
		end
	end

	local function listeners(st, f)
		for _, event in ipairs({"OnClientEvent", "OnClientInvoke"}) do
			local pos = 1
			while true do
				local s, e = f.src:find(event, pos, true)
				if not s then break end
				pos = e + 1
				if f.src:sub(s - 1, s - 1) == "." then
					index(f)
					local line = lineOf(f, s)
					local recv = exprBefore(f.lines[line], s - f.starts[line] - 1)
					if recv ~= "" and not isComment(f, line) then
						local t = resolveRemote(st, f, recv, line, f.lineFunc[line], 0)
						if t.name then
							local r = st.remotes[t.name]
							if not r then
								r = {name = t.name, class = t.class or "", methods = {}, variants = {}, order = {}, calls = 0, listens = {}, listenSeen = {}}
								st.remotes[t.name] = r
							end
							local where = f.path .. ":" .. line
							if not r.listenSeen[where] then
								r.listenSeen[where] = true
								r.listens[#r.listens + 1] = where
							end
						end
					end
				end
			end
		end
	end

	-- ===== config constants =====
	local NOTABLE = {"cooldown", "price", "cost", "limit", "max", "min", "placeid", "place_id", "kick", "cheat", "speed", "afk",
		"teleport", "rejoin", "delay", "interval", "timeout", "rate", "chance", "cap", "duration", "time", "daily", "reward", "cd", "odds", "every"}
	local HOT = {cooldown = true, placeid = true, place_id = true, kick = true, cheat = true, afk = true, teleport = true, rejoin = true, limit = true}
	local SKIP_PATH = {"Packages", "UserGenerated", "CmdrClient", "Cmdr", "PlayerModule", "Atlas", "node_modules", "Vide", "Roact", "React"}

	local function thirdParty(p)
		for _, s in ipairs(SKIP_PATH) do
			if p:find(s, 1, true) then return true end
		end
		return false
	end

	-- words of an identifier: MaxParty / MAX_PARTY / rejoinAt -> {max, party, ...}
	local function words(key)
		local spaced = key:gsub("(%l)(%u)", "%1 %2"):gsub("(%u)(%u%l)", "%1 %2"):lower()
		local set = {}
		for w in spaced:gmatch("%a+") do set[w] = true end
		return set, (spaced:gsub("%A", ""))
	end

	local function notable(key)
		local set, joined = words(key)
		local hit, hot = false, false
		for _, w in ipairs(NOTABLE) do
			local ok = set[w] or set[w .. "s"]
			if not ok and #w >= 6 then ok = joined:find((w:gsub("_", "")), 1, true) ~= nil end
			if ok then
				hit = true
				if HOT[w] then hot = true end
			end
		end
		return hit, hot
	end

	local function configModules(st)
		local mods = {}
		for _, f in ipairs(st.files) do
			if (f.class == nil or f.class == "ModuleScript") and not thirdParty(f.path) then
				local consts, score = {}, 0
				local n, pos, len = 0, 1, #f.src
				while pos <= len do
					local nl = f.src:find("\n", pos, true) or (len + 1)
					n = n + 1
					local c = f.src:byte(pos)
					-- top level only: unindented lines
					if c and c ~= 32 and c ~= 9 and c ~= 45 and nl - pos < 4000 then
						local line = f.src:sub(pos, nl - 1)
						local key, value = line:match("^[%a_][%w_]*%.([%a_][%w_]*)%s*=%s*(.+)$")
						if not key then key, value = line:match("^local%s+([%a_][%w_]+)%s*=%s*(.+)$") end
						if key then
							local hit, hot = notable(key)
							local data = value:find("^%-?[%d%.]") or value:find('^"') or value:find("^true") or value:find("^false")
								or (value:find("^{") and value:find("%d"))
							if value == "{" or value == "{ " then
								local close = f.src:find("\n}", nl, true)
								if close and close - nl < 600 then
									value = "{ " .. trim((f.src:sub(nl + 1, close):gsub("%s+", " "))) .. " }"
									data = value:find("%d")
								end
							end
							if hit and data then
								consts[#consts + 1] = {line = n, text = key .. " = " .. value:sub(1, 130), hot = hot}
								score = score + (hot and 5 or 1)
							end
						end
					end
					pos = nl + 1
				end
				if #consts > 0 then mods[#mods + 1] = {f = f, consts = consts, score = score} end
				breathe(5)
			end
		end
		table.sort(mods, function(a, b)
			if a.score ~= b.score then return a.score > b.score end
			return a.f.path < b.f.path
		end)
		return mods
	end

	-- ===== behaviour lines and admin / anticheat mentions =====
	local HOOKS = {
		{tag = "kick", find = ":Kick(", pat = ":Kick%("},
		{tag = "teleport", find = "Teleport", pat = "[%.:]Teleport[%a]*%("},
		{tag = "idle/afk", find = ".Idled", pat = "%.Idled%f[%W]"},
		{tag = "walkspeed", find = "WalkSpeed", pat = "WalkSpeed%f[%W]"},
		{tag = "placeid", find = "PlaceId", pat = "PlaceId%s*[=~]=%s*%d+"},
		{tag = "placeid", find = "PlaceId", pat = "%d%d%d%d%d+%s*[=~]=%s*game%.PlaceId"},
	}

	local function behaviour(st)
		local out, counts = {}, {}
		for _, f in ipairs(st.files) do
			if not thirdParty(f.path) then
				local per = {}
				for _, h in ipairs(HOOKS) do
					local pos = 1
					while f.src:find(h.find, pos, true) do
						local s, e = f.src:find(h.pat, pos)
						if not s then break end
						pos = e + 1
						index(f)
						local line = lineOf(f, s)
						per[h.tag] = (per[h.tag] or 0) + 1
						if per[h.tag] <= 6 and not isComment(f, line) then
							out[#out + 1] = {tag = h.tag, text = ("[%s] %s:%d  %s"):format(h.tag, f.path, line, trim((f.lines[line]:gsub("%-%- upvalues.*$", ""))):sub(1, 140))}
							counts[h.tag] = (counts[h.tag] or 0) + 1
						end
					end
				end
			end
			breathe()
		end
		table.sort(out, function(a, b) return a.text < b.text end)
		return out, counts
	end

	local TERMS = {
		{"anticheat", "anti[%-_ ]?cheat", "cheat"}, {"exploit", "%f[%a]exploit", "exploit"}, {"speedhack", "speed[%-_ ]?hack", "hack"},
		{"admin", "%f[%a]admin", "admin"}, {"ban", "%f[%a]ban%f[%A]", "ban"}, {"banned", "%f[%a]banned%f[%A]", "banned"},
		{"kick()", ":kick%(", ":kick("}, {"kicked", "%f[%a]kicked%f[%W][^%(\n]", "kicked"},
	}

	local function mentions(st)
		local out, third = {}, {}
		for _, f in ipairs(st.files) do
			local low = f.src:lower():gsub("%-%- upvalues[^\n]*", "")
			local hits, first, total = {}, nil, 0
			for _, t in ipairs(TERMS) do
				if low:find(t[3], 1, true) then
					local n, pos = 0, 1
					while n < 99 do
						local s, e = low:find(t[2], pos)
						if not s then break end
						n, pos = n + 1, e + 1
						if not first or s < first then first = s end
					end
					if n > 0 then hits[#hits + 1] = t[1] .. " x" .. n total = total + n end
				end
			end
			local lp = f.path:lower()
			local named = lp:find("admin") or lp:find("anti[%-_]?cheat") or lp:find("%.ban%f[%A]") or lp:find("%.kick%f[%A]")
			if total > 0 or named then
				if thirdParty(f.path) then
					third[#third + 1] = f.path
				else
					local line = 1
					if first then
						for _ in low:sub(1, first):gmatch("\n") do line = line + 1 end
					end
					out[#out + 1] = {text = f.path .. (first and (":" .. line .. "  ") or "  ") .. table.concat(hits, ", ") .. (named and "  [by name]" or ""),
						score = total + (named and 3 or 0) + ((low:find("cheat", 1, true) or low:find("exploit", 1, true)) and 1000 or 0)}
				end
			end
			breathe(10)
		end
		table.sort(out, function(a, b)
			if a.score ~= b.score then return a.score > b.score end
			return a.text < b.text
		end)
		return out, third
	end

	-- ===== report =====
	PARTS.scripts = function(ctx)
		ctxRef = ctx
		local st = {files = {}, remotes = {}, unresolved = {}, unresolvedSeen = {}, known = {}, skip = {}, count = 0, dropped = 0, errors = {}}
		local folderRemotes = {}
		for _, r in ipairs(ctx.remotes or {}) do
			local ok, name, class = pcall(function() return r.Name, r.ClassName end)
			if ok then st.known[name] = true folderRemotes[name] = class end
		end
		local bySource, copies = {}, 0
		for _, src in ipairs(ctx.sources or {}) do
			if type(src.source) == "string" then
				local f = newFile(src)
				if not (f.path:find("PlayerModule") or f.path:find("RbxCharacterSounds") or f.path:find("CorePackages")) then
					-- the same script is often visible twice (StarterPlayerScripts and the running PlayerScripts copy)
					local same = bySource[f.src]
					if same and same.name == f.name and (same.path:find("PlayerScripts", 1, true) or same.path:find("Gui", 1, true)) then
						copies = copies + 1
					else
						bySource[f.src] = f
						st.files[#st.files + 1] = f
					end
				end
			end
		end
		if #st.files == 0 then
			ctx.section("REMOTE API (from client scripts)", function(put) put("no decompiled sources, static analysis skipped") end)
			return
		end

		local function guard(label, fn, ...)
			local ok, a, b = pcall(fn, ...)
			if ok then return a, b end
			if #st.errors < 10 then st.errors[#st.errors + 1] = label .. ": " .. tostring(a) end
			return nil
		end

		guard("send methods", methodSkips, st)
		for _, f in ipairs(st.files) do
			guard(f.path, directSites, st, f)
			guard(f.path, objectSites, st, f)
			breathe(5)
		end
		for _, f in ipairs(st.files) do
			guard(f.path, listeners, st, f)
			breathe()
		end
		local mods = guard("config", configModules, st) or {}
		local hooks, hookCounts = guard("behaviour", behaviour, st)
		hooks, hookCounts = hooks or {}, hookCounts or {}
		local mention, third = guard("mentions", mentions, st)
		mention, third = mention or {}, third or {}

		local names = {}
		for name in pairs(st.remotes) do names[#names + 1] = name end
		table.sort(names)
		local called = 0
		for _, n in ipairs(names) do if st.remotes[n].calls > 0 then called = called + 1 end end

		ctx.section("REMOTE API (from client scripts)", function(put)
			if copies > 0 then put(copies .. " identical script copies counted once") end
			put(("%d scripts read. %d remote names with client calls, %d call sites with no resolvable name."):format(#st.files, called, #st.unresolved))
			put("? = a local variable in the decompiled code. 'via X' = the call goes through wrapper X; line is the caller's.")
			if st.dropped > 0 then put("call site limit reached, " .. st.dropped .. " not analysed") end
			for _, e in ipairs(st.errors) do put("analyzer error in " .. e) end
			for _, name in ipairs(names) do
				local r = st.remotes[name]
				local methods = {}
				for m in pairs(r.methods) do methods[#methods + 1] = m end
				table.sort(methods)
				local class = folderRemotes[name]
				if not class then
					class = next(folderRemotes) and "not among visible remotes" or r.class
				end
				put("")
				put(name .. (class ~= "" and ("  [" .. class .. "]") or "") .. "  " .. table.concat(methods, "/") .. "  sites=" .. r.calls .. " arglists=" .. #r.order)
				table.sort(r.order, function(a, b) return a.key < b.key end)
				for i, v in ipairs(r.order) do
					if i > MAX_VARIANTS then put("    (" .. (#r.order - MAX_VARIANTS) .. " more argument lists)") break end
					put("    (" .. v.key .. ")   " .. v.where[1] .. (v.n > 1 and ("   +" .. (v.n - 1)) or ""))
				end
				if #r.listens > 0 then
					put("    listens: " .. table.concat(r.listens, ", ", 1, math.min(4, #r.listens)) .. (#r.listens > 4 and (" +" .. (#r.listens - 4)) or ""))
				end
			end
		end)

		ctx.section("REMOTE CALLS WITH UNKNOWN NAME", function(put)
			table.sort(st.unresolved)
			for _, line in ipairs(st.unresolved) do put(line) end
		end)

		ctx.section("REMOTES NO SCRIPT REFERENCE WAS RESOLVED FOR", function(put)
			local list = {}
			for name, class in pairs(folderRemotes) do
				if not st.remotes[name] then list[#list + 1] = name .. "  [" .. class .. "]" end
			end
			table.sort(list)
			for _, line in ipairs(list) do put(line) end
		end)

		ctx.section("CONFIG CONSTANTS", function(put)
			local total = 0
			for _, m in ipairs(mods) do
				if total >= MAX_CONFIG then put("(more modules not shown)") break end
				put(m.f.path)
				table.sort(m.consts, function(a, b)
					if a.hot ~= b.hot then return a.hot end
					return a.line < b.line
				end)
				for i, c in ipairs(m.consts) do
					if i > MAX_CONSTS or total >= MAX_CONFIG then put("    (" .. (#m.consts - i + 1) .. " more)") break end
					total = total + 1
					put(("    :%d  %s"):format(c.line, c.text))
				end
			end
		end)

		ctx.section("KICK / TELEPORT / IDLE / WALKSPEED / PLACE ID LINES", function(put)
			for _, h in ipairs(hooks) do put(h.text) end
		end)

		ctx.section("SCRIPTS MENTIONING ADMIN / ANTICHEAT / KICK / BAN", function(put)
			for _, m in ipairs(mention) do put(m.text) end
			if #third > 0 then
				table.sort(third)
				put(("third party / command framework scripts (%d): %s"):format(#third, table.concat(third, ", ", 1, math.min(8, #third)) .. (#third > 8 and ", ..." or "")))
			end
		end)

		-- ===== summary =====
		if called > 0 then
			local top = {}
			for _, n in ipairs(names) do top[#top + 1] = st.remotes[n] end
			table.sort(top, function(a, b)
				if #a.order ~= #b.order then return #a.order > #b.order end
				return a.name < b.name
			end)
			local shown = {}
			for i = 1, math.min(8, #top) do shown[i] = top[i].name .. "(" .. #top[i].order .. ")" end
			ctx.finding(("%d remotes mapped from client code; most argument variants: %s"):format(called, table.concat(shown, ", ")))
		end
		if #st.unresolved > 0 then ctx.finding(#st.unresolved .. " remote call sites have a name that could not be resolved statically") end
		local cheat = {}
		for _, m in ipairs(mention) do
			if m.score >= 1000 and #cheat < 5 then cheat[#cheat + 1] = m.text:match("^(.-):%d") end
		end
		ctx.finding(#cheat > 0 and ("anticheat/exploit wording in: " .. table.concat(cheat, ", "))
			or "no 'anticheat' or 'exploit' wording in the read client scripts (server checks would not be visible)")
		for _, spec in ipairs({{"kick", "client :Kick() call"}, {"idle/afk", "idle/AFK handler"}, {"teleport", "teleport call"}}) do
			if hookCounts[spec[1]] then
				for _, h in ipairs(hooks) do
					if h.tag == spec[1] then
						ctx.finding(("%d %s line(s), e.g. %s"):format(hookCounts[spec[1]], spec[2], h.text:match("^%b[] (%S+)")))
						break
					end
				end
			end
		end
		local hot = {}
		for _, m in ipairs(mods) do
			for _, c in ipairs(m.consts) do
				if c.hot and #hot < 4 then hot[#hot + 1] = m.f.name .. "." .. c.text:sub(1, 60) end
			end
		end
		if #hot > 0 then ctx.finding("config: " .. table.concat(hot, "; ")) end
	end
end
do
	-- WORLD: read-only look at the running game. Reads properties, attributes and tree shape only.
	local MAX_INST = 300000
	local MAX_PLAYERS = 60

	local function prop(inst, name)
		local ok, v = pcall(function() return inst[name] end)
		if ok then return v end
		return nil
	end
	local function isA(inst, class)
		local ok, r = pcall(function() return inst:IsA(class) end)
		return ok and r == true
	end
	local function kids(inst)
		local ok, r = pcall(function() return inst:GetChildren() end)
		return ok and r or {}
	end
	local function descendants(inst)
		if not inst then return {} end
		local ok, r = pcall(function() return inst:GetDescendants() end)
		return ok and r or {}
	end
	local function attrTable(inst)
		local ok, r = pcall(function() return inst:GetAttributes() end)
		return ok and type(r) == "table" and r or {}
	end
	local function child(inst, name)
		if not inst then return nil end
		local ok, r = pcall(function() return inst:FindFirstChild(name) end)
		return ok and r or nil
	end
	local function ofClass(inst, class)
		if not inst then return nil end
		for _, c in ipairs(kids(inst)) do
			if isA(c, class) then return c end
		end
		return nil
	end
	local function service(name)
		local ok, r = pcall(function() return game:GetService(name) end)
		return ok and r or nil
	end
	local function sortedKeys(t)
		local keys = {}
		for k in pairs(t) do keys[#keys + 1] = k end
		table.sort(keys, function(a, b) return tostring(a) < tostring(b) end)
		return keys
	end
	-- "Cow12" and "Cow7" group together
	local function norm(s) return (tostring(s):gsub("%d+", "#")) end
	local function xyz(p)
		if not p then return "?" end
		local ok, s = pcall(function() return ("(%.0f, %.0f, %.0f)"):format(p.X, p.Y, p.Z) end)
		return ok and s or "?"
	end
	local function positionOf(inst)
		if not inst then return nil end
		if isA(inst, "BasePart") then return prop(inst, "Position") end
		if isA(inst, "Attachment") then return prop(inst, "WorldPosition") end
		if isA(inst, "Model") then
			local part = prop(inst, "PrimaryPart") or child(inst, "HumanoidRootPart")
			if part then return prop(part, "Position") end
			local ok, cf = pcall(function() return inst:GetPivot() end)
			if ok and cf then return prop(cf, "Position") end
		end
		local part = ofClass(inst, "BasePart")
		return part and prop(part, "Position") or nil
	end
	local function distance(a, b)
		if not (a and b) then return nil end
		local ok, d = pcall(function()
			local x, y, z = a.X - b.X, a.Y - b.Y, a.Z - b.Z
			return math.sqrt(x * x + y * y + z * z)
		end)
		return ok and d == d and d or nil -- NaN would break table.sort
	end
	local function studs(d) return d and ("%.0f"):format(d) or "?" end

	local FORCES = {"BodyMover", "Constraint", "LinearVelocity", "AngularVelocity", "VectorForce", "AlignPosition", "AlignOrientation"}
	local MOVERS = {BodyVelocity = true, BodyGyro = true, BodyPosition = true, BodyForce = true, BodyThrust = true,
		BodyAngularVelocity = true, LinearVelocity = true, AngularVelocity = true, VectorForce = true,
		AlignPosition = true, AlignOrientation = true, LineForce = true, Torque = true}
	local HUM_PROPS = {"WalkSpeed", "JumpPower", "JumpHeight", "UseJumpPower", "Health", "MaxHealth", "HipHeight",
		"MaxSlopeAngle", "AutoRotate", "PlatformStand", "Sit", "RigType", "DisplayDistanceType"}
	local INTERESTING = {"health", "hp", "damage", "cash", "money", "coin", "gem", "gold", "speed", "cooldown", "stamina",
		"energy", "ammo", "owner", "team", "role", "rarity", "level", "xp", "price", "value", "stun", "block"}

	local function world(ctx)
		local Players = service("Players")
		local lp = Players and prop(Players, "LocalPlayer")
		local ws = service("Workspace")
		local RS = service("ReplicatedStorage")
		local function short(v, max) return ctx.short(v, max) end
		local function attrText(inst) return ctx.attrs(inst) end
		local function suffix(inst)
			local a = attrText(inst)
			return a ~= "" and ("  {" .. short(a, 300) .. "}") or ""
		end

		local myChar = lp and prop(lp, "Character")
		local myRoot = myChar and child(myChar, "HumanoidRootPart")
		local origin = myRoot and prop(myRoot, "Position")
		if not origin and ws then
			local cam = prop(ws, "CurrentCamera")
			local cf = cam and prop(cam, "CFrame")
			origin = cf and prop(cf, "Position")
		end

		local playerList = {}
		if Players then
			local ok, list = pcall(function() return Players:GetPlayers() end)
			if ok then
				for i = 1, math.min(#list, MAX_PLAYERS) do playerList[#playerList + 1] = list[i] end
			end
		end
		local playerChars = {}
		for _, p in ipairs(playerList) do
			local c = prop(p, "Character")
			if c then playerChars[c] = true end
		end

		-- one pass over everything; the sections below only read these buckets
		local census, humanoids, prompts, modules, localScripts, rsValues, rsFolders = {}, {}, {}, {}, {}, {}, {}
		local containers, containerOrder = {}, {}
		local seen = {}
		local rsPrefix = RS and (ctx.path(RS) .. ".") or "ReplicatedStorage."

		local function inside(inst, root)
			local cur = inst
			for _ = 1, 40 do
				if not cur then return false end
				if cur == root then return true end
				cur = prop(cur, "Parent")
			end
			return false
		end

		local function classify(d)
			local class = prop(d, "ClassName") or "?"
			local a = attrTable(d)
			for name, value in pairs(a) do
				local e = census[name]
				if not e then
					e = {count = 0, classes = {}, samples = {}, seen = {}, nSamples = 0, example = d}
					census[name] = e
				end
				e.count = e.count + 1
				e.classes[class] = (e.classes[class] or 0) + 1
				if e.nSamples < 6 then
					local s = short(value, 40)
					if not e.seen[s] then
						e.seen[s] = true
						e.nSamples = e.nSamples + 1
						e.samples[#e.samples + 1] = s
					end
				end
			end
			if class == "Humanoid" then
				humanoids[#humanoids + 1] = d
			elseif class == "ProximityPrompt" or class == "ClickDetector" or class == "TouchTransmitter" then
				prompts[#prompts + 1] = d
			elseif class == "ModuleScript" then
				modules[#modules + 1] = d
			elseif class == "LocalScript" then
				localScripts[#localScripts + 1] = d
			end
			if RS then
				local isValue = isA(d, "ValueBase")
				if (isValue or class == "Folder" or class == "Configuration") and inside(d, RS) then
					if isValue then rsValues[#rsValues + 1] = d else rsFolders[#rsFolders + 1] = d end
				end
			end
			if (class == "Model" or isA(d, "BasePart")) and ws then
				local parent = prop(d, "Parent")
				if parent and not playerChars[d] then
					local c = containers[parent]
					if not c then
						c = {names = {}}
						containers[parent] = c
						containerOrder[#containerOrder + 1] = parent
					end
					local key = norm(prop(d, "Name")) .. " [" .. class .. "]"
					local g = c.names[key]
					if not g then
						g = {n = 0, items = {}}
						c.names[key] = g
					end
					g.n = g.n + 1
					if #g.items < 400 then g.items[#g.items + 1] = d end
				end
			end
		end

		local total = math.min(#ctx.instances, MAX_INST)
		for i = 1, total do
			local d = ctx.instances[i]
			if d and not seen[d] then
				seen[d] = true
				pcall(classify, d)
			end
			ctx.breathe()
		end

		local function nearestFirst(list, posOf)
			local rows = {}
			for _, item in ipairs(list) do
				local pos = posOf(item)
				rows[#rows + 1] = {item = item, pos = pos, d = distance(pos, origin)}
				ctx.breathe()
			end
			table.sort(rows, function(a, b) return (a.d or math.huge) < (b.d or math.huge) end)
			return rows
		end

		ctx.section("MY CHARACTER", function(put)
			if not lp then put("no LocalPlayer") return end
			put("player attributes: " .. short(attrText(lp), 800))
			local team = prop(lp, "Team")
			if team then put("team: " .. short(prop(team, "Name"))) end
			if not myChar then
				put("no character right now (dead or not spawned)")
			else
				put("character attributes: " .. short(attrText(myChar), 800))
				put("root position " .. xyz(origin))
				local hum = ofClass(myChar, "Humanoid")
				if hum then
					local parts = {}
					for _, name in ipairs(HUM_PROPS) do
						local v = prop(hum, name)
						if v ~= nil then parts[#parts + 1] = name .. "=" .. short(v) end
					end
					put("humanoid: " .. table.concat(parts, "  "))
					ctx.finding("My humanoid: WalkSpeed=" .. short(prop(hum, "WalkSpeed")) .. " JumpPower=" .. short(prop(hum, "JumpPower"))
						.. " JumpHeight=" .. short(prop(hum, "JumpHeight")) .. " MaxHealth=" .. short(prop(hum, "MaxHealth")))
				else
					put("no Humanoid in character (custom character?)")
				end
			end
			local forces, stateLines = {}, 0
			-- character first so GUI attributes cannot use up the line cap before it
			local roots = {lp}
			if myChar then roots = {myChar, lp} end
			for _, root in ipairs(roots) do
				for _, d in ipairs(descendants(root)) do
					local class = prop(d, "ClassName")
					if isA(d, "ValueBase") then
						put("value " .. ctx.path(d) .. " [" .. tostring(class) .. "] = " .. short(prop(d, "Value")) .. suffix(d))
					elseif isA(d, "Tool") then
						put("tool " .. ctx.path(d) .. suffix(d))
						for _, t in ipairs(descendants(d)) do
							if ctx.isRemote(t) then put("    remote " .. ctx.path(t)) end
						end
					elseif MOVERS[class] then
						forces[#forces + 1] = class
						put("force " .. ctx.path(d) .. " [" .. class .. "]" .. suffix(d))
					elseif stateLines < 150 and next(attrTable(d)) ~= nil then
						stateLines = stateLines + 1
						put("attrs " .. ctx.path(d) .. suffix(d))
					end
					ctx.breathe()
				end
			end
			if #forces > 0 then ctx.finding("Forces on my character right now: " .. table.concat(forces, ", ")) end
		end)

		ctx.section("PLAYERS SIDE BY SIDE (what is replicated about others)", function(put)
			if #playerList == 0 then put("no players") return end
			put(#playerList .. " players. ME = you, P1.. = others (usernames left out)")
			local rows = {}
			local function set(key, label, value)
				local r = rows[key]
				if not r then r = {} rows[key] = r end
				r[#r + 1] = {label = label, value = short(value, 30)}
			end
			local n = 0
			for _, p in ipairs(playerList) do
				local label = "ME"
				if p ~= lp then n = n + 1 label = "P" .. n end
				for k, v in pairs(attrTable(p)) do set("player attr " .. tostring(k), label, v) end
				local team = prop(p, "Team")
				if team then set("player Team", label, prop(team, "Name")) end
				-- my PlayerGui and scripts would swamp the table, keep to data and tools
				local data = {}
				for _, c in ipairs(kids(p)) do
					if not (isA(c, "PlayerGui") or isA(c, "PlayerScripts")) then
						data[#data + 1] = c
						for _, d in ipairs(descendants(c)) do data[#data + 1] = d end
					end
				end
				for _, d in ipairs(data) do
					if isA(d, "ValueBase") then
						local parent = prop(d, "Parent")
						set("value " .. tostring(parent and prop(parent, "Name")) .. "/" .. tostring(prop(d, "Name")), label, prop(d, "Value"))
					elseif isA(d, "Tool") then
						set("tool " .. tostring(prop(d, "Name")), label, "has")
					end
					ctx.breathe()
				end
				local char = prop(p, "Character")
				if char then
					for k, v in pairs(attrTable(char)) do set("character attr " .. tostring(k), label, v) end
					local hum = ofClass(char, "Humanoid")
					if hum then
						set("humanoid Health", label, prop(hum, "Health"))
						set("humanoid MaxHealth", label, prop(hum, "MaxHealth"))
						set("humanoid WalkSpeed", label, prop(hum, "WalkSpeed"))
					end
					for _, d in ipairs(descendants(char)) do
						if isA(d, "ValueBase") then
							set("character value " .. tostring(prop(d, "Name")), label, prop(d, "Value"))
						elseif isA(d, "Tool") then
							set("tool " .. tostring(prop(d, "Name")), label, "equipped")
						elseif d ~= hum then
							for k, v in pairs(attrTable(d)) do set("character " .. tostring(prop(d, "Name")) .. " attr " .. tostring(k), label, v) end
						end
						ctx.breathe()
					end
				end
			end
			local onOthers, stats = {}, {}
			for _, key in ipairs(sortedKeys(rows)) do
				local r = rows[key]
				local cells, others = {}, 0
				for i, cell in ipairs(r) do
					if cell.label ~= "ME" then others = others + 1 end
					if i <= 12 then cells[#cells + 1] = cell.label .. "=" .. cell.value end
				end
				put(key .. "  [others: " .. others .. "]  " .. table.concat(cells, "  "))
				if others > 0 then
					local name = key:match("^value leaderstats/(.+)$")
					if name then
						stats[#stats + 1] = name
					elseif (key:find("^player attr ") or key:find("^character attr ") or key:find("^value ")) and #onOthers < 12 then
						onOthers[#onOthers + 1] = key
					end
				end
			end
			if #stats > 0 then ctx.finding("leaderstats on others: " .. table.concat(stats, ", ")) end
			if #onOthers > 0 then ctx.finding("Readable on other players (ESP data): " .. short(table.concat(onOthers, "; "), 500)) end
		end)

		ctx.section("ATTRIBUTE CENSUS", function(put)
			local names = sortedKeys(census)
			table.sort(names, function(a, b)
				if census[a].count ~= census[b].count then return census[a].count > census[b].count end
				return tostring(a) < tostring(b)
			end)
			local hot = {}
			for i, name in ipairs(names) do
				local e = census[name]
				if i <= 500 then
					local classes = {}
					for _, c in ipairs(sortedKeys(e.classes)) do classes[#classes + 1] = c .. " x" .. e.classes[c] end
					put(tostring(name) .. "  x" .. e.count .. "  on " .. table.concat(classes, ", ") .. "  values: "
						.. table.concat(e.samples, " | ") .. "  e.g. " .. ctx.path(e.example))
				end
				local low = tostring(name):lower()
				for _, word in ipairs(INTERESTING) do
					if #hot < 15 and low:find(word, 1, true) then hot[#hot + 1] = tostring(name) .. " x" .. e.count break end
				end
			end
			if #names > 500 then put((#names - 500) .. " more attribute names not listed") end
			if #names > 0 then
				ctx.finding(#names .. " attribute names in game" .. (#hot > 0 and ("; notable: " .. table.concat(hot, ", ")) or ""))
			end
		end)

		ctx.section("COLLECTIONSERVICE TAGS", function(put)
			local CS = service("CollectionService")
			if not CS then return end
			local ok, tags = pcall(function() return CS:GetAllTags() end)
			if not ok then put("GetAllTags unavailable") return end
			table.sort(tags)
			for i = 1, math.min(#tags, 300) do
				local okT, tagged = pcall(function() return CS:GetTagged(tags[i]) end)
				if okT then
					local keys = {}
					for j = 1, math.min(#tagged, 200) do
						for k in pairs(attrTable(tagged[j])) do keys[k] = true end
						ctx.breathe()
					end
					local rows = tagged[1] and nearestFirst({table.unpack(tagged, 1, math.min(#tagged, 200))}, positionOf)
					local first = rows and rows[1]
					put(tostring(tags[i]) .. "  x" .. #tagged .. "  attrs: " .. table.concat(sortedKeys(keys), ", ")
						.. (first and ("  nearest " .. ctx.path(first.item) .. " d=" .. studs(first.d) .. " " .. xyz(first.pos)) or ""))
				end
			end
			if #tags > 0 then ctx.finding(#tags .. " CollectionService tags: " .. short(table.concat(tags, ", "), 300)) end
		end)

		ctx.section("ESP CANDIDATES", function(put)
			local groups, order = {}, {}
			for _, h in ipairs(humanoids) do
				local m = prop(h, "Parent")
				if m and not playerChars[m] and ws and inside(m, ws) then
					local parent = prop(m, "Parent")
					local key = norm(parent and ctx.path(parent) or "nil") .. " / " .. norm(prop(m, "Name"))
					if not groups[key] then groups[key] = {} order[#order + 1] = key end
					table.insert(groups[key], m)
				end
				ctx.breathe()
			end
			local summary = {}
			local function describe(title, items, count)
				local rows = nearestFirst(items, positionOf)
				put(title .. "  x" .. count .. "  nearest d=" .. studs(rows[1] and rows[1].d))
				for i = 1, math.min(#rows, 3) do
					local r = rows[i]
					local hum = ofClass(r.item, "Humanoid")
					put("    " .. ctx.path(r.item) .. "  d=" .. studs(r.d) .. " pos=" .. xyz(r.pos)
						.. (hum and ("  hp=" .. short(prop(hum, "Health")) .. "/" .. short(prop(hum, "MaxHealth"))) or "") .. suffix(r.item))
				end
				local inner = {}
				if rows[1] then
					for _, c in ipairs(kids(rows[1].item)) do
						if #inner < 20 then inner[#inner + 1] = tostring(prop(c, "Name")) .. ":" .. tostring(prop(c, "ClassName")) end
					end
				end
				if #inner > 0 then put("    children: " .. table.concat(inner, ", ")) end
			end
			table.sort(order, function(a, b)
				if #groups[a] ~= #groups[b] then return #groups[a] > #groups[b] end
				return a < b
			end)
			put("-- models with a Humanoid that are not players: " .. #order .. " groups")
			for i = 1, math.min(#order, 60) do
				describe(order[i], groups[order[i]], #groups[order[i]])
				if #summary < 5 then summary[#summary + 1] = order[i] .. " x" .. #groups[order[i]] end
			end
			if #summary > 0 then ctx.finding("NPC/humanoid ESP targets: " .. table.concat(summary, "; ")) end

			local repeated = {}
			for _, parent in ipairs(containerOrder) do
				if ws and inside(parent, ws) and not inside(parent, myChar or false) then
					for key, g in pairs(containers[parent].names) do
						local first = g.items[1]
						if g.n >= 4 and not (isA(first, "Model") and ofClass(first, "Humanoid")) then
							repeated[#repeated + 1] = {key = norm(ctx.path(parent)) .. " / " .. key, g = g, model = isA(first, "Model")}
						end
					end
				end
				ctx.breathe()
			end
			-- models are usually the loot/objects, loose parts usually scenery
			table.sort(repeated, function(a, b)
				if a.model ~= b.model then return a.model end
				if a.g.n ~= b.g.n then return a.g.n > b.g.n end
				return a.key < b.key
			end)
			put("")
			put("-- repeated objects without a Humanoid: " .. #repeated .. " groups")
			local top = {}
			for i = 1, math.min(#repeated, 60) do
				describe(repeated[i].key, repeated[i].g.items, repeated[i].g.n)
				if repeated[i].model and #top < 5 then top[#top + 1] = repeated[i].key .. " x" .. repeated[i].g.n end
			end
			if #top > 0 then ctx.finding("Repeated model groups: " .. short(table.concat(top, "; "), 400)) end
		end)

		ctx.section("PICKUPS AND INTERACTABLES", function(put)
			local groups, order = {}, {}
			local counts = {}
			for _, p in ipairs(prompts) do
				local class = prop(p, "ClassName")
				local parent = prop(p, "Parent")
				-- TouchTransmitters on characters and tools are just hit detection
				local skip = false
				if class == "TouchTransmitter" then
					for c in pairs(playerChars) do
						if inside(p, c) then skip = true break end
					end
				end
				if not skip then
					counts[class] = (counts[class] or 0) + 1
					local key = class .. "  " .. norm(parent and ctx.path(parent) or "nil")
					if class == "ProximityPrompt" then
						key = key .. "  action='" .. short(prop(p, "ActionText"), 40) .. "' object='" .. short(prop(p, "ObjectText"), 40)
							.. "' hold=" .. short(prop(p, "HoldDuration")) .. " range=" .. short(prop(p, "MaxActivationDistance"))
							.. " key=" .. short(prop(p, "KeyboardKeyCode"))
					elseif class == "ClickDetector" then
						key = key .. "  range=" .. short(prop(p, "MaxActivationDistance"))
					end
					if not groups[key] then groups[key] = {} order[#order + 1] = key end
					table.insert(groups[key], p)
				end
				ctx.breathe()
			end
			table.sort(order)
			for _, key in ipairs(order) do
				local rows = nearestFirst(groups[key], function(p) return positionOf(prop(p, "Parent")) end)
				put(key .. "  x" .. #rows .. "  nearest d=" .. studs(rows[1].d) .. " " .. xyz(rows[1].pos) .. suffix(prop(rows[1].item, "Parent")))
			end
			local text = {}
			for _, k in ipairs(sortedKeys(counts)) do text[#text + 1] = k .. " x" .. counts[k] end
			if #text > 0 then ctx.finding("Interactables: " .. table.concat(text, ", ") .. " (" .. #order .. " groups)") end
		end)

		ctx.section("REPLICATEDSTORAGE DATA", function(put)
			if not RS then return end
			put("-- folders and configurations")
			local lines = {}
			for _, f in ipairs(rsFolders) do
				local list = kids(f)
				local names = {}
				for i = 1, math.min(#list, 8) do names[i] = tostring(prop(list[i], "Name")) end
				lines[#lines + 1] = ctx.path(f) .. "  children=" .. #list .. (#list > 0 and ("  e.g. " .. table.concat(names, ", ")) or "") .. suffix(f)
				ctx.breathe()
			end
			table.sort(lines)
			for i = 1, math.min(#lines, 500) do put(lines[i]) end
			if #lines > 500 then put((#lines - 500) .. " more folders not listed") end
			put("")
			put("-- value objects (" .. #rsValues .. ")")
			ctx.grouped(rsValues, function(v)
				return ctx.path(v) .. " [" .. tostring(prop(v, "ClassName")) .. "] = " .. short(prop(v, "Value"))
			end, put)
			if #rsValues > 0 or #rsFolders > 0 then
				local tops = {}
				for _, f in ipairs(rsFolders) do
					if prop(f, "Parent") == RS and #tops < 15 then tops[#tops + 1] = tostring(prop(f, "Name")) end
				end
				ctx.finding("ReplicatedStorage: " .. #rsValues .. " value objects, " .. #rsFolders .. " folders; top level: " .. table.concat(tops, ", "))
			end
		end)

		local gui = lp and child(lp, "PlayerGui")
		local function visible(d)
			local cur = d
			for _ = 1, 40 do
				if not cur or cur == gui then return true end
				if isA(cur, "GuiObject") and prop(cur, "Visible") == false then return false end
				if isA(cur, "LayerCollector") and prop(cur, "Enabled") == false then return false end
				cur = prop(cur, "Parent")
			end
			return true
		end
		local function guiPath(d)
			local p = ctx.path(d)
			return p:match("PlayerGui%.(.*)$") or p
		end

		ctx.section("GUI BUTTONS", function(put)
			if not gui then put("no PlayerGui") return end
			local shown, hidden = {}, {}
			for _, d in ipairs(descendants(gui)) do
				if isA(d, "GuiButton") then
					local text = isA(d, "TextButton") and prop(d, "Text") or ""
					local line = guiPath(d) .. (text ~= "" and ("  '" .. short(text, 60) .. "'") or "") .. suffix(d)
					local list = visible(d) and shown or hidden
					list[#list + 1] = line
				end
				ctx.breathe()
			end
			put("-- visible (" .. #shown .. ")")
			ctx.grouped(shown, function(s) return s end, put)
			put("-- hidden (" .. #hidden .. ")")
			ctx.grouped(hidden, function(s) return s end, put)
		end)

		ctx.section("VISIBLE SCREEN TEXT", function(put)
			if not gui then put("no PlayerGui") return end
			for _, d in ipairs(descendants(gui)) do
				if isA(d, "TextLabel") or isA(d, "TextBox") or isA(d, "TextButton") then
					local text = prop(d, "Text")
					if text and text ~= "" and visible(d) then put(guiPath(d) .. " = " .. short(text, 120)) end
				end
				ctx.breathe()
			end
		end)

		ctx.section("MODULESCRIPTS (names only, never required)", function(put)
			ctx.grouped(modules, function(m) return ctx.path(m) end, put)
		end)

		ctx.section("CLIENT ANTI-CHEAT EVIDENCE", function(put)
			put("-- LocalScripts (" .. #localScripts .. ")")
			ctx.grouped(localScripts, function(s) return ctx.path(s) end, put)
			put("")
			put("-- suspicious names (a name alone proves nothing; server checks are invisible from here)")
			local function suspicious(name)
				local low = name:lower()
				return low:find("anti[%s_%-]?cheat") or low:find("anti[%s_%-]?exploit") or low:find("exploit") or low:find("cheat")
					or low:find("detect") or low:find("security") or low:find("^anti") or name:find("Anti%u")
			end
			local named = {}
			local function scan(list)
				for _, d in ipairs(list or {}) do
					local name = tostring(prop(d, "Name"))
					if suspicious(name) then named[#named + 1] = d end
					ctx.breathe()
				end
			end
			scan(localScripts)
			scan(modules)
			scan(ctx.remotes)
			ctx.grouped(named, function(d) return tostring(prop(d, "ClassName")) .. "  " .. ctx.path(d) end, put)
			if #named > 0 then
				local names = {}
				for i = 1, math.min(#named, 6) do names[#names + 1] = tostring(prop(named[i], "Name")) end
				ctx.finding("Anti-cheat hints: " .. #named .. " suspicious names (" .. table.concat(names, ", ") .. ")")
			end
		end)
	end

	-- separate from world() because it needs the decompiled sources, which are read after the world is looked at
	local function worldSources(ctx)
		ctx.section("CLIENT ANTI-CHEAT SOURCE LINES", function(put)
			local sources = ctx.sources or {}
			if #sources == 0 then put("no decompiled sources, so nothing could be checked here") return end
			local hits, hitScripts, seenSource = 0, {}, {}
			for _, s in ipairs(sources) do
				local path = tostring(s.path)
				if type(s.source) == "string" and not seenSource[s.source] and not path:find("PlayerModule") and not path:find("RbxCharacterSounds") then
					seenSource[s.source] = true
					local n, here = 0, 0
					for line in (s.source .. "\n"):gmatch("([^\n]*)\n") do
						n = n + 1
						local why
						if line:find(":Kick%s*%(") then
							why = "kick"
						elseif line:find("GetPropertyChangedSignal%s*%(%s*[\"']WalkSpeed") or line:find("GetPropertyChangedSignal%s*%(%s*[\"']JumpPower")
							or line:find("GetPropertyChangedSignal%s*%(%s*[\"']JumpHeight") then
							why = "humanoid watcher"
						elseif line:find("gethui") or line:find("getgenv") or line:find("identifyexecutor") then
							why = "executor probe"
						elseif line:find("LogService") or line:find("ScriptContext") then
							why = "log/error watcher"
						end
						if why and here < 8 and hits < 300 then
							here = here + 1
							hits = hits + 1
							put(why .. "  " .. path .. ":" .. n .. "  " .. ctx.short(line, 160))
							if here == 1 then hitScripts[#hitScripts + 1] = path end
						end
						if n % 500 == 0 then ctx.breathe() end
					end
				end
				ctx.breathe()
			end
			if hits > 0 then ctx.finding("Anti-cheat source lines: " .. hits .. " lines (kick, watchers, probes) in " .. #hitScripts .. " scripts") end
		end)
	end
	PARTS.worldSources = worldSources

	PARTS.world = world
end
-- LIVE: passive observation window + optional outgoing spy. Never fires or invokes anything.
do
	local MAX_LISTEN = 600 -- seconds, for listen and spy
	local MAX_CONNECT = 2000 -- remotes listened to
	local SHAPED_CALLS = 200 -- calls per remote whose argument shape is examined
	local SAMPLES = 3 -- distinct shapes printed per remote
	local MAX_TRACKED = 4000 -- player/character instances polled
	local MAX_VALUES = 20000 -- attribute/value keys remembered
	local MAX_GROUPS = 400 -- workspace add/remove groups
	local MAX_CHURN = 20000 -- workspace events examined
	local SPY_KEYS, SPY_PER_KEY, SPY_TOTAL, SPY_TIMELINE = 20, 3, 600, 120

	-- ===== safe serializer =====
	local function clip(s, n)
		local cut = #s > n
		s = s:sub(1, n):gsub("[%z\1-\31\127]", " ")
		return cut and (s .. "...") or s
	end

	local function str(s)
		if #s > 80 then return '"' .. clip(s, 60) .. '" (' .. #s .. " bytes)" end
		return '"' .. clip(s, 80) .. '"'
	end

	local function pathOf(ctx, inst)
		local ok, p = pcall(ctx.path, inst)
		return ok and tostring(p) or "?"
	end

	local function classOf(inst)
		local ok, c = pcall(function() return inst.ClassName end)
		return ok and tostring(c) or "?"
	end

	-- keys of a table, bounded and in a stable order (next() runs no metamethods)
	local function keysOf(t)
		local keys, n, k = {}, 0, next(t)
		while k ~= nil and n < 200 do
			n = n + 1
			keys[n] = k
			k = next(t, k)
		end
		table.sort(keys, function(a, b)
			if type(a) == "number" and type(b) == "number" then return a < b end
			local x = (type(a) == "string" or type(a) == "number") and tostring(a) or type(a)
			local y = (type(b) == "string" or type(b) == "number") and tostring(b) or type(b)
			return x < y
		end)
		local isArray = n > 0
		for i = 1, n do
			if keys[i] ~= i then isArray = false break end
		end
		return keys, n, isArray, k ~= nil
	end

	local function ser(ctx, v, depth, seen, st)
		st.n = st.n + 1
		if st.n > 120 then return "..." end
		local t = typeof(v)
		if t == "nil" or t == "boolean" then return tostring(v) end
		if t == "number" then return (v % 1 == 0 and math.abs(v) < 1e15) and string.format("%.0f", v) or string.format("%.6g", v) end
		if t == "string" then return str(v) end
		if t == "function" or t == "thread" then return "<" .. t .. ">" end
		if t == "table" then
			if seen[v] then return "<cycle>" end
			if depth >= 4 then return "{...}" end
			seen[v] = true
			local keys, n, isArray, more = keysOf(v)
			local out = {}
			for i = 1, math.min(n, 12) do
				local k = keys[i]
				local val = ser(ctx, rawget(v, k), depth + 1, seen, st)
				if isArray then
					out[i] = val
				else
					local kk = type(k) == "string" and clip(k, 40) or ("[" .. ((type(k) == "number" or type(k) == "boolean") and tostring(k) or "<" .. typeof(k) .. ">") .. "]")
					out[i] = kk .. "=" .. val
				end
			end
			seen[v] = nil
			if n > 12 then out[#out + 1] = "+" .. (n - 12) .. (more and "+" or "") .. " more" end
			return "{" .. table.concat(out, ", ") .. "}"
		end
		local ok, s = pcall(function()
			if t == "Instance" then return "<" .. classOf(v) .. " " .. clip(pathOf(ctx, v), 120) .. ">" end
			if t == "Vector3" then return string.format("Vector3(%.2f, %.2f, %.2f)", v.X, v.Y, v.Z) end
			if t == "Vector2" then return string.format("Vector2(%.2f, %.2f)", v.X, v.Y) end
			if t == "CFrame" then
				local p, l = v.Position, v.LookVector
				return string.format("CFrame(pos %.2f, %.2f, %.2f look %.2f, %.2f, %.2f)", p.X, p.Y, p.Z, l.X, l.Y, l.Z)
			end
			if t == "buffer" then
				local len, hex = buffer.len(v), {}
				for i = 0, math.min(len, 16) - 1 do hex[#hex + 1] = string.format("%02x", buffer.readu8(v, i)) end
				return "buffer(" .. len .. " bytes: " .. table.concat(hex, " ") .. (len > 16 and " ..." or "") .. ")"
			end
			return t .. "(" .. clip(tostring(v), 80) .. ")"
		end)
		return ok and s or ("<" .. t .. ">")
	end

	local function show(ctx, v)
		local ok, s = pcall(ser, ctx, v, 0, {}, {n = 0})
		return ok and s or "<unreadable>"
	end

	local function showArgs(ctx, args)
		local out, st = {}, {n = 0}
		for i = 1, math.min(args.n, 10) do
			local ok, s = pcall(ser, ctx, args[i], 0, {}, st)
			out[i] = ok and s or "<unreadable>"
		end
		if args.n > 10 then out[#out + 1] = "+" .. (args.n - 10) .. " more args" end
		return "(" .. clip(table.concat(out, ", "), 600) .. ")"
	end

	-- types only, so that calls differing just in numbers count as one shape
	local function shape(v, depth, seen)
		local t = typeof(v)
		if t == "Instance" then return "Instance<" .. classOf(v) .. ">" end
		if t ~= "table" then return t end
		if seen[v] then return "cycle" end
		if depth >= 3 then return "table" end
		seen[v] = true
		local keys, n, isArray = keysOf(v)
		local out, had = {}, {}
		if isArray then
			for i = 1, math.min(n, 8) do
				local s = shape(rawget(v, keys[i]), depth + 1, seen)
				if not had[s] then had[s] = true out[#out + 1] = s end
			end
		elseif n > 12 then
			out[1] = "many keys"
		else
			for i = 1, n do
				local k = keys[i]
				out[i] = (type(k) == "string" and clip(k, 40) or typeof(k)) .. ":" .. shape(rawget(v, k), depth + 1, seen)
			end
		end
		seen[v] = nil
		return (isArray and "[" or "{") .. table.concat(out, ",") .. (isArray and "]" or "}")
	end

	local function argShape(args)
		local out = {}
		for i = 1, math.min(args.n, 10) do
			local v = args[i]
			-- a short leading string is usually an action name, keep it
			if i == 1 and type(v) == "string" and #v <= 32 then out[i] = v else out[i] = shape(v, 0, {}) end
		end
		return args.n .. ":" .. table.concat(out, ",")
	end

	local function sortedByName(map)
		local list = {}
		for _, e in pairs(map) do list[#list + 1] = e end
		table.sort(list, function(a, b) return a.name < b.name end)
		return list
	end

	-- ===== window =====
	PARTS.live = function(ctx)
		local listen = math.clamp(tonumber(ctx.opts and ctx.opts.listen) or 20, 0, MAX_LISTEN)
		local spy = math.clamp(tonumber(ctx.opts and ctx.opts.spy) or 0, 0, MAX_LISTEN)
		local env = ctx.env or {}

		local active = true -- passive listeners record only while true
		local connections = {}
		local events, eventCount, listened, skipped = {}, 0, {}, 0
		local values, valueCount, valuesFull = {}, 0, false
		local groups, groupCount, churn, groupOverflow = {}, 0, 0, 0
		local remoteSet = {}
		local problems = {}

		local function connect(signal, fn)
			local c = signal:Connect(fn)
			connections[#connections + 1] = c
		end

		local function disconnectAll()
			active = false
			for i = #connections, 1, -1 do
				local c = connections[i]
				pcall(function() c:Disconnect() end)
				connections[i] = nil
			end
		end

		-- incoming
		local function onEvent(remote, ...)
			local e = events[remote]
			if not e then
				e = {name = pathOf(ctx, remote), class = classOf(remote), calls = 0, shapes = {}, samples = {}, more = 0}
				events[remote] = e
				eventCount = eventCount + 1
			end
			e.calls = e.calls + 1
			if e.calls > SHAPED_CALLS then return end
			local args = table.pack(...)
			local s = argShape(args)
			if e.shapes[s] then return end
			e.shapes[s] = true
			if #e.samples < SAMPLES then
				e.samples[#e.samples + 1] = showArgs(ctx, args)
			else
				e.more = e.more + 1
			end
		end

		local function listenTo(remote)
			if listened[remote] then return end
			local class = classOf(remote)
			if class ~= "RemoteEvent" and class ~= "UnreliableRemoteEvent" then return end
			if #connections >= MAX_CONNECT then skipped = skipped + 1 return end
			local ok = pcall(function()
				connect(remote.OnClientEvent, function(...)
					if active then pcall(onEvent, remote, ...) end
				end)
			end)
			if ok then listened[remote] = true else skipped = skipped + 1 end
		end

		-- workspace churn
		local function onChurn(d, field)
			churn = churn + 1
			if churn > MAX_CHURN then return end
			local parent = d.Parent
			local name = (parent and pathOf(ctx, parent) or "nil") .. " / " .. clip(tostring(d.Name), 60) .. " [" .. classOf(d) .. "]"
			local g = groups[name]
			if not g then
				if groupCount >= MAX_GROUPS then groupOverflow = groupOverflow + 1 return end
				g = {name = name, added = 0, removed = 0}
				groups[name] = g
				groupCount = groupCount + 1
			end
			g[field] = g[field] + 1
		end

		-- player and character attributes / value objects, polled (no connections needed).
		-- Anything not in the first snapshot is reported as appearing.
		local function note(inst, key, value, first)
			local slot = values[inst]
			if not slot then slot = {} values[inst] = slot end
			local e = slot[key]
			if not e then
				if valueCount >= MAX_VALUES then valuesFull = true return end
				valueCount = valueCount + 1
				e = {last = value, changes = 0}
				if not first then e.changes, e.old, e.name = 1, "(not there)", pathOf(ctx, inst) .. " " .. key end
				slot[key] = e
			elseif e.last ~= value and (e.last == e.last or value == value) then
				if e.changes == 0 then e.old, e.name = show(ctx, e.last), pathOf(ctx, inst) .. " " .. key end
				e.changes = e.changes + 1
				e.last = value
			end
		end

		local function poll(first)
			local lp = game:GetService("Players").LocalPlayer
			if not lp then return end
			local list = {lp}
			local function addTree(root)
				if not root then return end
				local ok, desc = pcall(function() return root:GetDescendants() end)
				if not ok then return end
				for _, d in ipairs(desc) do
					if #list >= MAX_TRACKED then return end
					list[#list + 1] = d
				end
			end
			local okc, char = pcall(function() return lp.Character end)
			if okc and char then
				list[#list + 1] = char
				addTree(char)
			end
			addTree(lp)
			for _, inst in ipairs(list) do
				local present = {}
				local oka, attributes = pcall(function() return inst:GetAttributes() end)
				if oka then
					for k, v in pairs(attributes) do
						local key = "@" .. tostring(k)
						present[key] = true
						note(inst, key, v, first)
					end
				end
				local okv, isValue = pcall(function() return inst:IsA("ValueBase") end)
				if okv and isValue then
					local got, v = pcall(function() return inst.Value end)
					if got then
						present[".Value"] = true
						note(inst, ".Value", v, first)
					end
				end
				-- an attribute that vanished
				if oka and values[inst] then
					for key, e in pairs(values[inst]) do
						if key ~= ".Value" and not present[key] and e.last ~= nil then note(inst, key, nil, false) end
					end
				end
				ctx.breathe()
			end
		end

		-- ===== outgoing spy =====
		local spying, spyInstalled, spyState = false, false, "off (opts.spy = 0)"
		local original
		local calls, timeline, stored, spyTotal = {}, {}, 0, 0
		local started = 0

		-- runs inside the hook: no namecalls (they would replace the pending method), no yields, no serializing
		local function record(checkcaller, self, method, ...)
			if checkcaller() then return end
			if not remoteSet[self] then
				if typeof(self) ~= "Instance" then return end
				local class = self.ClassName
				if class ~= "RemoteEvent" and class ~= "RemoteFunction" and class ~= "UnreliableRemoteEvent" then return end
				remoteSet[self] = true
			end
			local byMethod = calls[self]
			if not byMethod then byMethod = {} calls[self] = byMethod end
			local e = byMethod[method]
			if not e then e = {count = 0, keys = {}, nkeys = 0, packs = {}} byMethod[method] = e end
			e.count = e.count + 1
			spyTotal = spyTotal + 1
			if stored >= SPY_TOTAL then return end
			local first = ...
			local key = tostring(select("#", ...)) .. type(first)
			if type(first) == "string" and #first <= 32 then key = key .. first end
			local have = e.keys[key]
			if not have then
				if e.nkeys >= SPY_KEYS then return end
				e.nkeys = e.nkeys + 1
				have = 0
			end
			if have >= SPY_PER_KEY then return end
			e.keys[key] = have + 1
			local args = table.pack(...)
			stored = stored + 1
			e.packs[#e.packs + 1] = args
			if #timeline < SPY_TIMELINE then
				timeline[#timeline + 1] = {at = os.clock() - started, remote = self, method = method, args = args}
			end
		end

		local hookmm = hookmetamethod or env.hookmetamethod
		local function installSpy()
			local getmethod = getnamecallmethod or env.getnamecallmethod
			local wrap = newcclosure or env.newcclosure
			local caller = checkcaller or env.checkcaller
			local missing = {}
			if not hookmm then missing[#missing + 1] = "hookmetamethod" end
			if not getmethod then missing[#missing + 1] = "getnamecallmethod" end
			if not wrap then missing[#missing + 1] = "newcclosure" end
			if not caller then missing[#missing + 1] = "checkcaller" end
			if #missing > 0 then
				spyState = "unavailable, executor lacks " .. table.concat(missing, ", ")
				return
			end
			local ok, err = pcall(function()
				local hook = wrap(function(self, ...)
					if spying then
						local method = getmethod()
						if method == "FireServer" or method == "InvokeServer" or method == "fireServer" or method == "invokeServer" then
							pcall(record, caller, self, method, ...)
						end
					end
					return original(self, ...)
				end)
				original = hookmm(game, "__namecall", hook)
				assert(original, "hookmetamethod returned no original")
			end)
			if ok then
				spying, spyInstalled, spyState = true, true, "ran"
			else
				spyState = "hook failed: " .. tostring(err)
			end
		end

		local function removeSpy()
			spying = false
			if not spyInstalled then return end
			spyInstalled = false
			local ok = pcall(hookmm, game, "__namecall", original)
			spyState = spyState .. (ok and ", original __namecall restored" or ", restore failed so the hook stays as a pass-through until rejoin")
		end

		local elapsed = 0
		local ok, err = pcall(function()
			for _, r in ipairs(ctx.remotes or {}) do remoteSet[r] = true end
			if listen > 0 then
				for _, r in ipairs(ctx.remotes or {}) do listenTo(r) ctx.breathe() end
				pcall(function()
					connect(game:GetService("ReplicatedStorage").DescendantAdded, function(d)
						if active then pcall(listenTo, d) end
					end)
				end)
				local okw, werr = pcall(function()
					local ws = game:GetService("Workspace")
					connect(ws.DescendantAdded, function(d)
						if active then pcall(onChurn, d, "added") end
					end)
					connect(ws.DescendantRemoving, function(d)
						if active then pcall(onChurn, d, "removed") end
					end)
				end)
				if not okw then problems[#problems + 1] = "workspace watch failed: " .. tostring(werr) end
				local okp, perr = pcall(poll, true)
				if not okp then problems[#problems + 1] = "value snapshot failed: " .. tostring(perr) end
			end
			started = os.clock()
			if spy > 0 then installSpy() end

			local spyFor = spying and spy or 0
			if listen > 0 and spyFor > 0 then
				ctx.say("Watching now (" .. listen .. "s listen, " .. spyFor .. "s spy). PLAY: do each action once - use a tool, open menus, buy, interact, do a job.")
			elseif listen > 0 then
				ctx.say("Watching for " .. listen .. "s. PLAY normally: move, use a tool, open menus, interact.")
			elseif spyFor > 0 then
				ctx.say("Spy on for " .. spyFor .. "s. PLAY: do each action once (use, buy, equip, interact).")
			end

			local listening = listen > 0
			local rounds = 0
			while (listening or spying) and rounds < 2000 do
				rounds = rounds + 1
				local now = os.clock() - started
				local nextStop = 1
				if listening then nextStop = math.min(nextStop, listen - now) end
				if spying then nextStop = math.min(nextStop, spy - now) end
				task.wait(math.max(nextStop, 0.03))
				now = os.clock() - started
				if listening then
					local okp, perr = pcall(poll, false)
					if not okp and #problems < 5 then problems[#problems + 1] = "poll failed: " .. tostring(perr) end
					if now >= listen then
						elapsed = now
						listening = false
						disconnectAll()
					end
				end
				if spying and now >= spy then removeSpy() end
			end
		end)
		disconnectAll()
		removeSpy()
		if elapsed <= 0 then elapsed = math.max(os.clock() - started, 0.001) end
		if not ok then problems[#problems + 1] = "window stopped early: " .. tostring(err) end
		ctx.say("Watch window over, writing the report.")

		-- ===== report =====
		local busiest = {}
		for _, e in pairs(events) do busiest[#busiest + 1] = e end
		table.sort(busiest, function(a, b)
			if a.calls ~= b.calls then return a.calls > b.calls end
			return a.name < b.name
		end)

		ctx.section("LIVE: SERVER -> CLIENT EVENTS (" .. listen .. "s)", function(put)
			for _, p in ipairs(problems) do put("! " .. p) end
			local n = 0
			for _ in pairs(listened) do n = n + 1 end
			put("listened to " .. n .. " remotes, " .. eventCount .. " fired" .. (skipped > 0 and (", " .. skipped .. " not listened (limit or error)") or ""))
			for _, e in ipairs(busiest) do
				put(e.name .. " [" .. e.class .. "]  calls=" .. e.calls .. "  rate=" .. string.format("%.2f", e.calls / elapsed) .. "/s")
				for _, s in ipairs(e.samples) do put("    " .. s) end
				if e.more > 0 then put("    +" .. e.more .. " more argument shapes") end
			end
		end)

		local changed = {}
		for _, slot in pairs(values) do
			for _, e in pairs(slot) do
				if e.changes > 0 then changed[#changed + 1] = e end
			end
		end
		table.sort(changed, function(a, b) return a.name < b.name end)

		ctx.section("LIVE: PLAYER/CHARACTER ATTRIBUTE AND VALUE CHANGES", function(put)
			if valuesFull then put("(value limit reached, some not tracked)") end
			for _, e in ipairs(changed) do
				put(e.name .. ": " .. e.old .. " -> " .. (e.last == nil and "(gone)" or show(ctx, e.last)) .. (e.changes > 1 and ("   (" .. e.changes .. " changes seen)") or ""))
			end
		end)

		ctx.section("LIVE: WORKSPACE ADDED (+) / REMOVED (-)", function(put)
			for _, g in ipairs(sortedByName(groups)) do
				put("+" .. g.added .. " -" .. g.removed .. "  " .. g.name)
			end
			if groupOverflow > 0 then put("(" .. groupOverflow .. " events in groups past the limit)") end
			if churn > MAX_CHURN then put("(" .. (churn - MAX_CHURN) .. " events past the limit not examined)") end
		end)

		if spy > 0 then
			ctx.section("LIVE: OUTGOING CALLS BY THE GAME (" .. spy .. "s spy)", function(put)
				put("spy " .. spyState .. "; " .. spyTotal .. " calls seen")
				local list = {}
				for remote, byMethod in pairs(calls) do
					for method, e in pairs(byMethod) do
						list[#list + 1] = {name = pathOf(ctx, remote) .. ":" .. method, e = e}
					end
				end
				table.sort(list, function(a, b) return a.name < b.name end)
				for _, item in ipairs(list) do
					put(item.name .. "  calls=" .. item.e.count)
					local had, n = {}, 0
					for _, args in ipairs(item.e.packs) do
						local oks, s = pcall(argShape, args)
						s = oks and s or "?"
						if not had[s] then
							had[s] = true
							n = n + 1
							if n <= SAMPLES then put("    " .. showArgs(ctx, args)) end
						end
					end
					if n > SAMPLES then put("    +" .. (n - SAMPLES) .. " more argument shapes") end
				end
				if #timeline > 0 then
					put("-- order of calls (first " .. SPY_PER_KEY .. " per remote and action) --")
					for _, t in ipairs(timeline) do
						put(string.format("%6.1fs  ", t.at) .. pathOf(ctx, t.remote) .. ":" .. t.method .. showArgs(ctx, t.args))
					end
				end
			end)
		end

		if busiest[1] then
			local top = {}
			for i = 1, math.min(#busiest, 3) do top[i] = busiest[i].name .. " x" .. busiest[i].calls end
			ctx.finding("Live: the server fired " .. eventCount .. " remotes; busiest: " .. table.concat(top, ", "))
		elseif listen > 0 then
			ctx.finding("Live: no server events seen in " .. listen .. "s")
		end
		if #changed > 0 then ctx.finding("Live: " .. #changed .. " player/character attributes or values changed") end
		if spy > 0 then ctx.finding("Spy: " .. spyTotal .. " outgoing calls seen (" .. spyState .. ")") end
	end
end

do
	-- Remotes grouped by likely purpose (a keyword guess), joined with the client lines that call them.
	-- Reads names and decompiled text only.
	local MAX_REMOTES = 3000     -- remote instances classified
	local MAX_PER_GROUP = 150    -- remotes printed per purpose
	local MAX_FORMS = 6          -- argument forms printed per remote
	local MAX_SITES = 8000
	local MAX_SOURCE = 900000    -- characters read per script
	local TIME_BUDGET = 5        -- seconds spent reading scripts

	-- order matters: on a tied score the earlier group wins
	local GROUPS = {
		{"codes", "code redeem redeemcode promo promocode voucher"},
		{"admin / moderation", "admin ban kick moderator moderation command cmd report mute"},
		{"anticheat / telemetry", "anticheat cheat exploit detect detection flag heartbeat analytics telemetry log error ping"},
		{"rolls / gacha", "roll reroll spin gacha crate egg hatch summon lootbox rarity banner luck lucky"},
		{"quests / rewards", "quest mission task achievement objective bounty reward claim daily streak"},
		{"economy / shop", "coin cash money gem gold currency buy purchase shop store sell price trade gift product gamepass bank deposit withdraw pay"},
		{"combat", "attack damage hit hurt kill weapon gun shoot reload swing punch skill ability cast parry block combat bullet melee pvp duel stun projectile"},
		{"movement", "move movement dash jump sprint teleport warp spawn respawn fly ride mount climb slide position speed travel portal crouch dodge"},
		{"items / inventory", "equip unequip inventory item backpack tool pet drop pickup collect craft upgrade merge evolve fuse consume loot chest"},
		{"data / settings", "data save load profile stat setting sync replicate replica leaderboard session"},
		{"social", "chat message party invite friend team guild clan emote vote"},
		{"ui / effects", "ui gui notify notification popup effect vfx sfx sound camera anim animation tween cutscene tutorial dialog dialogue"},
	}
	local WORD = {} -- word -> group index
	for i, g in ipairs(GROUPS) do
		for w in g[2]:gmatch("[%a_]+") do if not WORD[w] then WORD[w] = i end end
	end

	local function words(text)
		local out = {}
		local spaced = tostring(text):gsub("(%l)(%u)", "%1 %2"):gsub("(%u)(%u%l)", "%1 %2"):lower()
		for w in spaced:gmatch("%a+") do out[#out + 1] = w end
		return out
	end

	local function lookup(w)
		if WORD[w] then return WORD[w], w end
		local one = w:match("^(.-)s$")
		if one and WORD[one] then return WORD[one], one end
		return nil
	end

	-- adds the matches of one piece of text; each group counts once per kind of evidence
	local function score(scores, why, text, weight, kind)
		local done = {}
		local function hit(g, w)
			if done[g] then return end
			done[g] = true
			scores[g] = (scores[g] or 0) + weight
			why[g] = why[g] or {}
			if #why[g] < 3 then why[g][#why[g] + 1] = kind .. " '" .. w .. "'" end
		end
		for _, w in ipairs(words(text)) do
			local g, k = lookup(w)
			if g then
				hit(g, k)
			elseif #w >= 7 then
				-- run-together lowercase names such as "buyitem"; one hit per group
				for i, grp in ipairs(GROUPS) do
					for key in grp[2]:gmatch("%a+") do
						if #key >= 5 and w:find(key, 1, true) then hit(i, key) break end
					end
				end
				for _, pre in ipairs({"buy", "sell", "roll", "spin"}) do
					if w:sub(1, #pre) == pre then hit(WORD[pre], pre) end
				end
			end
		end
	end

	-- ===== reading source text =====
	local function skipString(s, i)
		local q = s:sub(i, i)
		local j = i + 1
		while true do
			local k = s:find("[\\\n" .. q .. "]", j)
			if not k then return #s + 1 end
			if s:sub(k, k) ~= "\\" then return k + 1 end
			j = k + 2
		end
	end

	-- splits the argument list that opens at s[open]
	local function splitArgs(s, open)
		local args, depth, i, from = {}, 0, open + 1, open + 1
		local limit = math.min(#s, open + 1500)
		while i <= limit do
			local k = s:find("[%(%)%[%]{}\"',%-]", i)
			if not k or k > limit then break end
			local c = s:sub(k, k)
			if c == '"' or c == "'" then
				i = skipString(s, k)
			elseif c == "-" then
				i = (s:sub(k + 1, k + 1) == "-") and ((s:find("\n", k, true) or limit) + 1) or k + 1
			elseif c == "(" or c == "[" or c == "{" then
				depth, i = depth + 1, k + 1
			elseif c == ")" or c == "]" or c == "}" then
				if depth == 0 then
					local last = s:sub(from, k - 1):match("^%s*(.-)%s*$")
					if last ~= "" then args[#args + 1] = last end
					return args
				end
				depth, i = depth - 1, k + 1
			else
				if depth == 0 then
					args[#args + 1] = s:sub(from, k - 1):match("^%s*(.-)%s*$")
					from = k + 1
				end
				i = k + 1
			end
		end
		args[#args + 1] = "..(cut)"
		return args
	end

	-- the expression that ends at line[stop]
	local function exprBefore(line, stop)
		local i, floor = stop, math.max(1, stop - 300)
		while i >= floor do
			local c = line:sub(i, i)
			if c == ")" or c == "]" then
				local depth, open = 0, c == ")" and "(" or "["
				while i >= floor do
					local d = line:sub(i, i)
					if d == c then depth = depth + 1 elseif d == open then depth = depth - 1 end
					i = i - 1
					if depth == 0 then break end
				end
			elseif c:match("[%w_]") then
				while i >= floor and line:sub(i, i):match("[%w_]") do i = i - 1 end
				local p = line:sub(i, i)
				if p == "." or p == ":" then i = i - 1 else break end
			else
				break
			end
		end
		return line:sub(i + 1, stop)
	end

	-- a literal argument is kept as written; everything else is reduced to its kind
	local function form(a)
		a = a:gsub("%s+", " ")
		if a:match('^"[^"]*"$') or a:match("^'[^']*'$") then
			return #a > 40 and (a:sub(1, 37) .. '..."') or a
		end
		if a == "true" or a == "false" or a == "nil" or a == "..." or a == "..(cut)" then return a end
		if tonumber(a) then return a end
		if a:sub(1, 1) == "{" then return #a > 60 and (a:sub(1, 57) .. "...}") or a end
		if a:match("^Vector3%.new%(") or a:match("^Vector2%.new%(") or a:match("^CFrame%.") then return "<" .. a:match("^%w+") .. ">" end
		if a:match("^Enum%.[%w_%.]+$") then return a end
		-- decompiler temporaries carry no meaning
		if a:match("^[uvpa]%d+$") then return "<var>" end
		if a:match("^[%a_][%w_%.]*$") then return "<" .. a:sub(1, 30) .. ">" end
		if a:sub(-1) == ")" then return "<call " .. (a:match("^[%a_][%w_%.:]*") or "?"):sub(1, 30) .. ">" end
		return "<expr>"
	end

	local function formOf(args, first)
		local out = {}
		for i = first, math.min(#args, first + 7) do out[#out + 1] = form(args[i]) end
		if #args >= first + 8 then out[#out + 1] = "+" .. (#args - first - 7) .. " args" end
		return "(" .. table.concat(out, ", ") .. ")"
	end

	-- remote name an expression points at, or nil
	local function nameOf(expr, known, alias)
		expr = expr:match("^%s*(.-)%s*$")
		local n = expr:match("[%.:]WaitForChild%(%s*[\"']([^\"']+)[\"'][^%(%)]*%)$")
			or expr:match("[%.:]FindFirstChild%(%s*[\"']([^\"']+)[\"'][^%(%)]*%)$")
			or expr:match("%[%s*[\"']([^\"']+)[\"']%s*%]$")
			or expr:match("^[%a_][%w_%.:]*%(%s*[\"']([^\"']+)[\"']%s*%)$")
		if n then return known[n] and n or nil end
		if alias[expr] then return alias[expr] end
		local last = expr:match("[%.]([%a_][%w_]*)$") or expr:match("^([%a_][%w_]*)$")
		if last and known[last] then return last end
		return nil
	end

	local WRAP_VERBS = {"fire", "invoke", "send", "call", "request", "post", "emit"}
	local function isWrapper(method)
		local m = method:lower()
		if m:find("child", 1, true) then return false end
		for _, v in ipairs(WRAP_VERBS) do if m:find(v, 1, true) then return true end end
		return false
	end

	local function shortScript(p)
		p = p:gsub("^Players%.[^%.]+%.", "")
		return (p:gsub("^ReplicatedStorage%.", "RS."))
	end

	local function readSource(ctx, st, src)
		local text = src.source
		if #text > MAX_SOURCE then text = text:sub(1, MAX_SOURCE) st.cut = st.cut + 1 end
		if not (text:find("Server", 1, true) or text:find("OnClient", 1, true) or text:find("[%.:]%a+%(%s*[\"']")) then return end
		local label = shortScript(tostring(src.path))
		local alias, known = {}, st.known
		local pos, n, len = 1, 0, #text

		local function add(name, verb, expr, line, argForm, listen)
			if st.count >= MAX_SITES then st.dropped = st.dropped + 1 return end
			st.count = st.count + 1
			local list = st.sites[name]
			if not list then list = {} st.sites[name] = list end
			list[#list + 1] = {verb = verb, expr = expr, where = label .. ":" .. line, script = tostring(src.name), form = argForm, listen = listen}
		end

		while pos <= len do
			local nl = text:find("\n", pos, true) or (len + 1)
			local line = text:sub(pos, nl - 1)
			n = n + 1
			if #line < 2000 and not line:find("^%s*%-%-") then
				local lhs, rhs = line:match("^%s*local%s+([%a_][%w_]*)%s*=%s*(.+)$")
				if not lhs then lhs, rhs = line:match("^%s*([%a_][%w_%.]*)%s*=%s*([^=].*)$") end
				if lhs then
					alias[lhs] = nameOf((rhs:gsub("%s*%-%-.*$", ""):gsub(";%s*$", "")), known, alias)
				end
				for _, verb in ipairs({"FireServer", "InvokeServer"}) do
					local from = 1
					while true do
						local s, e = line:find(verb, from, true)
						if not s then break end
						from = e + 1
						local sep = line:sub(s - 1, s - 1)
						if sep == ":" or sep == "." then
							local expr = exprBefore(line, s - 2)
							local args, first = nil, 1
							if line:sub(e + 1, e + 1) == "(" then
								args = splitArgs(text, pos + e)
							else
								-- pcall(remote.InvokeServer, remote, ...)
								local open = line:sub(1, s):match(".*()pcall%(")
								if open then args, first = splitArgs(text, pos + open + 4), 3 end
							end
							if args and expr ~= "" then
								local name = nameOf(expr, known, alias)
								if name then
									add(name, verb, expr, n, formOf(args, first))
								else
									st.unmatched = st.unmatched + 1
								end
							end
						end
					end
				end
				-- wrapper module calls whose first literal is a remote name: Net:Fire("Name", ...)
				local from = 1
				while true do
					local s, e, method, lit = line:find("[%.:]([%a_][%w_]*)%(%s*[\"']([^\"'\\]+)[\"']", from)
					if not s then break end
					from = e + 1
					if known[lit] and isWrapper(method) and method ~= "FireServer" and method ~= "InvokeServer" then
						local open = line:find("(", s, true)
						add(lit, "via " .. method .. " (name passed as text, guess)", "", n, formOf(splitArgs(text, pos + open - 1), 2))
					end
				end
				for _, event in ipairs({"OnClientEvent", "OnClientInvoke"}) do
					local s = line:find("." .. event, 1, true)
					if s then
						local expr = exprBefore(line, s - 1)
						local name = expr ~= "" and nameOf(expr, known, alias)
						if name then add(name, event, expr, n, nil, true) end
					end
				end
			end
			pos = nl + 1
			if n % 100 == 0 then ctx.breathe() end
		end
	end

	-- ===== report =====
	local function collect(ctx)
		local list, known, seen, skipped = {}, {}, {}, 0
		for _, r in ipairs(ctx.remotes or {}) do
			ctx.breathe()
			local ok, name, class = pcall(function() return r.Name, r.ClassName end)
			if ok then
				name = tostring(name)
				local full = tostring(ctx.path(r))
				-- copies under each player or numbered clones are one entry
				local key = full:gsub("^Players%.[^%.]+%.", "Players.*."):gsub("%d+", "#") .. "|" .. tostring(class)
				if seen[key] then
					seen[key].copies = seen[key].copies + 1
				elseif #list < MAX_REMOTES then
					local parent
					pcall(function() parent = r.Parent and r.Parent.Name end)
					local e = {name = name, class = tostring(class), path = full, parent = parent and tostring(parent), copies = 1}
					seen[key] = e
					list[#list + 1] = e
					known[name] = (known[name] or 0) + 1
				else
					skipped = skipped + 1
				end
			end
		end
		return list, known, skipped
	end

	-- sites of this remote: when several share a name, keep those whose expression names this one's parent
	local function sitesFor(st, e, parentsByName)
		local all = st.sites[e.name]
		if not all then return {}, false end
		if st.known[e.name] < 2 then return all, false end
		local out, shared = {}, false
		for _, s in ipairs(all) do
			local named = nil
			for parent in pairs(parentsByName[e.name]) do
				if s.expr:find("%f[%w_]" .. parent:gsub("%W", "%%%0") .. "%f[^%w_]") then
					named = named or {}
					named[parent] = true
				end
			end
			if not named then
				out[#out + 1], shared = s, true
			elseif e.parent and named[e.parent] then
				out[#out + 1] = s
			end
		end
		return out, shared
	end

	local function classify(e, sites)
		local scores, why = {}, {}
		score(scores, why, e.name, 4, "name")
		if e.parent and not e.parent:lower():find("^remote") and e.parent ~= "Events" and e.parent ~= "ReplicatedStorage" then
			score(scores, why, e.parent, 2, "folder")
		end
		local seenScript, seenLit, scripts, lits = {}, {}, 0, 0
		for _, s in ipairs(sites) do
			if not seenScript[s.script] and scripts < 3 then
				seenScript[s.script], scripts = true, scripts + 1
				score(scores, why, s.script, 1, "script")
			end
			local lit = s.form and s.form:match("^%([\"']([^\"']+)[\"']")
			if lit and not seenLit[lit] and lits < 4 then
				seenLit[lit], lits = true, lits + 1
				score(scores, why, lit, 1.5, "first arg")
			end
		end
		local best, top = nil, 1.4 -- a lone calling-script match is too weak
		for i = 1, #GROUPS do
			if (scores[i] or 0) > top then best, top = i, scores[i] end
		end
		if not best then return nil end
		local also = {}
		for i = 1, #GROUPS do
			if i ~= best and (scores[i] or 0) >= 2 then also[#also + 1] = GROUPS[i][1] end
		end
		return best, table.concat(why[best], ", "), also
	end

	local function printRemote(put, e)
		put(("  %s [%s]%s%s"):format(e.path, e.class, e.copies > 1 and ("  x" .. e.copies) or "",
			e.why and ("  guess from " .. e.why .. (#e.also > 0 and ("; also " .. table.concat(e.also, ", ")) or "")) or ""))
		local forms, order, listens = {}, {}, {}
		for _, s in ipairs(e.sites) do
			if s.listen then
				listens[#listens + 1] = s.where
			else
				local key = s.verb .. " " .. s.form
				local f = forms[key]
				if not f then
					f = {key = key, where = {}, n = 0}
					forms[key] = f
					order[#order + 1] = f
				end
				f.n = f.n + 1
				if #f.where < 2 then f.where[#f.where + 1] = s.where end
			end
		end
		if e.shared and #e.sites > 0 then put("      (name shared by several remotes: these lines may belong to another one)") end
		for i, f in ipairs(order) do
			if i > MAX_FORMS then put("      (" .. (#order - MAX_FORMS) .. " more argument forms)") break end
			put("      " .. f.key .. "  @ " .. table.concat(f.where, ", ") .. (f.n > #f.where and (" +" .. (f.n - #f.where)) or ""))
		end
		if #listens > 0 then
			put("      listens @ " .. table.concat(listens, ", ", 1, math.min(3, #listens)) .. (#listens > 3 and (" +" .. (#listens - 3)) or ""))
		end
	end

	PARTS["purpose"] = function(ctx)
		local list, known, skipped = collect(ctx)
		local st = {known = known, sites = {}, count = 0, dropped = 0, unmatched = 0, cut = 0, read = 0, unread = 0, failed = 0}
		local sources = ctx.sources or {}
		local started = os.clock()
		local seenText = {}
		if #list > 0 then
			for _, src in ipairs(sources) do
				if type(src) == "table" and type(src.source) == "string" then
					local key = tostring(src.name) .. "\0" .. src.source
					if os.clock() - started > TIME_BUDGET then
						st.unread = st.unread + 1
					elseif not seenText[key] then
						seenText[key] = true
						st.read = st.read + 1
						if not pcall(readSource, ctx, st, src) then st.failed = st.failed + 1 end
					end
				end
				ctx.breathe()
			end
		end

		local parentsByName = {}
		for _, e in ipairs(list) do
			if e.parent then
				parentsByName[e.name] = parentsByName[e.name] or {}
				parentsByName[e.name][e.parent] = true
			end
		end
		local groups, unknown, withSites = {}, {}, 0
		for _, e in ipairs(list) do
			e.sites, e.shared = sitesFor(st, e, parentsByName)
			for _, s in ipairs(e.sites) do
				if not s.listen then withSites = withSites + 1 break end
			end
			local g, why, also = classify(e, e.sites)
			if g then
				e.why, e.also = why, also
				groups[g] = groups[g] or {}
				table.insert(groups[g], e)
			else
				unknown[#unknown + 1] = e
			end
			ctx.breathe()
		end

		local function sorted(entries)
			-- remotes with client lines first
			table.sort(entries, function(a, b)
				local x, y = #a.sites > 0, #b.sites > 0
				if x ~= y then return x end
				return a.path < b.path
			end)
			return entries
		end

		ctx.section("REMOTES BY LIKELY PURPOSE (GUESS FROM NAMES)", function(put)
			if #list == 0 then put("no remotes visible") return end
			put("Every group is a keyword guess, not proof of what the server does. <...> = not a literal in the client code.")
			if #sources == 0 then
				put("No decompiled sources: grouped by remote and folder names only, no call lines.")
			else
				put(("%d scripts read; %d of %d remotes have a matched client call; %d Fire/Invoke lines matched no remote."):format(
					st.read, withSites, #list, st.unmatched))
			end
			if skipped > 0 then put(skipped .. " remotes not classified (limit)") end
			if st.unread > 0 then put(st.unread .. " scripts not read (time limit)") end
			if st.failed > 0 then put(st.failed .. " scripts could not be analysed") end
			if st.cut > 0 then put(st.cut .. " long scripts read only in part") end
			if st.dropped > 0 then put(st.dropped .. " call lines dropped (limit)") end
			local function block(title, entries)
				put("")
				put("-- " .. title .. ": " .. #entries)
				for i, e in ipairs(sorted(entries)) do
					if i > MAX_PER_GROUP then put("  (" .. (#entries - MAX_PER_GROUP) .. " more)") break end
					printRemote(put, e)
					ctx.breathe()
				end
			end
			for i, g in ipairs(GROUPS) do
				if groups[i] then block(g[1] .. " (guess)", groups[i]) end
			end
			if #unknown > 0 then block("purpose unclear", unknown) end
		end)

		if #list > 0 then
			local counts = {}
			for i, g in ipairs(GROUPS) do
				if groups[i] then counts[#counts + 1] = g[1] .. " " .. #groups[i] end
			end
			counts[#counts + 1] = "unclear " .. #unknown
			ctx.finding("Remote purposes (guess by name): " .. table.concat(counts, ", ") .. "; " .. withSites .. " with a matched client call")
		end
	end
end

do
	-- resource model: what on the local player looks like a resource, its max, who reads/writes it. Read only.
	local WHOLE = {hp = true, mp = true, sp = true, air = true, mana = true, food = true, water = true, heat = true, rage = true,
		ammo = true, mag = true, clip = true, fuel = true, gas = true, life = true, lives = true, blood = true, sleep = true,
		focus = true, power = true, boost = true, charge = true, armor = true, shield = true, uses = true}
	local PART = {"stamina", "health", "energy", "hunger", "thirst", "oxygen", "breath", "armour", "sanity", "fatigue", "tired",
		"exhaust", "endurance", "battery", "nitro", "durability", "temperature", "stress", "hydration", "bleed", "radiation",
		"poise", "posture", "willpower", "cooldown", "capacity", "magazine"}
	local GENERIC = {current = true, cur = true, value = true, amount = true, max = true, maximum = true, maxvalue = true,
		min = true, regen = true, rate = true, drain = true}
	local ROOT_CAP, ENTRY_CAP, REF_CAP, LOCAL_CAP = 6000, 120, 6, 60
	local WATCH_STEPS, WATCH_STEP, SCAN_SECONDS = 16, 0.25, 3

	local function get(inst, key)
		local ok, v = pcall(function() return inst[key] end)
		if ok then return v end
		return nil
	end
	local function call(inst, method, ...)
		local ok, v = pcall(function(...) return inst[method](inst, ...) end, ...)
		if ok then return v end
		return nil
	end
	local function norm(name) return (tostring(name):lower():gsub("[%s_%-]", "")) end
	local function isResourceName(name)
		local s = tostring(name)
		local low = s:lower()
		for _, w in ipairs(PART) do
			if low:find(w, 1, true) then return true end
		end
		local spaced = s:gsub("(%l)(%u)", "%1 %2"):gsub("(%u)(%u%l)", "%1 %2"):lower()
		for tok in spaced:gmatch("%a+") do
			if WHOLE[tok] then return true end
		end
		return false
	end
	local function pat(s) return (s:gsub("[%^%$%(%)%%%.%[%]%*%+%-%?]", "%%%0")) end

	-- one tracked number: an attribute, a value object, or a humanoid property
	local function collect(ctx, lp, char)
		local entries, scopes, seen, truncated = {}, {}, {}, false
		local function add(inst, kind, name, containerInst, value, note)
			local scope = scopes[containerInst]
			if not scope then scope = {} scopes[containerInst] = scope end
			local e = {inst = inst, kind = kind, name = tostring(name), container = containerInst, first = value, last = value,
				lo = value, hi = value, changes = 0, note = note, refs = {w = {}, r = {}}, nw = 0, nr = 0}
			entries[#entries + 1] = e
			scope[norm(name)] = scope[norm(name)] or e
			return e
		end
		local function visit(d, note)
			if seen[d] then return end
			seen[d] = true
			local attrs = call(d, "GetAttributes")
			if type(attrs) == "table" then
				local keys = {}
				for k, v in pairs(attrs) do
					if type(v) == "number" then keys[#keys + 1] = k end
				end
				table.sort(keys)
				for _, k in ipairs(keys) do add(d, "attribute", k, d, attrs[k], note) end
			end
			if call(d, "IsA", "ValueBase") then
				local v = get(d, "Value")
				if type(v) == "number" then
					local e = add(d, "value", get(d, "Name"), get(d, "Parent") or d, v, note)
					local cap = get(d, "MaxValue")
					if type(cap) == "number" then e.constrained = cap end
				end
			elseif call(d, "IsA", "Humanoid") then
				for _, prop in ipairs({"Health", "MaxHealth"}) do
					local v = get(d, prop)
					if type(v) == "number" then add(d, "property", prop, d, v, note) end
				end
			end
		end
		local function walk(root, note, skip)
			if not root then return end
			visit(root, note)
			local n = 0
			local function down(node)
				for _, c in ipairs(call(node, "GetChildren") or {}) do
					if n >= ROOT_CAP then truncated = true return end
					if c ~= skip then
						n = n + 1
						visit(c, note)
						ctx.breathe()
						down(c)
					end
				end
			end
			down(root)
		end
		walk(char)
		local gui = lp and call(lp, "FindFirstChildOfClass", "PlayerGui")
		walk(lp, nil, gui)
		walk(gui, "under PlayerGui, may be display only")
		-- folders named after this player elsewhere (a guess that they hold this player's data)
		if lp then
			local name, id = get(lp, "Name"), tostring(get(lp, "UserId"))
			local roots = 0
			for _, d in ipairs(ctx.instances or {}) do
				local n = get(d, "Name")
				if (n == name or n == id) and d ~= lp and d ~= char and not seen[d] and roots < 8 then
					roots = roots + 1
					walk(d, "guess: per-player data, matched by folder name")
				end
				ctx.breathe()
			end
		end
		return entries, scopes, truncated
	end

	local function findMax(e, scopes)
		local scope = scopes[e.container] or {}
		local b = norm(e.name)
		if b:find("^max") or b:find("max$") or b:find("maximum") then return nil end
		if e.constrained then return nil end
		local bare = b:gsub("^current", ""):gsub("^cur", "")
		if bare == "" or bare == "value" or bare == "amount" then
			return scope.max or scope.maxvalue or scope.maximum
		end
		for _, k in ipairs({"max" .. b, b .. "max", "maximum" .. b, b .. "maximum", "max" .. bare, bare .. "max"}) do
			if scope[k] and scope[k] ~= e then return scope[k] end
		end
		if e.kind == "value" then
			local own = scopes[e.inst]
			if own then return own.max or own.maxvalue or own.maximum or own["max" .. b] end
		end
		return nil
	end

	local function select(entries, scopes, path)
		local chosen, isMax = {}, {}
		for _, e in ipairs(entries) do
			e.max = findMax(e, scopes)
			if e.max then isMax[e.max] = true end
		end
		for _, e in ipairs(entries) do
			local hit = isResourceName(e.name)
			local container = get(e.container, "Name")
			local generic = GENERIC[norm(e.name)]
			if generic and container and isResourceName(container) then
				hit = true
				e.parentName = tostring(container)
			end
			if e.max or e.constrained then
				hit = true
				if generic and container then e.parentName = tostring(container) end
			end
			e.resource = hit
			if hit and not isMax[e] then chosen[#chosen + 1] = e end
		end
		for _, e in ipairs(chosen) do
			e.label = path(e.inst) .. (e.kind == "attribute" and ("  @" .. e.name) or e.kind == "property" and ("." .. e.name) or "")
		end
		-- a max shows under its current value only, unless it has no current value
		local tracked = {}
		for _, e in ipairs(chosen) do
			tracked[#tracked + 1] = e
			if e.max then
				local m = e.max
				m.label = path(m.inst) .. (m.kind == "attribute" and ("  @" .. m.name) or m.kind == "property" and ("." .. m.name) or "")
				if GENERIC[norm(m.name)] then m.parentName = e.parentName end
			end
		end
		return tracked, isMax
	end

	local function watch(ctx, list)
		local env = type(task) == "table" and task.wait
		if not env then return 0 end
		local started = os.clock()
		for _ = 1, WATCH_STEPS do
			if not pcall(task.wait, WATCH_STEP) then break end
			for _, e in ipairs(list) do
				local v
				if e.kind == "attribute" then v = call(e.inst, "GetAttribute", e.name)
				elseif e.kind == "property" then v = get(e.inst, e.name)
				else v = get(e.inst, "Value") end
				if type(v) == "number" and v ~= e.last then
					e.changes = e.changes + 1
					e.last = v
					if v < e.lo then e.lo = v end
					if v > e.hi then e.hi = v end
				end
				ctx.breathe()
			end
		end
		return os.clock() - started
	end

	-- is the assignment operator next? (not ==)
	local function assigns(rest)
		return rest:find("^%s*[%+%-%*/]=") ~= nil or rest:find("^%s*=[^=]") ~= nil or rest:find("^%s*=$") ~= nil
	end

	-- "w" write, "r" read/mention, nil not a reference to this member name
	local function classify(line, name)
		local n = pat(name)
		local found = nil
		if line:find(":SetAttribute%(%s*[\"']" .. n .. "[\"']") then return "w" end
		for _, access in ipairs({"%." .. n .. "%f[^%w_]", "%[%s*[\"']" .. n .. "[\"']%s*%]",
			"FindFirstChild%(%s*[\"']" .. n .. "[\"'][^%)]*%)", "WaitForChild%(%s*[\"']" .. n .. "[\"'][^%)]*%)"}) do
			local from = 1
			while true do
				local a, b = line:find(access, from)
				if not a then break end
				local rest = line:sub(b + 1)
				if assigns(rest) or (rest:find("^%.Value") and assigns(rest:sub(7))) then return "w" end
				found = "r"
				from = b + 1
			end
		end
		if not found and (line:find("\"" .. name .. "\"", 1, true) or line:find("'" .. name .. "'", 1, true)) then found = "r" end
		return found
	end

	local function scanSources(ctx, targets)
		local locals, localSeen, localCut = {}, {}, 0
		local names = {}
		for _, t in ipairs(targets) do
			local key = t.parentName or t.name
			if not names[key] then names[key] = {} end
			table.insert(names[key], t)
		end
		local function note(t, how, where)
			local list = t.refs[how]
			if how == "w" then t.nw = t.nw + 1 else t.nr = t.nr + 1 end
			if #list < REF_CAP then list[#list + 1] = where end
		end
		local started, stopped = os.clock(), false
		for _, s in ipairs(ctx.sources or {}) do
			if os.clock() - started > SCAN_SECONDS then stopped = true break end
			local alias, num = {}, 0
			for line in (tostring(s.source) .. "\n"):gmatch("([^\n]*)\n") do
				num = num + 1
				if #line <= 600 and not line:find("^%s*%-%-") then
					local where
					local function at()
						where = where or (tostring(s.path) .. ":" .. num .. "  " .. ctx.short((line:gsub("^%s+", "")), 140))
						return where
					end
					local done = {}
					for tok in line:gmatch("[%a_][%w_]*") do
						-- writes through a local that was bound to the value object earlier in this script
						local bound = alias[tok]
						if bound and not done[bound] then
							local a, b = line:find("%f[%w_]" .. pat(tok) .. "%.Value%f[^%w_]")
							if a then
								done[bound] = true
								local how = assigns(line:sub(b + 1)) and "w" or "r"
								for _, t in ipairs(names[bound]) do
									if t.kind == "value" then note(t, how, at()) end
								end
							end
						end
						if names[tok] and not done[tok] then
							done[tok] = true
							local how = classify(line, tok)
							if how then
								for _, t in ipairs(names[tok]) do
									local mine = how
									if t.parentName then
										-- generic leaf (Current/Max): the line has to name the leaf too
										if not line:find("%f[%w_]" .. pat(t.name) .. "%f[^%w_]") then mine = nil
										else mine = classify(line, t.name) or how end
									end
									if mine then note(t, mine, at()) end
								end
								local var = line:match("^%s*local%s+([%a_][%w_]*)%s*=.-[%.\"']" .. pat(tok) .. "[\"']?%s*[%),]?[^%.%+%-%*/]-$")
								if var and var ~= tok then alias[var] = tok end
							end
						end
					end
					-- resource-named variables and table fields that exist only in client code
					local lhs, rest = line:match("^%s*([%a_][%w_%.]*)(.*)$")
					if lhs == "local" then lhs, rest = line:match("^%s*local%s+([%a_][%w_]*)(.*)$") end
					if lhs and assigns(rest) then
						local leaf = lhs:match("([%a_][%w_]*)$")
						if leaf and leaf ~= "Value" and not names[leaf] and isResourceName(leaf) then
							local key = tostring(s.path) .. "|" .. lhs
							local slot = localSeen[key]
							if slot then
								slot.n = slot.n + 1
							elseif #locals < LOCAL_CAP then
								slot = {n = 1, text = lhs, where = at()}
								localSeen[key] = slot
								locals[#locals + 1] = slot
							else
								localCut = localCut + 1
							end
						end
					end
				end
				if num % 400 == 0 then ctx.breathe() end
			end
			ctx.breathe()
		end
		return locals, localCut, stopped
	end

	local function verdict(e, haveSources)
		if e.changes > 0 then
			if not haveSources then return "changed during watch; who changed it cannot be told (no decompiled sources)" end
			if e.nw > 0 then return "changed during watch; client code also has write lines, so client or server (cannot tell apart)" end
			return "changed during watch and no client write line was found: the server appears to change it (guess)"
		end
		if e.nw > 0 then return "not seen changing; client code has write lines (static, not observed running)" end
		return "not seen changing: unknown who changes it"
	end

	PARTS["resources"] = function(ctx)
		local lp
		pcall(function() lp = game:GetService("Players").LocalPlayer end)
		local char = lp and get(lp, "Character")
		local haveSources = #(ctx.sources or {}) > 0

		ctx.section("RESOURCE MODEL (stamina / health / energy / hunger and similar)", function(put)
			if not lp then put("no LocalPlayer") return end
			if not char then put("no character right now: character resources are missing from this list") end
			local entries, scopes, truncated = collect(ctx, lp, char)
			local list, isMax = select(entries, scopes, ctx.path)
			if #list > ENTRY_CAP then
				put("(" .. (#list - ENTRY_CAP) .. " more resource entries not tracked)")
				for i = #list, ENTRY_CAP + 1, -1 do list[i] = nil end
			end
			local targets, inTargets = {}, {}
			local function target(e) if not inTargets[e] then inTargets[e] = true targets[#targets + 1] = e end end
			for _, e in ipairs(list) do target(e) if e.max then target(e.max) end end
			-- numbers that were not matched by name, in case one of them moves like a resource
			local others = {}
			for _, e in ipairs(entries) do
				if not inTargets[e] and not isMax[e] and #others < 400 then others[#others + 1] = e end
			end
			local watched = {}
			for _, e in ipairs(targets) do watched[#watched + 1] = e end
			for _, e in ipairs(others) do watched[#watched + 1] = e end
			local seconds = watch(ctx, watched)
			local locals, localCut, stopped = scanSources(ctx, targets)

			put(("matched by name or a max partner (guess): %d; watched %.1fs; client sources: %d"):format(#list, seconds, #(ctx.sources or {})))
			put("who changes a value is inferred from this watch and from client code only; play (sprint, take damage) during it")
			if truncated then put("(a tree was larger than the walk limit; some instances not looked at)") end
			if stopped then put("(source scan stopped at its time limit; some scripts not searched)") end

			local function describe(e, indent)
				local seen = ""
				if e.changes > 0 then
					seen = ("  -> %s (%d changes, range %s..%s)"):format(ctx.short(e.last), e.changes, ctx.short(e.lo), ctx.short(e.hi))
				end
				put(indent .. e.label .. " [" .. e.kind .. "] = " .. ctx.short(e.first) .. seen)
				if e.note then put(indent .. "    note: " .. e.note) end
				if e.constrained then put(indent .. "    max: MaxValue=" .. ctx.short(e.constrained)) end
				put(indent .. "    " .. verdict(e, haveSources))
				for _, how in ipairs({"w", "r"}) do
					local total = how == "w" and e.nw or e.nr
					local tag = how == "w" and "write " or "read  "
					-- writes all shown up to the cap, reads kept shorter
					local show = math.min(#e.refs[how], how == "w" and REF_CAP or 4)
					for i = 1, show do put(indent .. "    " .. tag .. e.refs[how][i]) end
					if total > show then put(indent .. "    (" .. (total - show) .. " more " .. tag:gsub("%s+$", "") .. " lines)") end
				end
			end

			-- moving and script-referenced first, so a section cut drops the least useful
			local order = {}
			for i, e in ipairs(list) do order[e] = i end
			local function score(e) return (e.changes > 0 and 4 or 0) + (e.nw > 0 and 2 or 0) + (e.nr > 0 and 1 or 0) end
			table.sort(list, function(a, b)
				if score(a) ~= score(b) then return score(a) > score(b) end
				return order[a] < order[b]
			end)
			local moved, clientWritten = {}, {}
			for _, e in ipairs(list) do
				describe(e, "")
				if e.max then
					put("  max:")
					describe(e.max, "    ")
				elseif not e.constrained then
					put("    max: none found next to it")
				end
				local brief = e.label .. "=" .. ctx.short(e.first) .. (e.max and ("/" .. ctx.short(e.max.first)) or "")
				if e.changes > 0 and #moved < 6 then moved[#moved + 1] = brief end
				if e.nw > 0 and #clientWritten < 6 then clientWritten[#clientWritten + 1] = e.label end
				ctx.breathe()
			end

			local moving = 0
			for _, e in ipairs(others) do
				if e.changes > 0 and moving < 15 then
					moving = moving + 1
					put("also changed, name not matched: " .. ctx.path(e.inst) .. " " .. e.name .. " " .. ctx.short(e.first) .. " -> " .. ctx.short(e.last))
				end
			end

			if not haveSources then
				put("no decompiled sources: no read/write lines available")
			elseif #locals > 0 then
				put("client-code variables with resource-like names (guess by name; not proven to be the real resource):")
				for _, l in ipairs(locals) do
					put("  " .. l.text .. "  x" .. l.n .. " assignments  first " .. l.where)
				end
				if localCut > 0 then put("  (" .. localCut .. " more assignments past the list limit)") end
			end

			if #list > 0 then
				local names = {}
				for i = 1, math.min(#list, 8) do names[i] = list[i].label end
				ctx.finding("Resource-like numbers (guess by name/max): " .. #list .. ", e.g. " .. ctx.short(table.concat(names, "; "), 400))
			end
			if #moved > 0 then ctx.finding("Resources seen changing: " .. ctx.short(table.concat(moved, "; "), 400)) end
			if #clientWritten > 0 then ctx.finding("Resources with client write lines: " .. ctx.short(table.concat(clientWritten, "; "), 400)) end
		end)
	end
end

do
  local WORDS = {"attack", "punch", "swing", "slash", "m1", "combo", "hitbox", "block", "parry", "stun", "damage", "knock", "cooldown", "combat"}
  local STATE = {"block", "stun", "knock", "attack", "combo", "cooldown", "parry", "ragdoll", "combat"}
  local function has(text, list)
    text = text:lower()
    for _, w in ipairs(list) do if text:find(w, 1, true) then return true end end
    return false
  end
  PARTS["combat"] = function(ctx)
    ctx.section("COMBAT REMOTES (name or path match, a guess)", function(put)
      local n = 0
      for _, r in ipairs(ctx.remotes) do
        local p = ctx.path(r)
        if has(p, WORDS) and n < 80 then n += 1 put(p) end
        ctx.breathe()
      end
    end)
    ctx.section("COMBAT STATE ON CHARACTERS (read now)", function(put)
      local ok, players = pcall(function() return game:GetService("Players"):GetPlayers() end)
      for i, plr in ipairs(ok and players or {}) do
        local char = plr.Character
        local a = char and ctx.attrs(char) or ""
        if a ~= "" then put((plr == game:GetService("Players").LocalPlayer and "ME" or "P" .. i) .. ": " .. a) end
        if i >= 8 then break end
        ctx.breathe()
      end
    end)
    ctx.section("COMBAT CODE LINES (script:line)", function(put)
      local total, seen = 0, {}
      for _, s in ipairs(ctx.sources) do
        local line, per = 0, 0
        for text in (s.source .. "\n"):gmatch("([^\n]*)\n") do
          line += 1
          local low = text:lower()
          local call = text:find("FireServer", 1, true) or text:find("InvokeServer", 1, true) or text:find('Event%("')
          local const = text:match("[%w_]*[%w_]%s*=%s*%-?%d") and (low:find("cooldown", 1, true) or low:find("range", 1, true)
            or low:find("combo", 1, true) or low:find("damage", 1, true) or low:find("stun", 1, true))
          local state = text:find("Attribute", 1, true) and has(text, STATE)
          local anim = text:find("rbxassetid://", 1, true) and has(text, WORDS)
          if (call and has(text, WORDS)) or const or state or anim then
            local key = text:match("^%s*(.-)%s*$")
            if not seen[key] then
              seen[key] = true
              put(s.path .. ":" .. line .. "  " .. ctx.short(key, 160))
              per += 1
              total += 1
            end
          end
          if per >= 25 or total >= 500 then break end
          if line % 500 == 0 then ctx.breathe() end
        end
        if total >= 500 then break end
        ctx.breathe()
      end
    end)
  end
end

do
	local WORDS = {walk = true, sprint = true, sprinting = true, dash = true, dashing = true, climb = true, climbing = true,
		jump = true, jumping = true, jumps = true, roll = true, rolling = true, dodge = true, dodging = true, slide = true,
		sliding = true, vault = true, leap = true, glide = true, gliding = true, swim = true, swimming = true, fly = true,
		flying = true, flight = true, grapple = true, wallrun = true, walljump = true, stamina = true, crouch = true,
		crawl = true, knockback = true, movement = true, mobility = true, ladder = true, ledge = true, running = true}
	-- only meaningful for constants and values, too broad for function names
	local EXTRA = {speed = true, velocity = true, gravity = true, impulse = true, hipheight = true, walkspeed = true,
		jumppower = true, jumpheight = true, runspeed = true}
	local PROPS = {"WalkSpeed", "JumpPower", "JumpHeight", "UseJumpPower", "HipHeight", "MaxSlopeAngle", "AutoRotate",
		"PlatformStand", "AutoJumpEnabled", "Gravity"}
	local PROPSET = {}
	for _, p in ipairs(PROPS) do PROPSET[p] = true end
	local MOVERS = {BodyVelocity = true, BodyPosition = true, BodyGyro = true, BodyForce = true, BodyThrust = true,
		LinearVelocity = true, VectorForce = true, AlignPosition = true, AlignOrientation = true, LineForce = true,
		BodyAngularVelocity = true, AngularVelocity = true, Torque = true}
	local VELOCITY = {"AssemblyLinearVelocity", "AssemblyAngularVelocity", "VectorVelocity", "PlaneVelocity", "LineVelocity", "Velocity"}
	local STATES = {"Jumping", "Climbing", "Swimming", "FallingDown", "Ragdoll", "Freefall", "Flying", "Seated", "PlatformStanding"}
	local MAX_BYTES, MAX_LINE = 8000000, 600

	-- "SprintSpeed" / "SPRINT_SPEED" -> words
	local function words(name)
		local s = name:gsub("(%l)(%u)", "%1 %2"):gsub("(%u)(%u%l)", "%1 %2"):gsub("_", " "):gsub("%d+", " ")
		local out = {}
		for w in s:lower():gmatch("%a+") do out[#out + 1] = w end
		return out
	end
	local wordCache = {}
	-- 2 = a movement word, 1 = a generic physics word, nil = neither
	local function rank(name)
		local c = wordCache[name]
		if c == nil then
			c = false
			local low = name:lower()
			if WORDS[low] then
				c = 2
			else
				for _, w in ipairs(words(name)) do
					if WORDS[w] then c = 2 break end
					if EXTRA[w] then c = 1 end
				end
				if not c and EXTRA[low] then c = 1 end
			end
			wordCache[name] = c
		end
		return c or nil
	end

	local function prop(inst, name)
		local ok, v = pcall(function() return inst[name] end)
		if ok then return v end
		return nil
	end
	local function trim(s) return (s:gsub("^%s+", ""):gsub("%s+$", "")) end
	local function literal(v)
		v = trim(v)
		return v:match("^%-?%d+%.?%d*$") or v:match("^true$") or v:match("^false$") or v:match("^Vector3%.new%([%d%.,%s%-einfmathuge]*%)$")
	end

	local function add(list, seen, key, item, cap)
		if seen[key] then return end
		seen[key] = true
		if #list < cap then list[#list + 1] = item else list.more = (list.more or 0) + 1 end
	end

	local function functionHeader(code)
		local name = code:match("^local%s+function%s+([%w_]+)") or code:match("^function%s+([%w_%.:]+)")
			or code:match("^local%s+([%w_]+)%s*=%s*function%f[%W]") or code:match("^([%w_%.]+)%s*=%s*function%f[%W]")
		if name then return name, false end
		local signal = code:match("([%w_]+):Connect%(%s*function%f[%W]")
		if signal then return signal .. " handler", true end
		local action = code:match("BindAction%w*%(%s*[\"']([^\"']+)[\"']%s*,%s*function%f[%W]")
		if action then return action .. " (bound action)", true end
		return nil
	end

	local function scanFile(ctx, f, st)
		local stack, movers = {}, {}
		local n = 0
		for line in (f.source .. "\n"):gmatch("([^\n]*)\n") do
			n = n + 1
			if n % 300 == 0 then ctx.breathe() end
			local indent, code = line:match("^(%s*)(.*)$")
			indent = #indent
			if code ~= "" and code:sub(1, 2) ~= "--" and #code <= MAX_LINE then
				code = code:gsub("%s*%-%- upvalues.*$", "")
				local at = f.path .. ":" .. n
				if code:find("^end%f[%W]") or code == "end" then
					while #stack > 0 and stack[#stack].indent >= indent do table.remove(stack) end
				else
					while #stack > 0 and stack[#stack].indent > indent do table.remove(stack) end
				end

				local header, anonymous = functionHeader(code)
				if header then
					local short = header:match("([%w_]+)$") or header
					local frame = {indent = indent, name = header, path = at, body = {}, seen = {},
						move = not anonymous and rank(short) == 2 or (anonymous and rank((header:match("^([%w_]+)") or "")) == 2)}
					if frame.move then
						add(st.funcs, st.funcSeen, at, frame, 60)
					end
					if not code:find("%f[%w_]end%f[^%w_][%)%s,;]*$") then stack[#stack + 1] = frame end
				end
				local top = stack[#stack]
				local inside = top and ("  in " .. top.name) or ""
				local owner
				for i = #stack, 1, -1 do
					if stack[i].move then owner = stack[i] break end
				end
				local function body()
					if owner then add(owner.body, owner.seen, code, ":" .. n .. "  " .. ctx.short(code, 150), 10) end
				end

				-- constants, at any indentation and inside one-line tables
				for key, value in code:gmatch("([%a_][%w_]*)%s*=%s*([^,{}=;]+)") do
					local r = rank(key)
					local v = r and literal(value)
					-- Humanoid property writes are reported as writes, not as constants
					if v and not (PROPSET[key] and code:find("%." .. key .. "%s*=")) then
						local list = st.consts[key]
						if not list then list = {} st.consts[key] = list st.constCount = st.constCount + 1 end
						if #list < 6 then list[#list + 1] = {value = v, at = at, rank = r, fn = top and top.name} end
					end
				end

				-- Humanoid / Gravity writes: direct, or a key of a tween goal table
				for _, p in ipairs(PROPS) do
					if code:find(p, 1, true) then
						local value = code:match("[%.]" .. p .. "%s*[%+%-%*/]?=%s*([^=].*)$")
						local kind = "set"
						if not value and code:find(":Create%(") then
							value = code:match("[{,]%s*" .. p .. "%s*=%s*([^,}]+)")
							kind = "tween"
						end
						if value then
							value = trim(value)
							add(st.writes, st.writeSeen, at .. p, {prop = p, value = value, at = at, inside = inside, kind = kind, file = f.path,
								op = code:match("[%.]" .. p .. "%s*([%+%-%*/])=")}, 120)
							body()
						end
					end
				end
				local state = code:match(":ChangeState%((.*)%)") or code:match(":SetStateEnabled%((.*)%)")
				if state then
					add(st.states, st.stateSeen, at, (code:find("SetStateEnabled") and "SetStateEnabled(" or "ChangeState(")
						.. ctx.short(state, 80) .. ")  " .. at .. inside, 60)
					body()
				end
				local attr = code:match(":SetAttribute%(%s*[\"']([%w_]+)[\"']")
				if attr and rank(attr) == 2 then
					add(st.states, st.stateSeen, at, ctx.short(code, 120) .. "  " .. at .. inside, 60)
					body()
				end

				-- forces
				local var, class = code:match("([%w_%.]+)%s*=%s*Instance%.new%(%s*[\"'](%a+)[\"']")
				if not class then class = code:match("Instance%.new%(%s*[\"'](%a+)[\"']") end
				if class and MOVERS[class] then
					local rec = {class = class, at = at, inside = inside, props = {}}
					add(st.forces, st.forceSeen, at, rec, 60)
					st.classes[class] = true
					if var then movers[var] = {rec = rec, line = n} end
					body()
				else
					local target, field, value = code:match("^([%w_%.]+)%.([%a_]+)%s*=%s*(.+)$")
					local m = target and movers[target]
					if m and n - m.line <= 40 then
						if #m.rec.props < 8 then m.rec.props[#m.rec.props + 1] = ":" .. n .. "  " .. field .. " = " .. ctx.short(value, 120) end
						body()
					else
						local direct
						if code:find(":ApplyImpulse%(") or code:find(":ApplyAngularImpulse%(") then
							direct = "impulse"
						else
							for _, v in ipairs(VELOCITY) do
								if code:find("%." .. v .. "%s*[%+%-%*]?=[^=]") then direct = "velocity" break end
							end
						end
						if not direct and (owner or (top and rank(top.name) == 2)) and (code:find("%.CFrame%s*[%+%-%*]?=[^=]") or code:find(":PivotTo%(")) then
							direct = "cframe"
						end
						if direct then
							add(st.direct, st.directSeen, at, direct .. "  " .. at .. inside .. "  " .. ctx.short(code, 150), 80)
							body()
						end
					end
				end

				-- what else a movement function does: remotes, timings, animations
				if owner and (code:find(":FireServer%(") or code:find(":InvokeServer%(") or code:find("task%.wait%(%s*[%d%a]")
					or code:find("task%.delay%(") or code:find("tick%(%)%s*%-") or code:find("os%.clock%(%)%s*%-")
					or code:find("AnimationId") or code:find("rbxassetid")) then
					body()
				end

				local key = code:match("Enum%.KeyCode%.(%w+)") or code:match("Enum%.UserInputType%.(Gamepad%w*)")
				local bound = code:match("BindAction%w*%(%s*[\"']([^\"']+)[\"']")
				if key or bound then
					add(st.keys, st.keySeen, at, {move = owner ~= nil or (bound and rank(bound) == 2) or code:lower():find("sprint") ~= nil
						or code:lower():find("dash") ~= nil or code:lower():find("climb") ~= nil, file = f.path,
						text = at .. inside .. "  " .. ctx.short(code, 130)}, 200)
					body()
				end
			end
		end
	end

	-- appends the values of constants a written expression refers to (same file first)
	local function resolve(st, w)
		if literal(w.value) then return "" end
		local out, used = {}, {}
		for name in w.value:gmatch("[%a_][%w_]*") do
			local list = st.consts[name]
			if list and not used[name] and #out < 3 then
				used[name] = true
				local pick, same
				for _, c in ipairs(list) do
					if c.at:sub(1, #w.file + 1) == w.file .. ":" then pick = c same = true break end
				end
				pick = pick or list[1]
				out[#out + 1] = name .. "=" .. pick.value .. " @" .. pick.at .. (same and "" or " (other script, matched by name only)")
			end
		end
		return #out > 0 and ("   [" .. table.concat(out, "; ") .. "]") or ""
	end

	local function analyse(ctx)
		local st = {writes = {}, writeSeen = {}, states = {}, stateSeen = {}, forces = {}, forceSeen = {}, classes = {},
			direct = {}, directSeen = {}, funcs = {}, funcSeen = {}, consts = {}, constCount = 0, keys = {}, keySeen = {},
			files = 0, skipped = 0}
		local bytes, seen = 0, {}
		for _, s in ipairs(ctx.sources or {}) do
			local p = tostring(s.path)
			local low = p:lower()
			if type(s.source) == "string" and not seen[s.source] and not p:find("PlayerModule") and not p:find("RbxCharacterSounds")
				and not p:find("CorePackages") and not p:find("Packages%.") and not p:find("Cmdr") and not low:find("anti[%-_ ]?cheat") then
				seen[s.source] = true
				if bytes + #s.source > MAX_BYTES then
					st.skipped = st.skipped + 1
				else
					bytes = bytes + #s.source
					st.files = st.files + 1
					pcall(scanFile, ctx, {path = p, source = s.source}, st)
				end
			end
			ctx.breathe()
		end
		return st
	end

	local function world(ctx)
		local out = {defaults = {}, live = {}, named = {}, anims = {}, climb = {}, climbN = 0, truss = 0, trussExample = nil}
		local function service(name)
			local ok, s = pcall(function() return game:GetService(name) end)
			return ok and s or nil
		end
		local ws, sp, Players = service("Workspace"), service("StarterPlayer"), service("Players")
		if ws then
			local g = prop(ws, "Gravity")
			if g ~= nil then out.live[#out.live + 1] = "Workspace.Gravity=" .. tostring(g) end
		end
		if sp then
			for _, name in ipairs({"CharacterWalkSpeed", "CharacterJumpPower", "CharacterJumpHeight", "CharacterUseJumpPower",
				"CharacterMaxSlopeAngle", "AutoJumpEnabled"}) do
				local v = prop(sp, name)
				if v ~= nil then out.defaults[#out.defaults + 1] = name .. "=" .. tostring(v) end
			end
		end
		local lp = Players and prop(Players, "LocalPlayer")
		local char = lp and prop(lp, "Character")
		local hum
		if char then pcall(function() hum = char:FindFirstChildOfClass("Humanoid") end) end
		if hum then
			local parts = {}
			for _, name in ipairs({"WalkSpeed", "JumpPower", "JumpHeight", "UseJumpPower"}) do
				local v = prop(hum, name)
				if v ~= nil then parts[#parts + 1] = name .. "=" .. tostring(v) end
			end
			out.live[#out.live + 1] = "my Humanoid: " .. table.concat(parts, "  ")
			local states = {}
			for _, name in ipairs(STATES) do
				local ok, on = pcall(function() return hum:GetStateEnabled(Enum.HumanoidStateType[name]) end)
				if ok then states[#states + 1] = name .. "=" .. tostring(on) end
			end
			if #states > 0 then out.live[#out.live + 1] = "states enabled: " .. table.concat(states, "  ") end
		end

		local namedSeen, animSeen, climbSeen = {}, {}, {}
		local function note(inst, what, name, value)
			-- one line per name and class of holder; repeats (every NPC, every player) are counted
			local key = what .. name .. tostring(prop(inst, "ClassName"))
			local e = namedSeen[key]
			if e then e.n = e.n + 1 return end
			if #out.named >= 80 then out.named.more = (out.named.more or 0) + 1 return end
			e = {n = 1, text = what .. " " .. name .. " = " .. ctx.short(value, 60) .. "  on " .. ctx.path(inst), rank = rank(name)}
			namedSeen[key] = e
			out.named[#out.named + 1] = e
		end
		local function one(d)
			local class = prop(d, "ClassName")
			local ok, a = pcall(function() return d:GetAttributes() end)
			if ok and type(a) == "table" then
				for k, v in pairs(a) do
					if type(k) == "string" and rank(k) then note(d, "attribute", k, v) end
				end
			end
			if class == "NumberValue" or class == "IntValue" or class == "BoolValue" or class == "Vector3Value" then
				local name = tostring(prop(d, "Name"))
				if rank(name) then note(d, "value", name, prop(d, "Value")) end
			elseif class == "Animation" then
				local name = tostring(prop(d, "Name"))
				local parent = prop(d, "Parent")
				local pname = parent and tostring(prop(parent, "Name")) or ""
				if rank(name) == 2 or rank(pname) == 2 then
					local id = tostring(prop(d, "AnimationId"))
					add(out.anims, animSeen, name .. id, ctx.path(d) .. "  " .. id, 40)
				end
			elseif class == "TrussPart" then
				out.truss = out.truss + 1
				out.trussExample = out.trussExample or ctx.path(d)
			elseif class == "Part" or class == "MeshPart" or class == "Model" or class == "Folder" then
				local low = tostring(prop(d, "Name")):lower()
				if low:find("climb", 1, true) or low:find("ladder", 1, true) then
					out.climbN = out.climbN + 1
					local parent = prop(d, "Parent")
					add(out.climb, climbSeen, low .. class .. tostring(parent), ctx.path(d) .. " [" .. tostring(class) .. "]", 20)
				end
			end
		end
		for i = 1, math.min(#ctx.instances, 300000) do
			pcall(one, ctx.instances[i])
			ctx.breathe()
		end
		table.sort(out.named, function(a, b)
			if a.rank ~= b.rank then return a.rank > b.rank end
			return a.text < b.text
		end)
		return out
	end

	local function list(put, t, render)
		for _, v in ipairs(t) do put(render and render(v) or v) end
		if t.more then put("(" .. t.more .. " more not shown)") end
	end

	PARTS["movement"] = function(ctx)
		local okW, w = pcall(world, ctx)
		local st = analyse(ctx)
		local none = st.files == 0
		local NOSRC = "no decompiled sources, so client movement code could not be read"

		ctx.section("MOVEMENT: LIVE VALUES AND DEFAULTS", function(put)
			if not okW then put("world scan failed: " .. tostring(w)) return end
			list(put, w.live)
			if #w.defaults > 0 then put("StarterPlayer defaults: " .. table.concat(w.defaults, "  ")) end
		end)

		ctx.section("MOVEMENT: WHAT CLIENT SCRIPTS SET ON HUMANOID / GRAVITY", function(put)
			if none then put(NOSRC) return end
			put(st.files .. " scripts read" .. (st.skipped > 0 and (", " .. st.skipped .. " over size budget") or "")
				.. ". The target object is not verified: a line may act on an NPC or viewmodel.")
			table.sort(st.writes, function(a, b)
				if a.prop ~= b.prop then return a.prop < b.prop end
				return a.at < b.at
			end)
			list(put, st.writes, function(v)
				return v.prop .. " " .. (v.op or "") .. "= " .. ctx.short(v.value, 90) .. (v.kind == "tween" and " (tween)" or "")
					.. "  " .. v.at .. v.inside .. resolve(st, v)
			end)
			if #st.states > 0 then
				put("-- states --")
				list(put, st.states)
			end
		end)

		ctx.section("MOVEMENT: FORCES, VELOCITY, IMPULSES", function(put)
			if none then put(NOSRC) return end
			list(put, st.forces, function(r)
				local extra = #r.props > 0 and ("\n      " .. table.concat(r.props, "\n      ")) or ""
				return "new " .. r.class .. "  " .. r.at .. r.inside .. extra
			end)
			list(put, st.direct)
		end)

		ctx.section("MOVEMENT: DASH / SPRINT / CLIMB / JUMP FUNCTIONS (picked by name, a guess)", function(put)
			if none then put(NOSRC) return end
			table.sort(st.funcs, function(a, b) return a.path < b.path end)
			list(put, st.funcs, function(fn)
				local extra = #fn.body > 0 and ("\n      " .. table.concat(fn.body, "\n      ")) or ""
				return fn.name .. "  " .. fn.path .. extra
			end)
		end)

		local names = {}
		for name in pairs(st.consts) do names[#names + 1] = name end
		table.sort(names, function(a, b)
			local x, y = st.consts[a][1].rank, st.consts[b][1].rank
			if x ~= y then return x > y end
			return a < b
		end)
		ctx.section("MOVEMENT: CONSTANTS (any depth, matched by name)", function(put)
			if none then put(NOSRC) return end
			for i, name in ipairs(names) do
				if i > 120 then put("(" .. (#names - 120) .. " more names not shown)") break end
				local rows = {}
				for _, c in ipairs(st.consts[name]) do rows[#rows + 1] = c.value .. " @" .. c.at end
				put(name .. " = " .. table.concat(rows, "   "))
			end
		end)

		ctx.section("MOVEMENT: KEY BINDS", function(put)
			if none then put(NOSRC) return end
			local moveFiles = {}
			for _, fn in ipairs(st.funcs) do moveFiles[fn.path:match("^(.*):%d+$") or fn.path] = true end
			for _, v in ipairs(st.writes) do
				if v.prop == "WalkSpeed" or v.prop:find("Jump") then moveFiles[v.file] = true end
			end
			local shown = 0
			for _, k in ipairs(st.keys) do
				if (k.move or moveFiles[k.file]) and shown < 40 then
					shown = shown + 1
					put(k.text)
				end
			end
		end)

		ctx.section("MOVEMENT: VALUES, ATTRIBUTES, ANIMATIONS, CLIMBABLES", function(put)
			if not okW then return end
			list(put, w.named, function(e) return e.text .. (e.n > 1 and ("   x" .. e.n) or "") end)
			for _, a in ipairs(w.anims) do put("animation " .. a) end
			if w.truss > 0 then put("TrussPart x" .. w.truss .. "  e.g. " .. w.trussExample) end
			if w.climbN > 0 then
				put("instances named climb/ladder (guess): " .. w.climbN)
				for _, c in ipairs(w.climb) do put("  " .. c) end
			end
		end)

		-- findings: only literal or resolved things that were actually read
		local byProp = {}
		for _, v in ipairs(st.writes) do
			if v.prop == "WalkSpeed" or v.prop == "JumpPower" or v.prop == "JumpHeight" then
				local shown
				if literal(v.value) and not v.op then
					shown = v.value
				else
					shown = ctx.short(v.value, 40)
				end
				local e = byProp[v.prop]
				if not e then e = {seen = {}} byProp[v.prop] = e end
				if not e.seen[shown] then
					e.seen[shown] = true
					if #e < 5 then e[#e + 1] = (v.op and (v.op .. "= ") or "") .. shown .. " (" .. v.at .. ")" end
				end
			end
		end
		for _, p in ipairs({"WalkSpeed", "JumpPower", "JumpHeight"}) do
			if byProp[p] then ctx.finding("Client writes " .. p .. ": " .. table.concat(byProp[p], ", ")) end
		end
		local classes = {}
		for c in pairs(st.classes) do classes[#classes + 1] = c end
		table.sort(classes)
		if #classes > 0 then ctx.finding("Client code creates movers: " .. table.concat(classes, ", ")) end
		if #st.funcs > 0 then
			local shown = {}
			for i = 1, math.min(#st.funcs, 6) do shown[#shown + 1] = st.funcs[i].name .. " (" .. st.funcs[i].path .. ")" end
			ctx.finding("Movement functions (by name): " .. table.concat(shown, ", "))
		end
	end
end

do
	-- NPC / mob / boss / animal catalogue. Read only: one pass over ctx.instances, then per-kind joins.
	local MAX_INST, MAX_ENTITIES, MAX_LIVE, MAX_TEMPLATE, MAX_MEMBERS = 250000, 6000, 70, 40, 400
	local MAX_CONTAINERS, MAX_SPAWNS, MAX_REF_NAMES, MAX_REFS = 30, 25, 20, 4

	local HEALTH = {health = true, hp = true, maxhealth = true, maxhp = true, currenthealth = true, currenthp = true,
		hitpoints = true, enemyhealth = true, mobhealth = true, bosshealth = true}
	local ID_ATTRS = {"mobtype", "enemytype", "npctype", "animaltype", "bosstype", "mobname", "enemyname", "npcname", "animalname",
		"bossname", "mobid", "enemyid", "npcid", "species", "monster", "kind", "type", "displayname"}
	local WORDS = { -- category guesses, first match wins
		{"boss", {"boss", "raidboss", "miniboss"}},
		{"animal", {"animal", "wildlife", "creature", "beast"}},
		{"mob", {"mob", "enemy", "enemies", "monster", "hostile", "bandit", "zombie"}},
		{"npc", {"npc", "villager", "merchant", "vendor", "shopkeeper", "quest", "dialog", "trainer"}},
	}

	local function prop(inst, name)
		local ok, v = pcall(function() return inst[name] end)
		if ok then return v end
		return nil
	end
	local function isA(inst, class)
		local ok, r = pcall(function() return inst:IsA(class) end)
		return ok and r == true
	end
	local function attrsOf(inst)
		local ok, r = pcall(function() return inst:GetAttributes() end)
		return ok and type(r) == "table" and r or {}
	end
	local function kids(inst)
		local ok, r = pcall(function() return inst:GetChildren() end)
		return ok and r or {}
	end
	local function child(inst, name)
		local ok, r = pcall(function() return inst:FindFirstChild(name) end)
		return ok and r or nil
	end
	local function service(name)
		local ok, r = pcall(function() return game:GetService(name) end)
		return ok and r or nil
	end
	local function sorted(t)
		local keys = {}
		for k in pairs(t) do keys[#keys + 1] = k end
		table.sort(keys, function(a, b) return tostring(a) < tostring(b) end)
		return keys
	end
	local function flat(s) return (tostring(s):lower():gsub("[^%a]", "")) end
	local function wordGuess(text)
		local low = tostring(text):lower()
		for _, row in ipairs(WORDS) do
			for _, w in ipairs(row[2]) do
				if low:find(w, 1, true) then return row[1], w end
			end
		end
		return nil
	end
	-- "Wolf_12" and "Wolf_7" are one kind; random ids collapse to <id>
	local function normName(s)
		s = tostring(s)
		local guid = "^{?%x%x%x%x%x%x%x%x%-%x%x%x%x%-%x%x%x%x%-%x%x%x%x%-%x+}?$"
		if s:match(guid) or (#s >= 16 and s:match("^%x+$")) then return "<id>" end
		return (s:gsub("%d+", "#"))
	end
	local function num(n)
		if type(n) ~= "number" then return "?" end
		if n ~= n or n == math.huge or n == -math.huge then return tostring(n) end
		if math.abs(n - math.floor(n + 0.5)) < 0.005 then return ("%.0f"):format(n) end
		return ("%.2f"):format(n)
	end
	local function range(list)
		local lo, hi
		for _, v in ipairs(list) do
			if type(v) == "number" and v == v then
				if not lo or v < lo then lo = v end
				if not hi or v > hi then hi = v end
			end
		end
		if not lo then return nil end
		return lo == hi and num(lo) or (num(lo) .. ".." .. num(hi)), lo, hi
	end
	local function xyz(p)
		local ok, x, y, z = pcall(function() return p.X, p.Y, p.Z end)
		if ok and type(x) == "number" and x == x and y == y and z == z then return x, y, z end
		return nil
	end

	local function rootPart(model)
		local part = child(model, "HumanoidRootPart")
		if part and isA(part, "BasePart") then return part, "HumanoidRootPart" end
		part = prop(model, "PrimaryPart")
		if part then return part, "PrimaryPart=" .. tostring(prop(part, "Name")) end
		for _, c in ipairs(kids(model)) do
			if isA(c, "BasePart") then return c, "child part " .. tostring(prop(c, "Name")) end
		end
		return nil, nil
	end
	local function positionOf(inst)
		if isA(inst, "BasePart") then return prop(inst, "Position") end
		local part = rootPart(inst)
		if part then return prop(part, "Position") end
		local ok, cf = pcall(function() return inst:GetPivot() end)
		return ok and cf and prop(cf, "Position") or nil
	end

	-- first Model at or above inst, at most `depth` steps up
	local function modelAbove(inst, depth)
		for _ = 1, depth do
			if not inst then return nil end
			if isA(inst, "Model") then return inst end
			inst = prop(inst, "Parent")
		end
		return nil
	end
	local function relative(inst, root)
		local names, cur = {}, inst
		for _ = 1, 8 do
			if not cur or cur == root then break end
			table.insert(names, 1, tostring(prop(cur, "Name")))
			cur = prop(cur, "Parent")
		end
		return table.concat(names, ".")
	end

	local function run(ctx)
		local Players, ws = service("Players"), service("Workspace")
		local places = {}
		if ws then places[ws] = "live" end
		for _, name in ipairs({"ReplicatedStorage", "ReplicatedFirst", "Lighting", "ServerStorage"}) do
			local s = service(name)
			if s then places[s] = "template" end
		end
		local camera = ws and prop(ws, "CurrentCamera")

		local playerChars, playerNames = {}, {}
		local lp = Players and prop(Players, "LocalPlayer")
		if Players then
			local ok, list = pcall(function() return Players:GetPlayers() end)
			if ok then
				for _, p in ipairs(list) do
					local c = prop(p, "Character")
					if c then playerChars[c] = true end
					playerNames[tostring(prop(p, "Name"))] = true
					ctx.breathe()
				end
			end
		end
		local origin
		local myChar = lp and prop(lp, "Character")
		if myChar then
			local part = rootPart(myChar)
			origin = part and prop(part, "Position")
		end

		local tagsOf = {}
		local CS = service("CollectionService")
		if CS then
			local ok, all = pcall(function() return CS:GetAllTags() end)
			if ok then
				table.sort(all)
				for i = 1, math.min(#all, 300) do
					local okT, list = pcall(function() return CS:GetTagged(all[i]) end)
					if okT then
						for j = 1, math.min(#list, 5000) do
							local t = tagsOf[list[j]]
							if not t then t = {} tagsOf[list[j]] = t end
							t[#t + 1] = tostring(all[i])
							ctx.breathe()
						end
					end
					ctx.breathe()
				end
			end
		end

		-- one pass: collect evidence per Model
		local found, order = {}, {}
		local prompts, labels, spawns = {}, {}, {}
		local folderGuess = {}
		local function entity(model)
			local e = found[model]
			if e then return e end
			if #order >= MAX_ENTITIES then return nil end
			e = {model = model, health = {}, why = {}, strong = false}
			found[model] = e
			order[#order + 1] = model
			return e
		end
		local function mobFolder(parent)
			if not parent or places[parent] then return false end
			local v = folderGuess[parent]
			if v == nil then
				local low = tostring(prop(parent, "Name")):lower()
				v = (low:find("mob") or low:find("npc") or low:find("enem") or low:find("boss") or low:find("animal")
					or low:find("monster") or low:find("creature") or low:find("wildlife")) and true or false
				folderGuess[parent] = v
			end
			return v
		end

		local function visit(d)
			local class = prop(d, "ClassName")
			local name = tostring(prop(d, "Name"))
			if class == "Humanoid" or class == "AnimationController" then
				local m = prop(d, "Parent")
				if m and isA(m, "Model") then
					local e = entity(m)
					if e then
						e.strong = true
						if class == "Humanoid" then e.humanoid = d else e.animator = true end
					end
				end
			elseif class == "ProximityPrompt" or class == "ClickDetector" then
				prompts[#prompts + 1] = d
			elseif class == "TextLabel" then
				local text = prop(d, "Text")
				if type(text) == "string" and (text:upper():find("%f[%a]HP%f[%A]") or text:match("%d[%d%.,]*%a?%s*/%s*%d")) then
					labels[#labels + 1] = d
				end
			elseif class == "Model" then
				local parent = prop(d, "Parent")
				local healthKey = false
				for k in pairs(attrsOf(d)) do
					if HEALTH[flat(k)] then healthKey = true break end
				end
				local tagged = false
				for _, t in ipairs(tagsOf[d] or {}) do
					if wordGuess(t) then tagged = true break end
				end
				if healthKey or tagged or mobFolder(parent) then
					local e = entity(d)
					if e then
						if healthKey then e.strong = true end
						if tagged then e.why["tag name (guess)"] = true end
						if mobFolder(parent) then e.why["folder name (guess)"] = true end
					end
				end
			elseif class and class:sub(-5) == "Value" and HEALTH[flat(name)] then
				local m = modelAbove(prop(d, "Parent"), 3)
				if m then
					local e = entity(m)
					if e then
						e.strong = true
						e.health[#e.health + 1] = d
					end
				end
			end
			if (class == "SpawnLocation" or name:lower():find("spawn")) and class ~= "RemoteEvent" and class ~= "RemoteFunction"
				and class ~= "ModuleScript" and class ~= "LocalScript" and class ~= "Script" and #spawns < 3000 then
				spawns[#spawns + 1] = d
			end
		end

		local seen = {}
		local total = math.min(#ctx.instances, MAX_INST)
		for i = 1, total do
			local d = ctx.instances[i]
			if d and not seen[d] then
				seen[d] = true
				pcall(visit, d)
			end
			ctx.breathe()
		end

		-- drop players, anything outside world/storage, nested models and folder-only wrappers
		local hasStrongInside = {}
		for _, m in ipairs(order) do
			if found[m].strong then
				local cur = prop(m, "Parent")
				for _ = 1, 20 do
					if not cur then break end
					hasStrongInside[cur] = true
					cur = prop(cur, "Parent")
				end
			end
			ctx.breathe()
		end
		local playerNamed = 0
		local function placeOf(m)
			local cur = m
			for _ = 1, 40 do
				if not cur then return nil end
				if places[cur] then return places[cur] end
				if playerChars[cur] or (camera and cur == camera) then return nil end
				local up = prop(cur, "Parent")
				if up and found[up] and found[up].strong then return nil end
				cur = up
			end
			return nil
		end

		local pathCache = {}
		local function pathOf(inst)
			local p = pathCache[inst]
			if not p then
				local ok, r = pcall(ctx.path, inst)
				p = ok and tostring(r) or "?"
				pathCache[inst] = p
			end
			return p
		end
		local function short(v, max)
			local ok, s = pcall(ctx.short, v, max)
			return ok and tostring(s) or "?"
		end

		local kinds, kindOrder, members = {}, {}, {}
		local function addMember(m)
			local e = found[m]
			if not e.strong and hasStrongInside[m] then return end
			local place = placeOf(m)
			if not place then return end
			local name = tostring(prop(m, "Name"))
			if playerNames[name] then playerNamed = playerNamed + 1 return end
			e.attrs = attrsOf(m)
			local idKey, idValue
			local lower = {}
			for k in pairs(e.attrs) do lower[flat(k)] = k end
			for _, want in ipairs(ID_ATTRS) do
				local k = lower[want]
				if k and type(e.attrs[k]) == "string" and e.attrs[k] ~= "" and #e.attrs[k] <= 60 then
					idKey, idValue = k, e.attrs[k]
					break
				end
			end
			local parent = prop(m, "Parent")
			local folder = parent and normName(pathOf(parent)) or "nil"
			local label = idKey and (idValue .. "  (@" .. idKey .. ")") or normName(name)
			local key = place .. "|" .. label .. (idKey and "" or ("|" .. folder))
			local k = kinds[key]
			if not k then
				k = {label = label, place = place, idKey = idKey, idValue = idValue, items = {}, n = 0, folders = {}, names = {}}
				kinds[key] = k
				kindOrder[#kindOrder + 1] = k
			end
			k.n = k.n + 1
			k.folders[folder] = (k.folders[folder] or 0) + 1
			k.names[normName(name)] = true
			if #k.items < MAX_MEMBERS then
				k.items[#k.items + 1] = e
				e.kind = k
				members[m] = e
			end
		end
		for _, m in ipairs(order) do
			pcall(addMember, m)
			ctx.breathe()
		end

		local function owner(inst)
			local cur = prop(inst, "Parent")
			for _ = 1, 8 do
				if not cur then return nil end
				if members[cur] then return members[cur], cur end
				cur = prop(cur, "Parent")
			end
			return nil
		end
		for _, p in ipairs(prompts) do
			local e, m = owner(p)
			if e then
				local text = prop(p, "ActionText")
				e.kind.prompt = e.kind.prompt or (tostring(prop(p, "ClassName")) .. " at " .. relative(p, m)
					.. ((type(text) == "string" and text ~= "") and (' action="' .. short(text, 40) .. '"') or ""))
			end
			ctx.breathe()
		end
		for _, l in ipairs(labels) do
			local e, m = owner(l)
			if e and not e.kind.label3d then
				e.kind.label3d = relative(l, m) .. ' = "' .. short(prop(l, "Text"), 40) .. '"'
			end
			ctx.breathe()
		end

		-- per kind: identification, health, position
		local function analyse(k)
			local n = #k.items
			local humHp, humMax, xs, ys, zs = {}, {}, {}, {}, {}
			local humCount, animCount = 0, 0
			local hp = {} -- health source -> {n, values}
			local attr, tags, why, roots = {}, {}, {}, {}
			local function source(label, value)
				local s = hp[label]
				if not s then s = {n = 0, values = {}} hp[label] = s end
				s.n = s.n + 1
				s.values[#s.values + 1] = tonumber(value)
			end
			for _, e in ipairs(k.items) do
				local m = e.model
				local h = e.humanoid
				if h then
					humCount = humCount + 1
					humHp[#humHp + 1] = prop(h, "Health")
					humMax[#humMax + 1] = prop(h, "MaxHealth")
					for a, v in pairs(attrsOf(h)) do
						if HEALTH[flat(a)] then source("attribute " .. tostring(a) .. " on " .. tostring(prop(h, "Name")), v) end
					end
				end
				if e.animator then animCount = animCount + 1 end
				for a, v in pairs(e.attrs) do
					if HEALTH[flat(a)] then source("attribute " .. tostring(a) .. " on the model", v) end
					local rec = attr[a]
					if not rec then rec = {n = 0, seen = {}, samples = {}, distinct = 0} attr[a] = rec end
					rec.n = rec.n + 1
					local s = short(v, 40)
					if not rec.seen[s] then
						rec.seen[s] = true
						rec.distinct = rec.distinct + 1
						if #rec.samples < 4 then rec.samples[#rec.samples + 1] = s end
					end
				end
				for _, v in ipairs(e.health) do
					source(tostring(prop(v, "ClassName")) .. " at model." .. relative(v, m), prop(v, "Value"))
				end
				for _, t in ipairs(tagsOf[m] or {}) do tags[t] = (tags[t] or 0) + 1 end
				for w in pairs(e.why) do why[w] = true end
				local _, rootName = rootPart(m)
				if rootName then roots[rootName] = (roots[rootName] or 0) + 1 end
				local pos = positionOf(m)
				local x, y, z = nil, nil, nil
				if pos then x, y, z = xyz(pos) end
				if x then
					xs[#xs + 1], ys[#ys + 1], zs[#zs + 1] = x, y, z
					local ok, ox, oy, oz = pcall(function() return origin.X, origin.Y, origin.Z end)
					if ok then
						local dist = math.sqrt((x - ox) ^ 2 + (y - oy) ^ 2 + (z - oz) ^ 2)
						if not k.nearest or dist < k.nearest then k.nearest, k.nearestItem = dist, m end
					end
				end
				ctx.breathe()
			end
			k.example = k.items[1] and k.items[1].model
			k.humCount, k.animCount, k.n_sampled = humCount, animCount, n
			k.hp, k.attr, k.tags, k.why, k.roots = hp, attr, tags, why, roots
			k.humHp = range(humHp)
			local text, _, hi = range(humMax)
			k.humMax, k.maxHp = text, hi
			for label, s in pairs(hp) do
				if flat(label):find("maxh", 1, true) then
					local _, _, top = range(s.values)
					if top and (not k.maxHp or top > k.maxHp) then k.maxHp = top end
				end
			end
			if #xs > 0 then k.box = "x " .. range(xs) .. ", y " .. range(ys) .. ", z " .. range(zs) end
			local hint = k.label
			for f in pairs(k.folders) do hint = hint .. " " .. f:gsub("^[Ww]orkspace%.", "") end
			for t in pairs(tags) do hint = hint .. " " .. t end
			local cat, word = wordGuess(hint)
			k.category, k.word = cat or "unclassified", word
			if not cat and k.prompt then k.category = "npc" k.word = "has a prompt" end
		end
		for _, k in ipairs(kindOrder) do
			pcall(analyse, k)
			ctx.breathe()
		end

		local rank = {boss = 1, mob = 2, animal = 3, unclassified = 4, npc = 5}
		local live, templates = {}, {}
		for _, k in ipairs(kindOrder) do
			if k.hp then
				if k.place == "live" then live[#live + 1] = k else templates[#templates + 1] = k end
			end
		end
		local function bySize(a, b)
			local ra, rb = rank[a.category], rank[b.category]
			if ra ~= rb then return ra < rb end
			if a.n ~= b.n then return a.n > b.n end
			return a.label < b.label
		end
		table.sort(live, bySize)
		table.sort(templates, bySize)

		local function identify(k)
			local parts = {}
			if k.idKey then parts[#parts + 1] = "attribute " .. k.idKey .. ' = "' .. k.idValue .. '"' end
			local names = sorted(k.names)
			local shown = table.concat(names, " / ", 1, math.min(#names, 4)) .. (#names > 4 and " / ..." or "")
			parts[#parts + 1] = "name " .. shown .. (shown:find("#", 1, true) and " (# = digits)" or "")
			local common, some = {}, {}
			for _, t in ipairs(sorted(k.tags)) do
				if k.tags[t] == k.n_sampled then common[#common + 1] = t else some[#some + 1] = t .. " (" .. k.tags[t] .. ")" end
			end
			if #common > 0 then parts[#parts + 1] = "tag on all: " .. table.concat(common, ", ") end
			if #some > 0 then parts[#parts + 1] = "tag on some: " .. table.concat(some, ", ", 1, math.min(#some, 6)) end
			return table.concat(parts, "; ")
		end

		local function healthText(k)
			local parts = {}
			if k.humCount > 0 then
				parts[#parts + 1] = ("Humanoid.Health %s / MaxHealth %s (%d of %d)"):format(k.humHp or "?", k.humMax or "?", k.humCount, k.n_sampled)
			end
			for _, label in ipairs(sorted(k.hp)) do
				local s = k.hp[label]
				parts[#parts + 1] = ("%s = %s (%d of %d)"):format(label, range(s.values) or "non-numeric", s.n, k.n_sampled)
			end
			if k.label3d then parts[#parts + 1] = "on-screen text (guess) " .. k.label3d end
			return #parts > 0 and table.concat(parts, "; ") or "none readable on the client"
		end

		local function describe(put, k)
			put("")
			put(("[%s%s] %s  x%d"):format(k.category, k.category ~= "unclassified" and " guess" or "", k.label, k.n)
				.. (k.n > k.n_sampled and ("  (details from " .. k.n_sampled .. ")") or ""))
			local folders = sorted(k.folders)
			for i = 1, math.min(#folders, 3) do put("  folder: " .. folders[i] .. "  x" .. k.folders[folders[i]]) end
			if #folders > 3 then put("  ... " .. (#folders - 3) .. " more folders") end
			put("  identify: " .. identify(k))
			put("  health: " .. healthText(k))
			local names = sorted(k.attr)
			local attrs = {}
			for _, a in ipairs(names) do
				local r = k.attr[a]
				if #attrs < 14 then
					if r.distinct == 1 and r.n == k.n_sampled then
						attrs[#attrs + 1] = tostring(a) .. "=" .. r.samples[1]
					else
						attrs[#attrs + 1] = ("%s{%s%s}"):format(tostring(a), table.concat(r.samples, "|"), r.distinct > 4 and "|..." or "")
							.. (r.n < k.n_sampled and (" on " .. r.n) or "")
					end
				end
			end
			if #attrs > 0 then put("  attrs: " .. table.concat(attrs, ", ") .. (#names > #attrs and (" +" .. (#names - #attrs) .. " more") or "")) end
			local rig = {}
			if k.humCount > 0 then rig[#rig + 1] = "Humanoid" end
			if k.animCount > 0 then rig[#rig + 1] = "AnimationController" end
			for _, r in ipairs(sorted(k.roots)) do
				if #rig < 5 then rig[#rig + 1] = "root " .. r end
			end
			if #rig > 0 then put("  rig: " .. table.concat(rig, ", ")) end
			if k.prompt then put("  interact: " .. k.prompt) end
			if k.box then
				put("  positions: " .. k.box .. (k.nearest and ("  nearest " .. num(math.floor(k.nearest + 0.5)) .. " studs: " .. pathOf(k.nearestItem)) or ""))
			end
			if k.example then put("  example: " .. pathOf(k.example)) end
			local why = sorted(k.why)
			if k.humCount == 0 and k.animCount == 0 and next(k.hp) == nil and #why > 0 then
				put("  listed only because of " .. table.concat(why, ", "))
			end
		end

		ctx.section("ENTITY CATALOGUE (NPC / MOB / BOSS / ANIMAL)", function(put)
			put(#live .. " kinds spawned in workspace, " .. #templates .. " kinds stored outside it. Category in [] is a keyword guess.")
			if ws and prop(ws, "StreamingEnabled") == true then
				put("workspace.StreamingEnabled = true: counts and positions cover only what is streamed in right now.")
			end
			if playerNamed > 0 then put(playerNamed .. " models named like a player skipped") end
			if #order >= MAX_ENTITIES then put("entity limit " .. MAX_ENTITIES .. " reached, list is partial") end
			if #ctx.instances > MAX_INST then put("only the first " .. MAX_INST .. " instances were read") end
			for i = 1, math.min(#live, MAX_LIVE) do
				describe(put, live[i])
				ctx.breathe()
			end
			if #live > MAX_LIVE then put("... " .. (#live - MAX_LIVE) .. " more live kinds not shown") end
		end)

		if #templates > 0 then
			ctx.section("ENTITY TEMPLATES (not in workspace, may include unspawned kinds)", function(put)
				local alive = {}
				for _, k in ipairs(live) do
					for n in pairs(k.names) do alive[n] = true end
					if k.idValue then alive[normName(k.idValue)] = true end
				end
				local unseen = {}
				for _, k in ipairs(templates) do
					local here = false
					for n in pairs(k.names) do here = here or alive[n] == true end
					if not here then unseen[#unseen + 1] = k.label end
				end
				if #unseen > 0 then
					put("not spawned right now: " .. table.concat(unseen, ", ", 1, math.min(#unseen, 80)) .. (#unseen > 80 and " ..." or ""))
				end
				for i = 1, math.min(#templates, MAX_TEMPLATE) do
					describe(put, templates[i])
					ctx.breathe()
				end
				if #templates > MAX_TEMPLATE then put("... " .. (#templates - MAX_TEMPLATE) .. " more template kinds not shown") end
			end)
		end

		local containers = {}
		for _, k in ipairs(live) do
			for f, n in pairs(k.folders) do
				local c = containers[f]
				if not c then c = {path = f, n = 0, kinds = {}} containers[f] = c end
				c.n = c.n + n
				c.kinds[#c.kinds + 1] = k.label
			end
			ctx.breathe()
		end
		local list = {}
		for _, c in pairs(containers) do list[#list + 1] = c end
		table.sort(list, function(a, b)
			if a.n ~= b.n then return a.n > b.n end
			return a.path < b.path
		end)
		if #list > 0 then
			ctx.section("ENTITY CONTAINERS (watch these for spawns)", function(put)
				for i = 1, math.min(#list, MAX_CONTAINERS) do
					local c = list[i]
					put(c.path .. "  entities=" .. c.n .. "  kinds=" .. #c.kinds .. ": "
						.. table.concat(c.kinds, ", ", 1, math.min(#c.kinds, 8)) .. (#c.kinds > 8 and " ..." or ""))
				end
				if #list > MAX_CONTAINERS then put("... " .. (#list - MAX_CONTAINERS) .. " more folders") end
			end)
		end

		if #spawns > 0 then
			ctx.section("ENTITY SPAWN POINTS (name guess)", function(put)
				local groups, keys = {}, {}
				for _, s in ipairs(spawns) do
					local parent = prop(s, "Parent")
					if parent and not members[s] and not owner(s) then
						local key = normName(pathOf(parent)) .. " / " .. normName(prop(s, "Name")) .. " [" .. tostring(prop(s, "ClassName")) .. "]"
						local g = groups[key]
						if not g then
							g = {n = 0, xs = {}, ys = {}, zs = {}, key = key}
							groups[key] = g
							keys[#keys + 1] = g
						end
						g.n = g.n + 1
						local pos = (isA(s, "BasePart") or isA(s, "Model")) and positionOf(s)
						if pos then
							local x, y, z = xyz(pos)
							if x then g.xs[#g.xs + 1], g.ys[#g.ys + 1], g.zs[#g.zs + 1] = x, y, z end
						end
					end
					ctx.breathe()
				end
				table.sort(keys, function(a, b)
					local ga, gb = wordGuess(a.key) ~= nil, wordGuess(b.key) ~= nil
					if ga ~= gb then return ga end
					if a.n ~= b.n then return a.n > b.n end
					return a.key < b.key
				end)
				for i = 1, math.min(#keys, MAX_SPAWNS) do
					local g = keys[i]
					put(g.key .. "  x" .. g.n .. (#g.xs > 0 and ("  x " .. range(g.xs) .. ", y " .. range(g.ys) .. ", z " .. range(g.zs)) or ""))
				end
				if #keys > MAX_SPAWNS then put("... " .. (#keys - MAX_SPAWNS) .. " more groups") end
			end)
		end

		-- client script lines that reach into the entity folders or name the id attributes
		local needles, have = {}, {}
		local function need(word)
			if type(word) == "string" and #word >= 3 and not word:find("[#<]") and not have[word] and #needles < MAX_REF_NAMES
				and word:lower() ~= "workspace" then
				have[word] = true
				needles[#needles + 1] = word
			end
		end
		for i = 1, math.min(#list, 10) do need(list[i].path:match("([^%.]+)$")) end
		for _, k in ipairs(live) do
			need(k.idKey)
			for t in pairs(k.tags or {}) do need(t) end
		end
		if #needles > 0 and #(ctx.sources or {}) > 0 then
			ctx.section("ENTITY CODE REFERENCES (client scripts)", function(put)
				local hits, scanned, bytes = {}, {}, 0
				for _, src in ipairs(ctx.sources) do
					local text = src.source
					local p = tostring(src.path)
					if type(text) == "string" and not scanned[text] and bytes < 6000000 and not p:find("PlayerModule", 1, true) then
						scanned[text] = true
						bytes = bytes + #text
						local wanted = {}
						for _, w in ipairs(needles) do
							if #(hits[w] or {}) < MAX_REFS and (text:find('"' .. w .. '"', 1, true) or text:find("." .. w, 1, true)) then
								wanted[#wanted + 1] = w
							end
						end
						if #wanted > 0 then
							local n = 0
							for line in (text .. "\n"):gmatch("([^\n]*)\n") do
								n = n + 1
								for _, w in ipairs(wanted) do
									local h = hits[w] or {}
									local s, e = line:find('"' .. w .. '"', 1, true)
									if not s then
										s, e = line:find("." .. w, 1, true)
										if s and line:sub(e + 1, e + 1):match("[%w_]") then s = nil end
									end
									if s and #h < MAX_REFS then
										h[#h + 1] = p .. ":" .. n .. "  " .. short((line:gsub("^%s+", "")), 140)
										hits[w] = h
									end
								end
								if n % 500 == 0 then ctx.breathe() end
							end
						end
					end
					ctx.breathe()
				end
				for _, w in ipairs(needles) do
					if hits[w] then
						put(w .. ":")
						for _, h in ipairs(hits[w]) do put("  " .. h) end
					end
				end
				if next(hits) == nil then put("no client script line mentions " .. table.concat(needles, ", ")) end
			end)
		end

		if #live > 0 then
			local top, bosses, count = {}, {}, 0
			for _, k in ipairs(live) do
				count = count + k.n
				if k.category == "boss" and #bosses < 5 then bosses[#bosses + 1] = k.label end
			end
			for i = 1, math.min(#list, 4) do top[#top + 1] = list[i].path .. " x" .. list[i].n end
			ctx.finding(short(("Entities: %d in %d kinds spawned; folders: %s"):format(count, #live, table.concat(top, ", ")), 400))
			if #bosses > 0 then ctx.finding(short("Boss kinds (keyword guess): " .. table.concat(bosses, ", "), 300)) end
			local by = {}
			for _, k in ipairs(live) do
				if k.humCount > 0 then by["Humanoid"] = true end
				for label in pairs(k.hp) do by[label] = true end
			end
			local sources = sorted(by)
			if #sources > 0 then
				ctx.finding(short("Entity health is read from: " .. table.concat(sources, "; ", 1, math.min(#sources, 5)), 300))
			end
		elseif #templates > 0 then
			ctx.finding(#templates .. " entity templates stored outside workspace, none spawned right now")
		end
	end

	PARTS["entities"] = function(ctx)
		local ok, err = pcall(run, ctx)
		if not ok then
			ctx.section("ENTITY CATALOGUE (NPC / MOB / BOSS / ANIMAL)", function(put) put("module error: " .. tostring(err)) end)
		end
	end
end

do
	-- items, drops, gathering nodes, harvestables. Read only: properties, attributes, tags and decompiled text.
	local MAX_INST, MAX_CONTAINERS, MAX_TYPES, MAX_CHILDREN = 250000, 60, 80, 1500
	local MAX_HANDLERS, MAX_CALLS, MAX_TOOLS, MAX_BLOCK = 60, 60, 40, 150

	local function set(s) local t = {} for w in s:gmatch("%S+") do t[w] = true end return t end
	local FOLDER_WORDS = set("item drop loot pickup collectable collectible ore node rock tree harvest harvestable crop plant chest crate resource mineral forage herb bush fish coin gem gather gatherable")
	local FOLDER_SUB = {"pickup", "loot", "harvest", "collect", "resource", "gather", "droppeditem"}
	local ACTION_WORDS = set("pickup pick loot collect harvest mine chop gather drop grab claim forage take ore item chest crop")
	local GENERIC = set("Part Model Name Handle Folder ProximityPrompt ClickDetector TouchInterest Parent Value Main Root Primary Union MeshPart Attachment Prompt Interact HumanoidRootPart")
	local TRIGGERS = set("ProximityPrompt ClickDetector TouchTransmitter")
	local ROOTS = set("Workspace ReplicatedStorage")
	local HOOKS = {"PromptTriggered", "PromptButtonHoldBegan", ".Triggered:", "TriggerEnded:", "MouseClick:", ".Touched:", "PromptShown",
		"GetInstanceAddedSignal(", "GetTagged("}
	local CALLS = {":FireServer(", ":InvokeServer(", ":Fire("}

	local function prop(inst, key)
		local ok, v = pcall(function() return inst[key] end)
		if ok then return v end
		return nil
	end

	local function words(s)
		s = tostring(s):gsub("(%l)(%u)", "%1 %2"):lower()
		local out = {}
		for w in s:gmatch("%a+") do out[#out + 1] = w end
		return out
	end

	local function hasWord(text, dict)
		local ws = words(text)
		for i, w in ipairs(ws) do
			if dict[w] or dict[(w:gsub("es$", ""))] or dict[(w:gsub("s$", ""))] then return w end
			if w == "pick" and ws[i + 1] == "up" then return "pickup" end
		end
		return nil
	end

	local function folderGuess(name)
		local lower = tostring(name):lower()
		if lower:find("dropdown", 1, true) then return nil end
		for _, s in ipairs(FOLDER_SUB) do
			if lower:find(s, 1, true) then return s end
		end
		return hasWord(name, FOLDER_WORDS)
	end

	local function norm(name) return (tostring(name):gsub("%d+", "#")) end

	local function keysOf(t)
		local out = {}
		for k in pairs(t) do out[#out + 1] = k end
		table.sort(out, function(a, b) return tostring(a) < tostring(b) end)
		return out
	end

	local function addSample(ctx, map, key, value)
		local e = map[key]
		if not e then e = {n = 0, list = {}, seen = {}} map[key] = e end
		e.n += 1
		if #e.list < 4 then
			local s = ctx.short(value, 30)
			if not e.seen[s] then e.seen[s] = true e.list[#e.list + 1] = s end
		end
	end

	local function sampleText(map, max)
		local out = {}
		for i, k in ipairs(keysOf(map)) do
			if i > max then out[#out + 1] = "..." break end
			out[#out + 1] = tostring(k) .. "=" .. table.concat(map[k].list, "|") .. " (" .. map[k].n .. ")"
		end
		return table.concat(out, ", ")
	end

	local function attrsOf(inst)
		local ok, a = pcall(function() return inst:GetAttributes() end)
		return (ok and type(a) == "table") and a or {}
	end

	local function tagsOf(inst)
		local ok, t = pcall(function() return inst:GetTags() end)
		if not ok then ok, t = pcall(function() return game:GetService("CollectionService"):GetTags(inst) end) end
		return (ok and type(t) == "table") and t or {}
	end

	local function childrenOf(inst)
		local ok, c = pcall(function() return inst:GetChildren() end)
		return (ok and type(c) == "table") and c or {}
	end

	-- ===== world =====
	local function collect(ctx)
		local chars = {}
		pcall(function()
			for _, p in ipairs(game:GetService("Players"):GetPlayers()) do
				if p.Character then chars[p.Character] = true end
			end
		end)

		local rootCache = {}
		-- "Workspace" / "ReplicatedStorage" / false (elsewhere or inside a player's character)
		local function rootOf(inst)
			local chain, cur, res = {}, inst, false
			for _ = 1, 60 do
				if not cur then break end
				if rootCache[cur] ~= nil then res = rootCache[cur] break end
				if chars[cur] then break end
				local class = prop(cur, "ClassName")
				if ROOTS[class] then res = class break end
				chain[#chain + 1] = cur
				cur = prop(cur, "Parent")
			end
			-- the instance itself is not cached: most are leaves
			for i = 2, #chain do rootCache[chain[i]] = res end
			return res
		end

		local world = {triggers = {}, tools = {}, containers = {}, order = {}, inside = {}}
		local function container(inst, why)
			if world.containers[inst] or #world.order >= 6000 then return end
			world.containers[inst] = why
			world.order[#world.order + 1] = inst
		end

		for i = 1, math.min(#ctx.instances, MAX_INST) do
			local d = ctx.instances[i]
			local class = d and prop(d, "ClassName")
			if TRIGGERS[class] then
				if rootOf(d) then world.triggers[#world.triggers + 1] = d end
			elseif class == "Folder" or class == "Model" then
				local why = folderGuess(prop(d, "Name"))
				if why and rootOf(d) then container(d, "guess: name has '" .. why .. "'") end
			elseif class == "Tool" then
				if rootOf(d) == "Workspace" then world.tools[#world.tools + 1] = d end
			end
			ctx.breathe()
		end

		for _, t in ipairs(world.triggers) do
			local class = prop(t, "ClassName")
			local cur, folderSeen = prop(t, "Parent"), false
			for _ = 1, 40 do
				if not cur or ROOTS[prop(cur, "ClassName")] then break end
				local e = world.inside[cur]
				if not e then e = {} world.inside[cur] = e end
				e[class] = (e[class] or 0) + 1
				if not folderSeen and prop(cur, "ClassName") == "Folder" then
					folderSeen = true
					container(cur, "holds interaction triggers")
				end
				cur = prop(cur, "Parent")
			end
			ctx.breathe()
		end
		return world
	end

	-- the thing that gets picked up or harvested, for one trigger
	local function ownerOf(trigger)
		local parent = prop(trigger, "Parent")
		local cur = parent
		for _ = 1, 3 do
			if not cur then break end
			local class = prop(cur, "ClassName")
			if class == "Model" or class == "Tool" then return cur end
			if class == "Folder" or ROOTS[class] then break end
			cur = prop(cur, "Parent")
		end
		return parent
	end

	local function containerRows(ctx, world, wanted)
		local rows, alike = {}, {}
		local function nestedModel(c)
			if prop(c, "ClassName") ~= "Model" then return false end
			local cur = prop(c, "Parent")
			for _ = 1, 40 do
				if not cur then return false end
				if world.containers[cur] then return true end
				cur = prop(cur, "Parent")
			end
			return false
		end
		for _, c in ipairs(world.order) do
			-- node models inside a listed folder are already counted there; same-named siblings are one row
			local parent = prop(c, "Parent")
			local key = prop(c, "ClassName") == "Model" and parent and (ctx.path(parent) .. "/" .. norm(prop(c, "Name")))
			if nestedModel(c) then
				ctx.breathe()
				continue
			end
			if key and alike[key] then
				alike[key].alike += 1
				ctx.breathe()
				continue
			end
			local kids = childrenOf(c)
			local classes, names, attrs, tags, values = {}, {}, {}, {}, {}
			for i = 1, math.min(#kids, MAX_CHILDREN) do
				local k = kids[i]
				local class = tostring(prop(k, "ClassName"))
				classes[class] = (classes[class] or 0) + 1
				local n = norm(prop(k, "Name"))
				names[n] = (names[n] or 0) + 1
				for a, v in pairs(attrsOf(k)) do addSample(ctx, attrs, a, v) end
				for _, t in ipairs(tagsOf(k)) do tags[t] = (tags[t] or 0) + 1 end
				if class == "Model" or class == "Part" or class == "MeshPart" then
					for _, v in ipairs(childrenOf(k)) do
						if tostring(prop(v, "ClassName")):find("Value$") then addSample(ctx, values, prop(v, "Name"), prop(v, "Value")) end
					end
				end
				ctx.breathe()
			end
			local inside = world.inside[c]
			-- a name match with nothing in it and nothing to click is noise
			if #kids > 0 or c and prop(c, "ClassName") == "Folder" then
				local row = {alike = 1, inst = c, why = world.containers[c], n = #kids, classes = classes, names = names, attrs = attrs,
					tags = tags, values = values, inside = inside, score = (inside and 2 or 0) + (#kids > 1 and 1 or 0)}
				rows[#rows + 1] = row
				if key then alike[key] = row end
				local name = tostring(prop(c, "Name"))
				if not GENERIC[name] then wanted[name] = true end
				for a in pairs(attrs) do wanted[a] = true end
				for t in pairs(tags) do wanted[t] = true end
			end
		end
		table.sort(rows, function(a, b)
			if a.score ~= b.score then return a.score > b.score end
			return a.n > b.n
		end)
		return rows
	end

	local function typeRows(ctx, world, wanted)
		local map, order = {}, {}
		for _, t in ipairs(world.triggers) do
			local class = prop(t, "ClassName")
			local owner = ownerOf(t)
			if owner then
				local folder = prop(owner, "Parent")
				local action = class == "ProximityPrompt" and tostring(prop(t, "ActionText") or "") or ""
				local folderPath = folder and norm(ctx.path(folder)) or "nil"
				local key = class .. "|" .. action .. "|" .. norm(prop(owner, "Name")) .. "|" .. folderPath
				local e = map[key]
				if not e and #order < 2000 then
					e = {class = class, action = action, name = norm(prop(owner, "Name")), folder = folderPath, n = 0,
						attrs = {}, values = {}, tags = {}, triggers = {}, example = t, owner = owner}
					map[key] = e
					order[#order + 1] = e
				end
				if e then
					e.n += 1
					e.triggers[norm(prop(t, "Name"))] = true
					if e.n <= 200 then
						local parent = prop(t, "Parent")
						for a, v in pairs(attrsOf(owner)) do addSample(ctx, e.attrs, a, v) end
						if parent ~= owner and parent then
							for a, v in pairs(attrsOf(parent)) do addSample(ctx, e.attrs, a, v) end
						end
						for a, v in pairs(attrsOf(t)) do addSample(ctx, e.attrs, a, v) end
						for _, v in ipairs(childrenOf(owner)) do
							if tostring(prop(v, "ClassName")):find("Value$") then addSample(ctx, e.values, prop(v, "Name"), prop(v, "Value")) end
						end
						for _, tg in ipairs(tagsOf(owner)) do e.tags[tg] = true end
						if parent and parent ~= owner then for _, tg in ipairs(tagsOf(parent)) do e.tags[tg] = true end end
					end
				end
			end
			ctx.breathe()
		end
		for _, e in ipairs(order) do
			-- touch parts are mostly doors and hazards: rank them below prompts and clicks unless the names say loot
			local loot = hasWord(e.action .. " " .. e.name .. " " .. e.folder, ACTION_WORDS) or folderGuess(e.folder)
			e.loot = loot ~= nil
			e.score = (e.loot and 10 or 0) + (e.class == "TouchTransmitter" and 0 or 2)
		end
		table.sort(order, function(a, b)
			if a.score ~= b.score then return a.score > b.score end
			if a.n ~= b.n then return a.n > b.n end
			return a.folder .. a.name < b.folder .. b.name
		end)
		for i = 1, math.min(#order, MAX_TYPES) do
			local e = order[i]
			for _, s in ipairs({e.name, e.action}) do
				if s ~= "" and #s > 2 and not GENERIC[s] then wanted[s] = true end
			end
			for s in pairs(e.triggers) do if not GENERIC[s] then wanted[s] = true end end
			for s in pairs(e.tags) do wanted[s] = true end
			for s in pairs(e.attrs) do wanted[s] = true end
		end
		return order
	end

	-- ===== client scripts =====
	local function indentOf(line) return #(line:match("^[ \t]*")) end

	-- last line of the block opened on line i (decompiled code is indented)
	local function blockEnd(lines, i)
		local ind = indentOf(lines[i])
		for j = i + 1, math.min(#lines, i + MAX_BLOCK) do
			local l = lines[j]
			if l:find("%S") and indentOf(l) <= ind then
				if l:find("^%s*end%f[^%w_]") then return j end
				return j - 1
			end
		end
		return math.min(#lines, i + MAX_BLOCK)
	end

	local function isCall(line)
		for _, c in ipairs(CALLS) do
			if line:find(c, 1, true) then return true end
		end
		return false
	end

	local function scan(ctx, wanted)
		local refs, handlers, calls = {}, {}, {}
		for _, src in ipairs(ctx.sources or {}) do
			local text = tostring(src.source or "")
			local lines = {}
			for l in (text .. "\n"):gmatch("([^\n]*)\n") do
				lines[#lines + 1] = l
				if #lines % 2000 == 0 then ctx.breathe() end
			end
			local path = tostring(src.path)
			local defs
			local function ref(tok, n)
				if not wanted[tok] then return end
				local list = refs[tok]
				if not list then list = {} refs[tok] = list end
				local at = path .. ":" .. n
				if #list < 4 and list[#list] ~= at then list[#list + 1] = at end
			end
			for n, line in ipairs(lines) do
				if not line:find("^%s*%-%-") then
					for tok in line:gmatch('"([^"]*)"') do ref(tok, n) end
					for tok in line:gmatch("'([^']*)'") do ref(tok, n) end
					for tok in line:gmatch("%.([%a_][%w_]*)") do ref(tok, n) end
					local hook
					for _, h in ipairs(HOOKS) do
						if line:find(h, 1, true) then hook = h break end
					end
					if hook and #handlers < 600 then
						local from, to = n, n
						local named = line:match("[Cc]onnect%(%s*([%a_][%w_]*)%s*%)")
						if named then
							if not defs then
								defs = {}
								for j, l in ipairs(lines) do
									local f = l:match("function%s+([%a_][%w_]*)%s*%(") or l:match("([%a_][%w_]*)%s*=%s*function%s*%(")
									if f then defs[f] = defs[f] or j end
								end
							end
							if defs[named] then from = defs[named] to = blockEnd(lines, from) end
						elseif line:find("function", 1, true) then
							to = blockEnd(lines, n)
						end
						local inner, relevant = {}, hasWord(line, ACTION_WORDS) ~= nil or hasWord(path, ACTION_WORDS) ~= nil
						for j = from, to do
							local l = lines[j]
							if isCall(l) then
								if #inner < 4 then inner[#inner + 1] = {n = j, text = l:match("^%s*(.-)%s*$")} end
								if hasWord(l, ACTION_WORDS) then relevant = true end
							end
							if not relevant then
								for tok in l:gmatch('"([^"]*)"') do
									if wanted[tok] then relevant = true break end
								end
							end
						end
						handlers[#handlers + 1] = {path = path, n = n, hook = hook, text = line:match("^%s*(.-)%s*$"),
							inner = inner, relevant = relevant, named = named and defs and defs[named] and from or nil}
					end
					if #calls < 600 and isCall(line) and hasWord(line, ACTION_WORDS) then
						calls[#calls + 1] = path .. ":" .. n .. "  " .. ctx.short(line:match("^%s*(.-)%s*$"), 160)
					end
				end
				if n % 500 == 0 then ctx.breathe() end
			end
			ctx.breathe()
		end
		table.sort(handlers, function(a, b)
			if a.relevant ~= b.relevant then return a.relevant end
			if a.path ~= b.path then return a.path < b.path end
			return a.n < b.n
		end)
		return refs, handlers, calls
	end

	local function refText(refs, names)
		local out, seen = {}, {}
		for _, name in ipairs(names) do
			if refs[name] and not seen[name] and #out < 6 then
				seen[name] = true
				out[#out + 1] = "'" .. name .. "' at " .. table.concat(refs[name], ", ")
			end
		end
		return table.concat(out, "; ")
	end

	local function counts(map, max)
		local out = {}
		local keys = keysOf(map)
		table.sort(keys, function(a, b)
			if map[a] ~= map[b] then return map[a] > map[b] end
			return tostring(a) < tostring(b)
		end)
		for i, k in ipairs(keys) do
			if i > max then out[#out + 1] = "+" .. (#keys - max) .. " more" break end
			out[#out + 1] = tostring(k) .. " x" .. map[k]
		end
		return table.concat(out, ", ")
	end

	PARTS["loot"] = function(ctx)
		local wanted = {}
		local world = collect(ctx)
		local containers = containerRows(ctx, world, wanted)
		local types = typeRows(ctx, world, wanted)
		local refs, handlers, calls = scan(ctx, wanted)
		local haveSources = #(ctx.sources or {}) > 0

		ctx.section("LOOT: ITEM / DROP / NODE FOLDERS", function(put)
			for i, r in ipairs(containers) do
				if i > MAX_CONTAINERS then put("(" .. (#containers - MAX_CONTAINERS) .. " more containers)") break end
				put(ctx.path(r.inst) .. " [" .. tostring(prop(r.inst, "ClassName")) .. "]  children=" .. r.n .. "  (" .. r.why .. ")" .. (r.alike > 1 and ("  +" .. (r.alike - 1) .. " same-named siblings") or ""))
				if r.n > 0 then put("    classes: " .. counts(r.classes, 5) .. " | names: " .. counts(r.names, 8)) end
				if r.inside then put("    triggers inside: " .. counts(r.inside, 3)) end
				if next(r.attrs) then put("    child attributes: " .. sampleText(r.attrs, 12)) end
				if next(r.values) then put("    child values: " .. sampleText(r.values, 8)) end
				if next(r.tags) then put("    child tags: " .. counts(r.tags, 6)) end
				local names = {tostring(prop(r.inst, "Name"))}
				for _, k in ipairs(keysOf(r.tags)) do names[#names + 1] = k end
				for _, k in ipairs(keysOf(r.attrs)) do names[#names + 1] = k end
				local t = refText(refs, names)
				if t ~= "" then put("    named in client code: " .. t) end
				ctx.breathe()
			end
		end)

		ctx.section("LOOT: PICKUP / HARVEST TYPES (trigger joined to object, identity and code)", function(put)
			for i, e in ipairs(types) do
				if i > MAX_TYPES then put("(" .. (#types - MAX_TYPES) .. " more types)") break end
				put(e.class .. (e.action ~= "" and (" '" .. ctx.short(e.action, 40) .. "'") or "") .. "  " .. e.name .. "  x" .. e.n
					.. "  in " .. e.folder .. (e.loot and "  (guess: loot, by name)" or ""))
				put("    example: " .. ctx.path(e.example))
				if next(e.attrs) then put("    attributes: " .. sampleText(e.attrs, 12)) end
				if next(e.values) then put("    values: " .. sampleText(e.values, 8)) end
				if next(e.tags) then put("    tags: " .. table.concat(keysOf(e.tags), ", ")) end
				local names = {e.name, e.action}
				for _, list in ipairs({keysOf(e.tags), keysOf(e.triggers), keysOf(e.attrs)}) do
					for _, s in ipairs(list) do names[#names + 1] = s end
				end
				local t = refText(refs, names)
				if t ~= "" then put("    named in client code: " .. t) end
				ctx.breathe()
			end
		end)

		ctx.section("LOOT: TOOLS LYING IN WORKSPACE", function(put)
			for i, t in ipairs(world.tools) do
				if i > MAX_TOOLS then put("(" .. (#world.tools - MAX_TOOLS) .. " more)") break end
				local a = ctx.attrs(t)
				put(ctx.path(t) .. (a ~= "" and ("  {" .. ctx.short(a, 250) .. "}") or ""))
				ctx.breathe()
			end
		end)

		ctx.section("LOOT: CLIENT PICKUP HANDLERS (script:line)", function(put)
			if not haveSources then put("no decompiled sources, handlers cannot be located") return end
			for i, h in ipairs(handlers) do
				if i > MAX_HANDLERS then put("(" .. (#handlers - MAX_HANDLERS) .. " more handlers)") break end
				put(h.path .. ":" .. h.n .. "  " .. ctx.short(h.text, 140) .. (h.relevant and "  (guess: loot related)" or ""))
				if h.named then put("    handler function at line " .. h.named) end
				for _, c in ipairs(h.inner) do put("    call inside handler, line " .. c.n .. ": " .. ctx.short(c.text, 160)) end
				ctx.breathe()
			end
			if #calls > 0 then
				put("-- calls whose text has a pickup/harvest word (guess by wording) --")
				for i = 1, math.min(#calls, MAX_CALLS) do put(calls[i]) end
				if #calls > MAX_CALLS then put("(" .. (#calls - MAX_CALLS) .. " more)") end
			end
		end)

		local top = {}
		for _, e in ipairs(types) do
			if e.loot and #top < 5 then
				top[#top + 1] = e.name .. " x" .. e.n .. " (" .. e.class .. (e.action ~= "" and (" '" .. ctx.short(e.action, 30) .. "'") or "") .. ") in " .. e.folder
			end
		end
		if #top > 0 then ctx.finding("Loot/harvest candidates (guess by name): " .. ctx.short(table.concat(top, "; "), 450)) end
		for _, h in ipairs(handlers) do
			if h.relevant and h.inner[1] then
				ctx.finding("Pickup handler candidate: " .. h.path .. ":" .. h.n .. " calls at line " .. h.inner[1].n .. ": " .. ctx.short(h.inner[1].text, 140))
				break
			end
		end
		if #world.tools > 0 then ctx.finding(#world.tools .. " Tool(s) lying in Workspace, e.g. " .. ctx.path(world.tools[1])) end
	end
end

do
	-- IDENTITY: joins what is replicated about each player (attributes, values, leaderstats, character, overhead
	-- text, per-player entries elsewhere) into one field table. Read only. Players are labelled ME, P1.. and their
	-- usernames, display names and ids are masked. Real-world account data is never read.
	local MAX_PLAYERS = 60
	local MAX_PER_PLAYER = 400
	local MAX_ROWS = 220
	local CATEGORIES = {
		{"clan/family", {"clan", "family", "surname", "lineage", "bloodline", "kekkei", "guild", "faction", "squad"}},
		{"trait", {"trait", "perk", "talent", "nature", "element", "affinity", "mutation", "race", "gene", "personality"}},
		{"role/rank", {"role", "rank", "title", "class", "occupation", "job", "kage", "profession", "team"}},
		{"age", {"age"}},
		{"level", {"level", "lvl", "xp", "exp", "prestige", "mastery"}},
		{"village", {"village", "hometown", "nation", "kingdom", "allegiance"}},
	}
	-- keys that would describe the person behind the account, not the game character
	local PRIVATE = {"accountage", "country", "region", "locale", "language", "email", "discord", "phone", "birth",
		"realname", "ipaddress", "policy", "voice", "timezone"}

	local function prop(inst, name)
		local ok, v = pcall(function() return inst[name] end)
		if ok then return v end
		return nil
	end
	local function isA(inst, class)
		local ok, r = pcall(function() return inst:IsA(class) end)
		return ok and r == true
	end
	local function kids(inst)
		local ok, r = pcall(function() return inst:GetChildren() end)
		return ok and type(r) == "table" and r or {}
	end
	local function attrTable(inst)
		local ok, r = pcall(function() return inst:GetAttributes() end)
		return ok and type(r) == "table" and r or {}
	end
	local function service(name)
		local ok, r = pcall(function() return game:GetService(name) end)
		return ok and r or nil
	end
	local function sortedKeys(t)
		local keys = {}
		for k in pairs(t) do keys[#keys + 1] = k end
		table.sort(keys, function(a, b) return tostring(a) < tostring(b) end)
		return keys
	end

	-- word tokens of a field name: "ClanName_2" -> clan, name. Whole words only, so "Damage" is not "age".
	local function tokens(s)
		s = s:gsub("(%l)(%u)", "%1 %2"):gsub("(%u)(%u%l)", "%1 %2"):lower()
		local out = {}
		for w in s:gmatch("%a+") do out[w] = true end
		return out
	end
	local function categoryOf(field)
		local t = tokens(field)
		for _, c in ipairs(CATEGORIES) do
			for _, word in ipairs(c[2]) do
				if t[word] or t[word .. "s"] then return c[1] end
			end
		end
		return nil
	end
	local function private(name)
		local flat = tostring(name):lower():gsub("[^%a]", "")
		for _, w in ipairs(PRIVATE) do
			if flat:find(w, 1, true) then return true end
		end
		return false
	end

	PARTS["identity"] = function(ctx)
		local Players = service("Players")
		local lp = Players and prop(Players, "LocalPlayer")
		local list = {}
		if Players then
			local ok, r = pcall(function() return Players:GetPlayers() end)
			if ok and type(r) == "table" then
				if lp then list[1] = lp end
				for _, p in ipairs(r) do
					if p ~= lp and #list < MAX_PLAYERS then list[#list + 1] = p end
				end
			end
		end
		if #list == 0 then
			ctx.section("IDENTITY: PLAYER FIELDS", function(put) put("no players visible") end)
			return
		end

		local people, byName, byId, byRef, masks = {}, {}, {}, {}, {}
		local others = 0
		for _, p in ipairs(list) do
			local label = "ME"
			if p ~= lp then others += 1 label = "P" .. others end
			local who = {player = p, label = label, fields = {}, n = 0, char = prop(p, "Character")}
			people[#people + 1] = who
			byRef[p] = who
			if who.char then byRef[who.char] = who end
			local name, id, display = prop(p, "Name"), prop(p, "UserId"), prop(p, "DisplayName")
			if type(name) == "string" and name ~= "" then
				byName[name] = who
				masks[#masks + 1] = {name, "<" .. label .. ".name>"}
			end
			if type(display) == "string" and #display >= 3 and display ~= name then
				masks[#masks + 1] = {display, "<" .. label .. ".display>"}
			end
			if type(id) == "number" and id ~= 0 then
				local s = string.format("%.0f", id)
				byId[s] = who
				masks[#masks + 1] = {s, "<" .. label .. ".id>"}
			end
		end
		table.sort(masks, function(a, b) return #a[1] > #b[1] end)
		for _, m in ipairs(masks) do
			m.pattern = m[1]:gsub("%W", "%%%0")
		end

		-- replace whole occurrences only, so a player called "Bob" does not rewrite "Bobbin"
		local function mask(s)
			s = tostring(s)
			for _, m in ipairs(masks) do
				if s:find(m[1], 1, true) then
					s = s:gsub("%f[%w]" .. m.pattern .. "%f[%W]", m[2])
				end
			end
			return s
		end
		local function path(inst) return mask(ctx.path(inst)) end
		local function show(v)
			if type(v) == "number" then
				local owner = byId[string.format("%.0f", v)]
				if owner then return "<" .. owner.label .. ".id>" end
			end
			if byRef[v] then return "<" .. byRef[v].label .. ">" end
			local ok, isInst = pcall(function() return v.ClassName ~= nil end)
			if ok and isInst then return ctx.short(path(v), 60) end
			return ctx.short(mask(v), 60)
		end

		local fields = {} -- key -> {key, owners, nOwners, example, category, name, shown}
		local function record(who, key, value, example, name, shownByList)
			if private(name) or who.n >= MAX_PER_PLAYER then return end
			local f = fields[key]
			if not f then
				f = {key = key, owners = {}, nOwners = 0, example = example, name = name, shown = shownByList,
					category = categoryOf(name) or categoryOf(key)}
				fields[key] = f
			end
			if who.fields[key] == nil then
				who.n += 1
				f.nOwners += 1
				f.owners[#f.owners + 1] = who
				who.fields[key] = value
			end
		end

		local http = service("HttpService")
		-- games often keep a whole profile in one JSON string; open it two levels deep
		local function add(who, key, value, example, name, shownByList)
			if private(name) then return end
			if type(value) == "string" and http and #value < 20000 and value:match("^%s*%{") then
				local ok, data = pcall(function() return http:JSONDecode(value) end)
				if ok and type(data) == "table" then
					local count = 0
					for _, k in ipairs(sortedKeys(data)) do
						local v = data[k]
						local sub = mask(k)
						if type(v) == "table" then
							for _, k2 in ipairs(sortedKeys(v)) do
								count += 1
								if count > 80 then break end
								if type(v[k2]) ~= "table" and not private(k) then
									record(who, key .. " json." .. sub .. "." .. mask(k2), show(v[k2]), example, tostring(k2), shownByList)
								end
							end
						else
							count += 1
							record(who, key .. " json." .. sub, show(v), example, tostring(k), shownByList)
						end
						if count > 80 then break end
					end
					return
				end
			end
			record(who, key, show(value), example, name, shownByList)
		end

		local function addAttrs(who, inst, prefix, example)
			local a = attrTable(inst)
			for _, k in ipairs(sortedKeys(a)) do
				add(who, prefix .. " attr " .. mask(k), a[k], example or (path(inst) .. " @" .. mask(k)), tostring(k), false)
			end
		end

		-- walk a player-owned subtree; keys are relative so the same field lines up between players
		local function walk(who, root, prefix, inCharacter)
			local budget = 3000
			local function visit(inst, rel, billboard, depth)
				for _, d in ipairs(kids(inst)) do
					budget -= 1
					if budget < 0 or depth > 12 then return end
					ctx.breathe()
					local class = prop(d, "ClassName")
					local name = tostring(prop(d, "Name"))
					if not (class == "PlayerGui" or class == "PlayerScripts" or class == "Backpack" or class == "StarterGear" or isA(d, "Tool")) then
						local r = rel .. "." .. mask(name)
						local isList = name == "leaderstats" or rel:find(".leaderstats", 1, true) ~= nil
						addAttrs(who, d, prefix .. r)
						if isA(d, "ValueBase") then
							add(who, prefix .. r, prop(d, "Value"), path(d), name, isList)
						end
						local board = billboard
						if inCharacter and class == "BillboardGui" then
							local low = name:lower()
							if not (low:find("chat", 1, true) or low:find("bubble", 1, true)) then board = true end
						end
						if board and (class == "TextLabel" or class == "TextButton") then
							local text = prop(d, "Text")
							if type(text) == "string" and text ~= "" then
								local hidden = prop(d, "Visible") == false
								record(who, prefix .. r .. " overhead text", show(text) .. (hidden and " (hidden)" or ""), path(d), name, false)
							end
						end
						visit(d, r, board, depth + 1)
					end
				end
			end
			visit(root, "", false, 1)
		end

		for _, who in ipairs(people) do
			local p = who.player
			addAttrs(who, p, "player")
			local team = prop(p, "Team")
			if team then
				add(who, "player Team", prop(team, "Name"), "Player.Team -> " .. path(team), "Team", true)
				addAttrs(who, team, "team object")
			end
			walk(who, p, "player", false)
			if who.char then
				addAttrs(who, who.char, "character")
				walk(who, who.char, "character", true)
			end
			ctx.breathe()
		end

		-- everything outside Players and characters: entries named after a player, and values pointing at one
		local RS = service("ReplicatedStorage")
		local Teams = service("Teams")
		local zoneOf = {}
		if Players then zoneOf[Players] = "owned" end
		if RS then zoneOf[RS] = "rs" end
		if Teams then zoneOf[Teams] = "rs" end
		for _, who in ipairs(people) do
			if who.char then zoneOf[who.char] = "owned" end
		end
		local function zone(inst)
			local chain, cur, z = {}, inst, nil
			for _ = 1, 60 do
				if not cur then break end
				z = zoneOf[cur]
				if z then break end
				chain[#chain + 1] = cur
				cur = prop(cur, "Parent")
			end
			z = z or "other"
			for _, c in ipairs(chain) do zoneOf[c] = z end
			return z
		end
		local function ownerOfName(name)
			local who = byName[name] or byId[name]
			if who then return who end
			local digits = name:match("%d%d%d%d+")
			if digits and byId[digits] then return byId[digits] end
			local head, tail = name:match("^(.+)[_%-: ][^_%-: ]+$"), name:match("^[^_%-: ]+[_%-: ](.+)$")
			return (head and byName[head]) or (tail and byName[tail]) or nil
		end

		local entries, refs, roots = {}, {}, {} -- entries[parentPath][label], refs[line], roots claimed
		local nRefs, nRoots = 0, 0
		local function claimed(inst)
			local cur = prop(inst, "Parent")
			for _ = 1, 20 do
				if not cur then return false end
				if roots[cur] then return true end
				cur = prop(cur, "Parent")
			end
			return false
		end
		local function outside(d)
			local z = zone(d)
			if z == "owned" then return end
			local name = prop(d, "Name")
			if type(name) ~= "string" then return end
			local who = ownerOfName(name)
			if who and not claimed(d) then
				local parent = prop(d, "Parent")
				local where = parent and path(parent) or "nil"
				local e = entries[where]
				if not e then e = {who = {}, example = path(d), classes = {}} entries[where] = e end
				e.who[who.label] = true
				e.classes[tostring(prop(d, "ClassName"))] = true
				-- per-player data holders only; a part or model named after a player is just an object
				local isValue = isA(d, "ValueBase")
				if (z == "rs" or isValue or isA(d, "Folder") or isA(d, "Configuration")) and nRoots < 600 then
					nRoots += 1
					roots[d] = true
					local prefix = "entry " .. where .. ".<player>"
					addAttrs(who, d, prefix)
					if isValue then add(who, prefix, prop(d, "Value"), path(d), tostring(parent and prop(parent, "Name") or name), false) end
					walk(who, d, prefix, false)
				end
				return
			end
			if z ~= "rs" then return end
			local a = attrTable(d)
			for k, v in pairs(a) do
				local owner = byName[tostring(k)] or byId[tostring(k)]
				if owner then
					local where = path(d)
					add(owner, "entry " .. where .. " attr <player>", v, where .. " @<" .. owner.label .. ">", tostring(prop(d, "Name")), false)
				end
			end
			if isA(d, "ValueBase") and not claimed(d) then
				local v = prop(d, "Value")
				local target = byRef[v]
				if type(v) == "number" then target = byId[string.format("%.0f", v)]
				elseif type(v) == "string" then target = byName[v] end
				if target and nRefs < 200 then
					local line = path(d) .. " -> " .. target.label
					if not refs[line] then refs[line] = true nRefs += 1 end
				end
			end
		end
		local instances = ctx.instances or {}
		for i = 1, math.min(#instances, 300000) do
			pcall(outside, instances[i])
			ctx.breathe()
		end

		local nPlayers = #people
		local ordered = {}
		for _, key in ipairs(sortedKeys(fields)) do
			local f = fields[key]
			local seen, n = {}, 0
			for _, who in ipairs(f.owners) do
				local v = who.fields[key]
				if not seen[v] then seen[v] = true n += 1 end
			end
			f.distinct = n
			ordered[#ordered + 1] = f
			ctx.breathe()
		end
		table.sort(ordered, function(a, b)
			if (a.category == nil) ~= (b.category == nil) then return a.category ~= nil end
			if a.nOwners ~= b.nOwners then return a.nOwners > b.nOwners end
			return a.key < b.key
		end)

		local function coverage(f)
			if nPlayers == 1 then return "1/1 (only one player, cannot compare)" end
			if f.nOwners == nPlayers then return f.nOwners .. "/" .. nPlayers .. " ALL" end
			if f.nOwners == 1 and f.owners[1].label == "ME" then return "1/" .. nPlayers .. " ONLY ME" end
			return f.nOwners .. "/" .. nPlayers
		end

		ctx.section("IDENTITY: FIELDS AND WHO HAS THEM", function(put)
			put(nPlayers .. " players in this server. ME = you, P1.. = others; names and ids are masked as <P#.name>/<P#.id>.")
			put("[tag] = guess from the field name. 'leaderstats/team' fields show in the default player list; others may not be shown by the game.")
			if #ordered == 0 then put("no per-player fields replicated") return end
			for i = 1, math.min(#ordered, MAX_ROWS) do
				local f = ordered[i]
				local cells = {}
				for j = 1, math.min(#f.owners, 6) do
					cells[j] = f.owners[j].label .. "=" .. tostring(f.owners[j].fields[f.key])
				end
				put((f.category and ("[" .. f.category .. "?] ") or "") .. f.key .. "  " .. coverage(f) .. "  distinct=" .. f.distinct
					.. (f.shown and "  (leaderstats/team)" or "") .. "  | " .. table.concat(cells, "  "))
				put("    e.g. " .. f.example)
				ctx.breathe()
			end
			if #ordered > MAX_ROWS then put((#ordered - MAX_ROWS) .. " more fields not listed (untagged and rarest go last)") end
		end)

		local tagged = {}
		for _, f in ipairs(ordered) do
			if f.category then tagged[#tagged + 1] = f end
		end

		ctx.section("IDENTITY: PROFILE PER PLAYER (tags are guesses from field names)", function(put)
			if #tagged == 0 then put("no field name looks like clan/trait/role/age/level/village") return end
			for _, who in ipairs(people) do
				local cells = {}
				for _, f in ipairs(tagged) do
					local v = who.fields[f.key]
					if v ~= nil and #cells < 24 then
						cells[#cells + 1] = f.category .. ":" .. (f.name or f.key) .. "=" .. v
					end
				end
				put(who.label .. "  " .. (#cells > 0 and table.concat(cells, "; ") or "(none of the tagged fields)"))
				ctx.breathe()
			end
		end)

		local places = sortedKeys(entries)
		local refLines = sortedKeys(refs)
		ctx.section("IDENTITY: PLAYER ENTRIES AND REFERENCES OUTSIDE Players/characters", function(put)
			for i = 1, math.min(#places, 80) do
				local e = entries[places[i]]
				put("named after a player, under " .. places[i] .. " [" .. table.concat(sortedKeys(e.classes), ",") .. "]: "
					.. table.concat(sortedKeys(e.who), " ") .. "  e.g. " .. e.example)
			end
			if #places > 80 then put((#places - 80) .. " more places not listed") end
			for i = 1, math.min(#refLines, 80) do put("value points at a player: " .. refLines[i]) end
			if #refLines > 80 then put((#refLines - 80) .. " more references not listed") end
		end)

		if #(ctx.sources or {}) > 0 and #tagged > 0 then
			ctx.section("IDENTITY: CLIENT SCRIPT LINES NAMING THESE FIELDS", function(put)
				local wanted, order = {}, {}
				for _, f in ipairs(tagged) do
					local n = f.name
					if n and #n >= 3 and not wanted[n] and #order < 30 and not byName[n] and not byId[n] then
						wanted[n] = {}
						order[#order + 1] = n
					end
				end
				local patterns = {}
				for _, n in ipairs(order) do
					local e = n:gsub("%W", "%%%0")
					patterns[n] = {"[\"']" .. e .. "[\"']", "%." .. e .. "%f[^%w_]"}
				end
				local started = os.clock()
				for _, src in ipairs(ctx.sources) do
					if os.clock() - started > 3 then put("(stopped after 3s, not all scripts searched)") break end
					local text = src.source or ""
					local present = {}
					for _, n in ipairs(order) do
						if #wanted[n] < 4 and text:find(n, 1, true) then present[#present + 1] = n end
					end
					if #present > 0 then
						local line = 0
						for l in (text .. "\n"):gmatch("([^\n]*)\n") do
							line += 1
							for _, n in ipairs(present) do
								if #wanted[n] < 4 and l:find(n, 1, true) and (l:find(patterns[n][1]) or l:find(patterns[n][2])) then
									wanted[n][#wanted[n] + 1] = src.path .. ":" .. line .. "  " .. ctx.short(mask(l:match("^%s*(.*)$")), 140)
								end
							end
							if line % 500 == 0 then ctx.breathe() end
						end
					end
					ctx.breathe()
				end
				for _, n in ipairs(order) do
					for _, hit in ipairs(wanted[n]) do put(n .. "  " .. hit) end
				end
			end)
		end

		if #tagged > 0 then
			local all, mine, some = {}, {}, {}
			for _, f in ipairs(tagged) do
				local label = f.key .. " [" .. f.category .. "?]"
				if nPlayers > 1 and f.nOwners == nPlayers then
					if #all < 8 then all[#all + 1] = label end
				elseif nPlayers > 1 and f.nOwners == 1 and f.owners[1].label == "ME" then
					if #mine < 6 then mine[#mine + 1] = label end
				elseif #some < 6 then
					some[#some + 1] = label .. " " .. f.nOwners .. "/" .. nPlayers
				end
			end
			if #all > 0 then ctx.finding("Identity fields readable on ALL " .. nPlayers .. " players: " .. ctx.short(table.concat(all, "; "), 500)) end
			if #some > 0 then ctx.finding("Identity fields on some players: " .. ctx.short(table.concat(some, "; "), 350)) end
			if #mine > 0 then ctx.finding("Identity fields only seen on me (not replicated for others right now): " .. ctx.short(table.concat(mine, "; "), 300)) end
		end
	end
end

do
	-- reroll / spin / gacha: joins remotes, client call sites, reply fields, odds tables, replicated data and counters.
	-- Reads only. Every name match below is a keyword match, so it is printed as a guess.
	local MAX_REMOTES, MAX_SITES, MAX_PER_FILE, MAX_FIELDS = 80, 80, 12, 24
	local MAX_FILE_LINES, MAX_CLUSTERS, MAX_CLUSTER_LINES, MAX_TABLE_LINES = 20000, 30, 40, 500
	local MAX_DATA_GROUPS, MAX_PER_GROUP, MAX_DATA_SCAN = 60, 25, 60000
	local MAX_COUNTERS, MAX_PITY_LINES, MAX_TEXTS = 100, 40, 30

	local function set(list)
		local t = {}
		for w in list:gmatch("%S+") do t[w] = true end
		return t
	end
	local ROLL = set("roll rolls rolled rolling spin spins spinner spinwheel summon summons hatch hatching egg eggs crate crates banner banners lootbox")
	local ANYWHERE = {"reroll", "gacha", "pity", "lootbox", "unbox", "spinwheel"}
	local RARITY = set("common uncommon rare epic legendary mythic mythical secret godly divine exotic ultimate")
	local ODDS = set("chance chances weight weights odds probability percent percentage dropchance droprate")
	local COUNTER = set("pity spin spins reroll rerolls roll rolls gacha ticket tickets summon summons crate crates egg eggs guarantee guaranteed lucky luck")
	local RESULTISH = set("race clan trait bloodline element fruit aura breathing quirk kekkei family class rank talent perk ability")

	local function words(s)
		local spaced = s:gsub("(%l)(%u)", "%1 %2"):gsub("(%u)(%u%l)", "%1 %2"):lower()
		return spaced:gmatch("%a+")
	end

	local function anyWord(s, dict)
		for w in words(s) do
			if dict[w] then return w end
		end
		return nil
	end

	local function rollWord(s)
		local low = s:lower()
		for _, a in ipairs(ANYWHERE) do
			if low:find(a, 1, true) then return a end
		end
		return anyWord(s, ROLL)
	end

	local function prop(inst, name)
		local ok, v = pcall(function() return inst[name] end)
		if ok then return v end
		return nil
	end

	local function isA(inst, class)
		local ok, v = pcall(function() return inst:IsA(class) end)
		return ok and v == true
	end

	local function attrTable(inst)
		local ok, a = pcall(function() return inst:GetAttributes() end)
		if ok and type(a) == "table" then return a end
		return {}
	end

	local function sortedKeys(t)
		local keys = {}
		for k in pairs(t) do keys[#keys + 1] = tostring(k) end
		table.sort(keys)
		return keys
	end

	local function trim(s) return (s:match("^%s*(.-)%s*$")) end
	local function indentOf(s) return #(s:match("^[ \t]*")) end

	-- ===== source files =====
	local function readFiles(ctx)
		local files, seen = {}, {}
		for _, s in ipairs(ctx.sources or {}) do
			local text, path = s.source, tostring(s.path)
			if type(text) == "string" and not seen[text] and not path:find("PlayerModule") and not path:find("RbxCharacterSounds")
				and not path:find("CorePackages") and not path:find("CmdrClient") then
				seen[text] = true
				local low = text:lower()
				local f = {path = path, name = tostring(s.name), low = low}
				local lines, n = {}, 0
				for line in (text .. "\n"):gmatch("([^\n]*)\n") do
					n = n + 1
					lines[n] = line
					if n % 500 == 0 then ctx.breathe() end
					if n >= MAX_FILE_LINES then break end
				end
				f.lines = lines
				files[#files + 1] = f
			end
			ctx.breathe()
		end
		table.sort(files, function(a, b) return a.path < b.path end)
		return files
	end

	-- the right hand side last assigned to a simple name above line i
	local function aliasOf(lines, i, name)
		if not name:match("^[%a_][%w_]*$") then return nil end
		for j = i - 1, 1, -1 do
			local line = lines[j]
			local rhs = line:find(name, 1, true) and (line:match("^%s*local%s+" .. name .. "%s*=%s*(.+)$") or line:match("^%s*" .. name .. "%s*=%s*([^=].*)$"))
			if rhs then return trim(rhs) end
		end
		return nil
	end

	local function enclosingFunction(lines, i)
		local ind = indentOf(lines[i])
		for j = i - 1, math.max(1, i - 120), -1 do
			local line = lines[j]
			if line:find("function", 1, true) and indentOf(line) < ind then
				return line:match("function%s+([%w_%.:]+)") or line:match("([%w_%.]+)%s*=%s*function")
			end
		end
		return nil
	end

	-- lines after i that belong to the same block (stops where the indentation drops below `floor`)
	local function body(lines, i, floor, limit)
		local out = {}
		for j = i + 1, math.min(#lines, i + limit) do
			local line = lines[j]
			if line:find("%S") and indentOf(line) < floor then break end
			out[#out + 1] = j
		end
		return out
	end

	-- which fields of the variables in `vars` are read in the given lines
	local function fieldsRead(lines, range, vars)
		local found, order = {}, {}
		local function add(f)
			if not found[f] and #order < MAX_FIELDS then
				found[f] = true
				order[#order + 1] = f
			end
		end
		local queue = {}
		for _, v in ipairs(vars) do queue[#queue + 1] = {name = v, label = v} end
		local known = {}
		for _, v in ipairs(vars) do known[v] = true end
		local qi = 1
		while qi <= #queue and qi <= 12 do
			local v = queue[qi]
			qi = qi + 1
			local pre = "%f[%w_]" .. v.name
			for _, j in ipairs(range) do
				local line = lines[j]
				if line:find(v.name, 1, true) then
					for chain in line:gmatch(pre .. "(%.[%a_][%w_%.]*)") do add(v.label .. chain) end
					for key in line:gmatch(pre .. "(%[[^%[%]]*%])") do add(v.label .. key) end
					for value in line:gmatch(pre .. "%s*[=~]=%s*(\"[^\"]*\")") do add(v.label .. " == " .. value) end
					local k, item = line:match("for%s+([%a_][%w_]*)%s*,%s*([%a_][%w_]*)%s+in%s+i?p?a?i?r?s?%(?" .. v.name .. "%f[^%w_%.]")
					if k and not known[item] then
						known[item] = true
						queue[#queue + 1] = {name = item, label = v.label .. "[i]"}
					end
				end
			end
		end
		return order
	end

	local function names(list)
		local out = {}
		for n in list:gmatch("[^,]+") do
			n = trim((n:gsub(":.*$", "")))
			if n:match("^[%a_][%w_]*$") and n ~= "_" then out[#out + 1] = n end
		end
		return out
	end

	local function callSites(ctx, files)
		local sites = {}
		for _, f in ipairs(files) do
			local here = 0
			local pathWord = rollWord(f.name)
			for i, line in ipairs(f.lines) do
				if i % 300 == 0 then ctx.breathe() end
				local method = line:match("[%.:](FireServer)%f[^%w_]") or line:match("[%.:](InvokeServer)%f[^%w_]")
				local wrapped = false
				if not method and line:find("[\"']") then
					local m = line:match("[%.:](%u?[%a]*)%(%s*[\"']")
					if m and (m:find("^Fire") or m:find("^Invoke") or m:find("^Send") or m:find("^Call") or m:find("^Request")) then
						for lit in line:gmatch("[\"']([%w_ /%.%-]+)[\"']") do
							if rollWord(lit) then method, wrapped = m, true break end
						end
					end
				end
				local listen = line:match("%.(OnClientEvent)%f[^%w_]") or line:match("%.(OnClientInvoke)%f[^%w_]")
				if (method or listen) and not line:find("^%s*%-%-") then
					local recv = line:match("([%a_][%w_]*)[%.:]" .. (method or listen) .. "%f[^%w_]")
					local alias = recv and aliasOf(f.lines, i, recv)
					local why
					if rollWord(line) then why = "line"
					elseif alias and rollWord(alias) then why = "remote variable"
					else
						local fn = enclosingFunction(f.lines, i)
						if fn and rollWord(fn) then why = "function " .. fn
						elseif pathWord then why = "script name" end
					end
					if why and here < MAX_PER_FILE and #sites < MAX_SITES then
						here = here + 1
						local site = {f = f, line = i, text = trim(line), why = why, alias = alias, recv = recv,
							listen = listen ~= nil, method = method or listen, wrapped = wrapped}
						sites[#sites + 1] = site
						local ind = indentOf(line)
						if listen then
							local params = line:match("function%s*[%w_%.:]*%s*(%b())")
							if params then
								site.vars = names(params:sub(2, -2))
								site.fields = fieldsRead(f.lines, body(f.lines, i, ind + 1, 60), site.vars)
							end
						else
							-- :andThen(function(reply) on this or the next lines
							for j = i, math.min(#f.lines, i + 2) do
								local params = f.lines[j]:match("andThen%(%s*function%s*(%b())")
								if params then
									site.vars = names(params:sub(2, -2))
									site.fields = fieldsRead(f.lines, body(f.lines, j, indentOf(f.lines[j]) + 1, 40), site.vars)
									break
								end
							end
							if not site.vars then
								local lhs = line:match("^%s*local%s+([%w_%s,]-)%s*=") or line:match("^%s*([%a_][%w_%s,]-)%s*=[^=]")
								if lhs then
									local vars = names(lhs)
									if line:find("pcall%(") then table.remove(vars, 1) end
									if #vars > 0 then
										site.vars = vars
										site.fields = fieldsRead(f.lines, body(f.lines, i, ind, 40), vars)
									end
								end
							end
						end
					end
				end
			end
			ctx.breathe()
		end
		return sites
	end

	-- ===== rarity / odds tables written in client code =====
	local function lineMarks(line, low)
		local rar, odds = {}, false
		for w in low:gmatch("%a+") do
			if RARITY[w] then rar[#rar + 1] = w end
		end
		for key in low:gmatch("([%a_]+)[\"'%]]*%s*=%s*{?%s*%-?%.?%d") do
			if ODDS[key] or key:find("chance$") or key:find("weight$") or key:find("odds$") or key:find("^pity") or key:find("pity$") then odds = true end
		end
		local data = line:find("%d") ~= nil
		return rar, odds, data
	end

	local function oddsTables(ctx, files)
		local clusters = {}
		for _, f in ipairs(files) do
			local c
			local function close()
				if not c then return end
				local distinct = 0
				for _ in pairs(c.rarities) do distinct = distinct + 1 end
				-- two rarity words next to numbers, or repeated chance/weight keys
				if (distinct >= 2 and c.numbers > 0) or c.odds >= 2 then
					c.distinct = distinct
					c.score = distinct * 3 + math.min(c.odds, 20) + (rollWord(f.path) and 50 or 0)
					clusters[#clusters + 1] = c
				end
				c = nil
			end
			for i, line in ipairs(f.lines) do
				if i % 300 == 0 then ctx.breathe() end
				if #line < 2000 and not line:find("^%s*%-%-") then
					local low = line:lower()
					local rar, odds = lineMarks(line, low)
					if #rar > 0 or odds then
						if c and i - c.last > 5 then close() end
						if not c then c = {f = f, first = i, last = i, rarities = {}, odds = 0, numbers = 0} end
						c.last = i
						for _, r in ipairs(rar) do c.rarities[r] = true end
						if odds then c.odds = c.odds + 1 end
					end
					if c and i - c.last <= 2 and line:find("=%s*%-?%.?%d") then c.numbers = c.numbers + 1 end
				end
			end
			close()
			ctx.breathe()
		end
		table.sort(clusters, function(a, b)
			if a.score ~= b.score then return a.score > b.score end
			if a.f.path ~= b.f.path then return a.f.path < b.f.path end
			return a.first < b.first
		end)
		return clusters
	end

	-- ===== instances =====
	local function descendantsOf(ctx, root)
		if not root then return {} end
		local ok, list = pcall(function() return root:GetDescendants() end)
		if ok and type(list) == "table" then return list end
		ctx.breathe()
		return {}
	end

	local function service(name)
		local ok, s = pcall(function() return game:GetService(name) end)
		if ok then return s end
		return nil
	end

	local function valueOf(inst)
		if isA(inst, "ValueBase") then return true, prop(inst, "Value") end
		return false, nil
	end

	local function dataKey(k)
		local w = anyWord(k, ODDS) or (k:lower():find("rarity", 1, true) and "rarity") or (k:lower():find("pity", 1, true) and "pity")
			or (k:lower():find("tier", 1, true) and "tier")
		return w
	end

	-- replicated items that carry a rarity, chance or weight, grouped by their container
	local function replicatedData(ctx, list)
		local groups, order, scanned = {}, {}, 0
		local entries = {}
		local function entry(item, fact)
			local e = entries[item]
			if not e then
				local parent = prop(item, "Parent")
				local key = parent and ctx.path(parent) or "nil"
				local g = groups[key]
				if not g then
					g = {key = key, items = {}, total = 0}
					groups[key] = g
					order[#order + 1] = g
				end
				g.total = g.total + 1
				e = {item = item, facts = {}}
				entries[item] = e
				if #g.items < MAX_PER_GROUP then g.items[#g.items + 1] = e end
			end
			if fact and #e.facts < 8 then e.facts[#e.facts + 1] = fact end
		end
		for _, d in ipairs(list) do
			scanned = scanned + 1
			if scanned > MAX_DATA_SCAN then break end
			local name = tostring(prop(d, "Name"))
			local a = attrTable(d)
			for _, k in ipairs(sortedKeys(a)) do
				if dataKey(k) then entry(d, k .. "=" .. ctx.short(a[k], 60)) end
			end
			local isValue, v = valueOf(d)
			if isValue then
				local parent = prop(d, "Parent")
				if parent and (dataKey(name) or (type(v) == "string" and RARITY[v:lower()])) then
					entry(parent, name .. "=" .. ctx.short(v, 60))
				end
			elseif RARITY[name:lower()] then
				local ok, kids = pcall(function() return d:GetChildren() end)
				if ok and #kids > 0 then
					local shown = {}
					for i = 1, math.min(#kids, 12) do shown[i] = tostring(prop(kids[i], "Name")) end
					entry(d, #kids .. " children: " .. table.concat(shown, ", "))
				end
			end
			ctx.breathe()
		end
		table.sort(order, function(a, b)
			local x, y = rollWord(a.key) and 1 or 0, rollWord(b.key) and 1 or 0
			if x ~= y then return x > y end
			return a.key < b.key
		end)
		return order
	end

	local function counters(ctx, lp, rsList)
		local rows, results, seen = {}, {}, {}
		local function add(list, text)
			if not seen[text] and #list < MAX_COUNTERS then
				seen[text] = true
				list[#list + 1] = text
			end
		end
		local function look(d, mine)
			local name = tostring(prop(d, "Name"))
			local a = attrTable(d)
			for _, k in ipairs(sortedKeys(a)) do
				if anyWord(k, COUNTER) or k:lower():find("pity", 1, true) then
					add(rows, ctx.path(d) .. " @" .. k .. " = " .. ctx.short(a[k], 80))
				elseif mine and anyWord(k, RESULTISH) then
					add(results, ctx.path(d) .. " @" .. k .. " = " .. ctx.short(a[k], 80))
				end
			end
			local isValue, v = valueOf(d)
			if isValue then
				local parent = prop(d, "Parent")
				local label = (parent and tostring(prop(parent, "Name")) or "") .. " " .. name
				if anyWord(label, COUNTER) or label:lower():find("pity", 1, true) then
					add(rows, ctx.path(d) .. " [" .. tostring(prop(d, "ClassName")) .. "] = " .. ctx.short(v, 80))
				elseif mine and anyWord(label, RESULTISH) then
					add(results, ctx.path(d) .. " [" .. tostring(prop(d, "ClassName")) .. "] = " .. ctx.short(v, 80))
				end
			end
		end
		local texts = {}
		if lp then
			look(lp, true)
			local gui
			for _, d in ipairs(descendantsOf(ctx, lp)) do
				look(d, true)
				if isA(d, "PlayerGui") then gui = d end
				ctx.breathe()
			end
			for _, d in ipairs(descendantsOf(ctx, gui)) do
				if #texts >= MAX_TEXTS then break end
				if isA(d, "TextLabel") or isA(d, "TextButton") then
					local t = prop(d, "Text")
					if type(t) == "string" and t ~= "" and (rollWord(t) or t:lower():find("%%%s*chance")) then
						add(texts, ctx.path(d) .. " = " .. ctx.short(t, 100))
					end
				end
				ctx.breathe()
			end
		end
		local shared = {}
		for i, d in ipairs(rsList) do
			if i > MAX_DATA_SCAN then break end
			local isValue, v = valueOf(d)
			local name = tostring(prop(d, "Name"))
			if isValue and name:lower():find("pity", 1, true) then add(shared, ctx.path(d) .. " = " .. ctx.short(v, 80)) end
			ctx.breathe()
		end
		return rows, results, texts, shared
	end

	PARTS["rolls"] = function(ctx)
		local files = readFiles(ctx)
		local sites = callSites(ctx, files)

		ctx.section("ROLLS: REMOTES AND ARGUMENT FORMS (keyword guess)", function(put)
			local shown = {}
			for _, r in ipairs(ctx.remotes or {}) do
				local path = ctx.path(r)
				if rollWord(path) then
					shown[#shown + 1] = tostring(prop(r, "ClassName")) .. "  " .. path .. "  " .. ctx.attrs(r)
					if #shown >= MAX_REMOTES then break end
				end
				ctx.breathe()
			end
			table.sort(shown)
			put("-- remotes with a roll/spin/gacha word in their path (" .. #shown .. ")")
			for _, s in ipairs(shown) do put("  " .. s) end
			if #files == 0 then
				put("no decompiled sources: argument forms and reply fields could not be read")
			else
				put("-- client call sites and listeners (arguments exactly as decompiled)")
				for _, s in ipairs(sites) do
					put(s.f.path .. ":" .. s.line .. "  [" .. (s.listen and "listen" or "send") .. ", matched by " .. s.why .. "]  " .. ctx.short(s.text, 180))
					if s.alias then put("      " .. s.recv .. " = " .. ctx.short(s.alias, 140)) end
				end
			end
			if #shown > 0 then ctx.finding(#shown .. " remotes look roll/spin/gacha by name (guess), e.g. " .. shown[1]:match("^%S+%s+(.-)  ")) end
		end)

		ctx.section("ROLLS: RESULT FIELDS READ FROM REPLIES AND EVENTS", function(put)
			if #files == 0 then put("no decompiled sources") return end
			local count, first = 0, nil
			for _, s in ipairs(sites) do
				if s.vars and #s.vars > 0 then
					count = count + 1
					local fields = s.fields or {}
					put(s.f.path .. ":" .. s.line .. "  " .. (s.listen and "event args " or "reply -> ") .. table.concat(s.vars, ", "))
					put("      " .. (#fields > 0 and ("reads: " .. table.concat(fields, ", ")) or "no field reads seen nearby"))
					if #fields > 0 and not first then first = s.f.path .. ":" .. s.line .. " reads " .. table.concat(fields, ", ", 1, math.min(4, #fields)) end
				end
			end
			if count > 0 and first then ctx.finding("Roll reply fields (name-matched site): " .. ctx.short(first, 200)) end
		end)

		ctx.section("ROLLS: RARITY / ODDS LINES IN CLIENT SOURCES", function(put)
			if #files == 0 then put("no decompiled sources") return end
			local clusters = oddsTables(ctx, files)
			local total, shownClusters = 0, 0
			for _, c in ipairs(clusters) do
				if shownClusters >= MAX_CLUSTERS or total >= MAX_TABLE_LINES then
					put("(" .. (#clusters - shownClusters) .. " more blocks not shown)")
					break
				end
				shownClusters = shownClusters + 1
				local from, to = math.max(1, c.first - 2), math.min(#c.f.lines, c.last + 1)
				put("")
				put(c.f.path .. ":" .. from .. "-" .. to)
				for j = from, to do
					if j - from >= MAX_CLUSTER_LINES or total >= MAX_TABLE_LINES then
						put("    (" .. (to - j + 1) .. " more lines, see source)")
						break
					end
					local line = c.f.lines[j]:gsub("\t", "  ")
					put(("    %d  %s"):format(j, ctx.short(line, 150)))
					total = total + 1
				end
				ctx.breathe()
			end
			if #clusters > 0 then
				local c = clusters[1]
				ctx.finding(#clusters .. " rarity/odds-like blocks in client code, top: " .. c.f.path .. ":" .. c.first)
			end
		end)

		local RS = service("ReplicatedStorage")
		local rsList = descendantsOf(ctx, RS)

		ctx.section("ROLLS: RARITY / CHANCE DATA IN REPLICATEDSTORAGE", function(put)
			local order = replicatedData(ctx, rsList)
			for i, g in ipairs(order) do
				if i > MAX_DATA_GROUPS then put("(" .. (#order - MAX_DATA_GROUPS) .. " more containers)") break end
				put(g.key .. "  (" .. g.total .. " entries)")
				for _, e in ipairs(g.items) do
					put("    " .. tostring(prop(e.item, "Name")) .. ": " .. table.concat(e.facts, ", "))
				end
				if g.total > #g.items then put("    (" .. (g.total - #g.items) .. " more)") end
			end
			local mods = 0
			for _, d in ipairs(rsList) do
				if mods >= 40 then break end
				if isA(d, "ModuleScript") then
					local path = ctx.path(d)
					if rollWord(path) or path:lower():find("rarit", 1, true) then
						mods = mods + 1
						put("module (name match, not required): " .. path)
					end
				end
				ctx.breathe()
			end
			if #order > 0 then ctx.finding(#order .. " ReplicatedStorage containers with rarity/chance data, e.g. " .. order[1].key) end
		end)

		ctx.section("ROLLS: PITY AND SPIN COUNTERS", function(put)
			local players = service("Players")
			local lp = players and prop(players, "LocalPlayer")
			local rows, results, texts, shared = counters(ctx, lp, rsList)
			put("-- on my player (keyword guess)")
			for _, s in ipairs(rows) do put("  " .. s) end
			put("-- possible current roll result on my player (keyword guess)")
			for _, s in ipairs(results) do put("  " .. s) end
			put("-- screen text mentioning rolls/pity/chance (hidden gui included)")
			for _, s in ipairs(texts) do put("  " .. s) end
			put("-- ReplicatedStorage values named pity (possibly thresholds)")
			for _, s in ipairs(shared) do put("  " .. s) end
			put("-- client source lines mentioning pity")
			local n = 0
			for _, f in ipairs(files) do
				if f.low:find("pity", 1, true) then
					local here = 0
					for i, line in ipairs(f.lines) do
						if here >= 10 or n >= MAX_PITY_LINES then break end
						if line:lower():find("pity", 1, true) then
							here, n = here + 1, n + 1
							put("  " .. f.path .. ":" .. i .. "  " .. ctx.short(trim(line), 160))
						end
					end
				end
				ctx.breathe()
			end
			if #rows > 0 then ctx.finding("Roll/pity counters on my player (guess by name): " .. ctx.short(table.concat(rows, "; "), 300)) end
		end)
	end
end

do
	-- code redeem: UI, remote, argument form, result messages, code strings. Reads only.
	local SKIP_PATH = {"Packages", "CmdrClient", "Cmdr", "PlayerModule", "node_modules", "Roact", "React", "CoreGui", "CorePackages"}
	local NOT_CODE = {key = true, error = true, status = true, country = true, region = true, language = true, locale = true,
		exit = true, char = true, ascii = true, source = true, byte = true, dial = true, color = true, colour = true}
	local CODE_WORD = {code = true, codes = true, coupon = true, coupons = true, voucher = true, vouchers = true, promo = true,
		promos = true, promocode = true, promocodes = true, giftcode = true, giftcodes = true, creatorcode = true, starcode = true}
	local MSG = {"invalid", "expired", "already", "redeemed", "success", "claimed", "not found", "doesn't exist", "does not exist",
		"wrong", "incorrect", "too fast", "wait", "cooldown", "join", "like the game", "used", "valid", "limit"}

	local cache = {}
	-- does an identifier or phrase talk about redeem codes? splits camelCase so KeyCode / Decode do not count
	local function isCodey(text)
		if type(text) ~= "string" or text == "" then return false end
		local c = cache[text]
		if c ~= nil then return c end
		local hit = false
		local low = text:lower()
		if low:find("redeem", 1, true) then
			hit = true
		elseif low:find("code", 1, true) or low:find("promo", 1, true) or low:find("coupon", 1, true) or low:find("voucher", 1, true) then
			local spaced = text:gsub("(%l)(%u)", "%1 %2"):gsub("(%u)(%u%l)", "%1 %2"):lower()
			local prev = ""
			for w in spaced:gmatch("%a+") do
				if (CODE_WORD[w] and not ((w == "code" or w == "codes") and NOT_CODE[prev]))
					or w:find("^codes?frame") or w:find("^codes?gui") or w:find("^codes?menu") then
					hit = true
					break
				end
				prev = w
			end
		end
		if #text < 80 then cache[text] = hit end
		return hit
	end

	local function get(inst, key)
		local ok, v = pcall(function() return inst[key] end)
		if ok then return v end
		return nil
	end
	local function isA(inst, class)
		local ok, v = pcall(function() return inst:IsA(class) end)
		return ok and v == true
	end
	local function trim(s) return (s:match("^%s*(.-)%s*$")) end
	local function thirdParty(p)
		for _, s in ipairs(SKIP_PATH) do
			if p:find(s, 1, true) then return true end
		end
		return false
	end

	local function newSet(cap)
		local s = {list = {}, seen = {}, cut = 0, cap = cap}
		function s.add(key, value)
			if s.seen[key] then return false end
			s.seen[key] = true
			if #s.list >= s.cap then s.cut += 1 return false end
			s.list[#s.list + 1] = value or key
			return true
		end
		return s
	end

	-- a token after the word "code" that looks like a code: keyword guess only
	local function guessCodes(text, where, out)
		if type(text) ~= "string" or #text > 400 then return end
		local plain = text:gsub("<[^>]->", "")
		local pos = 1
		while true do
			local s, e = plain:lower():find("code", pos, true)
			if not s then break end
			pos = e + 1
			local tok = plain:sub(e + 1):match("^[sS]?%s*[:=%-]?%s*[\"'%[%(]?([%w_!]+)")
			if tok and #tok >= 3 and #tok <= 30 then
				local _, caps = tok:gsub("[%u%d!]", "")
				local word = tok:lower()
				if caps >= 2 and word ~= "here" and word ~= "redeem" and word ~= "enter" then
					out.add(tok, tok .. "   <- " .. where)
				end
			end
		end
	end

	-- entries of the table constructor that opens at src[open]
	local function tableEntries(src, open)
		local entries, depth, i, from = {}, 0, open + 1, open + 1
		local limit = math.min(#src, open + 20000)
		local function push(to)
			local e = trim((src:sub(from, to):gsub("%-%-[^\n]*", "")))
			if e ~= "" then entries[#entries + 1] = e end
		end
		while i <= limit and #entries < 200 do
			local k = src:find("[%(%)%[%]{}\"',;%-]", i)
			if not k or k > limit then break end
			local c = src:sub(k, k)
			if c == '"' or c == "'" then
				local j = k + 1
				while true do
					local q = src:find("[\\\n" .. c .. "]", j)
					if not q then j = limit break end
					if src:sub(q, q) ~= "\\" then j = q break end
					j = q + 2
				end
				i = j + 1
			elseif c == "-" then
				if src:sub(k + 1, k + 1) == "-" then i = (src:find("\n", k, true) or limit) + 1 else i = k + 1 end
			elseif c == "(" or c == "[" or c == "{" then
				depth += 1
				i = k + 1
			elseif c == ")" or c == "]" or c == "}" then
				if depth == 0 then push(k - 1) return entries end
				depth -= 1
				i = k + 1
			else
				if depth == 0 then push(k - 1) from = k + 1 end
				i = k + 1
			end
		end
		return entries
	end

	local function splitLines(src, breathe)
		local lines, starts, pos, n = {}, {}, 1, 0
		while pos <= #src + 1 do
			local nl = src:find("\n", pos, true) or (#src + 1)
			n += 1
			starts[n] = pos
			lines[n] = src:sub(pos, nl - 1)
			pos = nl + 1
			if n % 500 == 0 then breathe() end
		end
		return lines, starts
	end

	PARTS["codes"] = function(ctx)
		local path, short, breathe = ctx.path, ctx.short, ctx.breathe
		local guesses = newSet(60)
		local hits, data, remotes, attrLines = {}, newSet(40), newSet(30), newSet(40)

		-- pass 1: instances
		for _, d in ipairs(ctx.instances or {}) do
			breathe()
			local name = tostring(get(d, "Name") or "")
			local class = tostring(get(d, "ClassName") or "")
			local isText = class == "TextLabel" or class == "TextButton" or class == "TextBox"
			local text = isText and get(d, "Text") or nil
			local holder = class == "TextBox" and get(d, "PlaceholderText") or nil
			local named = isCodey(name)
			local gui = isText or isA(d, "GuiObject") or isA(d, "LayerCollector")
			if isText then
				local p = path(d)
				guessCodes(text, p, guesses)
				guessCodes(holder, p .. " (placeholder)", guesses)
			end
			if ctx.isRemote(d) then
				local parent = get(d, "Parent")
				if named or (parent and isCodey(tostring(get(parent, "Name")))) then
					local p = path(d)
					remotes.add(p, class .. "  " .. p)
				end
			elseif gui then
				if named or isCodey(text) or isCodey(holder) then
					local p = path(d)
					if not thirdParty(p) and #hits < 400 then hits[#hits + 1] = {inst = d, path = p, class = class} end
				end
			elseif named and not isA(d, "LuaSourceContainer") then
				local p = path(d)
				if not thirdParty(p) then data.add(p, {inst = d, path = p, class = class}) end
			end
			local ok, a = pcall(function() return d:GetAttributes() end)
			if ok and type(a) == "table" then
				for k, v in pairs(a) do
					if isCodey(tostring(k)) then
						local p = path(d)
						attrLines.add(p .. "@" .. tostring(k), p .. "  @" .. tostring(k) .. " = " .. short(v, 120))
					end
				end
			end
		end

		-- pass 2: group GUI hits into containers. StarterGui copies are dropped when PlayerGui has the same one.
		local containers, loose, live = {}, newSet(30), {}
		local function guiKey(p) return (p:gsub("^Players%.[^%.]+%.PlayerGui%.", ""):gsub("^StarterGui%.", "")) end
		table.sort(hits, function(a, b)
			local x, y = a.path:find("PlayerGui", 1, true) ~= nil, b.path:find("PlayerGui", 1, true) ~= nil
			if x ~= y then return x end
			return a.path < b.path
		end)
		for _, h in ipairs(hits) do
			breathe()
			local top, cur = nil, h.inst
			for _ = 1, 12 do
				if not cur or not (isA(cur, "GuiObject") or isA(cur, "LayerCollector")) then break end
				if isCodey(tostring(get(cur, "Name"))) and not isA(cur, "TextButton") and not isA(cur, "ImageButton")
					and not isA(cur, "TextLabel") and not isA(cur, "TextBox") then top = cur end
				cur = get(cur, "Parent")
			end
			if not top and h.class == "TextBox" then top = get(h.inst, "Parent") end
			if top then
				local key = guiKey(path(top))
				if not live[key] and #containers < 12 then
					live[key] = true
					containers[#containers + 1] = {inst = top, key = key}
				end
			else
				local t = get(h.inst, "Text")
				loose.add(guiKey(h.path), h.class .. "  " .. h.path .. (type(t) == "string" and t ~= "" and ('  "' .. short(t, 120) .. '"') or ""))
			end
		end

		local boxes, submits = {}, {}
		local function describe(d)
			local class = tostring(get(d, "ClassName"))
			local out = class .. "  " .. path(d)
			local t = get(d, "Text")
			if type(t) == "string" and t ~= "" then out ..= '  text="' .. short(t, 140) .. '"' end
			if class == "TextBox" then out ..= '  placeholder="' .. short(get(d, "PlaceholderText") or "", 80) .. '"' end
			if get(d, "Visible") == false or get(d, "Enabled") == false then out ..= "  (hidden)" end
			local a = ctx.attrs(d)
			if a ~= "" then out ..= "  {" .. short(a, 160) .. "}" end
			return out
		end

		ctx.section("CODE REDEEM: UI", function(put)
			for _, c in ipairs(containers) do
				put("window " .. path(c.inst))
				local ok, list = pcall(function() return c.inst:GetDescendants() end)
				local n = 0
				for _, d in ipairs(ok and list or {}) do
					breathe()
					local class = tostring(get(d, "ClassName"))
					if class == "TextBox" or class == "TextButton" or class == "ImageButton" or class == "TextLabel" then
						if class == "TextBox" then boxes[#boxes + 1] = path(d) end
						if class == "TextButton" or class == "ImageButton" then submits[#submits + 1] = path(d) end
						n += 1
						if n <= 40 then put("    " .. describe(d)) end
						local t = get(d, "Text")
						guessCodes(t, path(d), guesses)
					end
				end
				if n > 40 then put("    (" .. (n - 40) .. " more GUI objects)") end
			end
			if #loose.list > 0 then
				put("other code-worded GUI (openers, signs, labels):")
				for _, l in ipairs(loose.list) do put("    " .. l) end
				if loose.cut > 0 then put("    (" .. loose.cut .. " more)") end
			end
		end)
		if #boxes > 0 then ctx.finding("Code UI text box: " .. boxes[1] .. (#boxes > 1 and (" (+" .. (#boxes - 1) .. " more)") or "")) end

		-- pass 3: client sources
		local sites, messages, tables = newSet(14), newSet(80), newSet(12)
		local codeStrings = newSet(120)
		local sources = ctx.sources or {}
		local codeFiles = 0
		for _, src in ipairs(sources) do
			breathe()
			local s, p = src.source, tostring(src.path)
			if type(s) == "string" and not thirdParty(p) then
				local low = s:lower()
				local named = isCodey(tostring(src.name))
				if named or low:find("redeem", 1, true) or low:find("promo", 1, true) or low:find("coupon", 1, true)
					or low:find("voucher", 1, true) or s:find("Codes", 1, true) or s:find("codes", 1, true) then
					local lines, starts = splitLines(s, breathe)
					local near, anyNear = {}, false
					for i, line in ipairs(lines) do
						if line:find("[CcPpRrVv]") then
							for word in line:gmatch("[%a_][%w_]*") do
								if isCodey(word) then
									anyNear = true
									for j = math.max(1, i - 15), math.min(#lines, i + 15) do near[j] = true end
									break
								end
							end
						end
						if i % 300 == 0 then breathe() end
					end
					if anyNear or named then
						codeFiles += 1
						local shownTo = 0
						for i, line in ipairs(lines) do
							if i % 300 == 0 then breathe() end
							local relevant = named or near[i]
							-- call sites, with the lines that build the argument and handle the reply
							local remoteCall = line:find("FireServer", 1, true) or line:find("InvokeServer", 1, true)
							local literalCall = false
							for lit in line:gmatch("[\"']([%w_/%. %-:]+)[\"']") do
								if isCodey(lit) and #lit < 50 and line:find("%(")
									and not line:find("WaitForChild") and not line:find("FindFirstChild") and not line:find("GetService") then
									literalCall = true
								end
							end
							if i > shownTo and relevant and (remoteCall or literalCall) then
								local from, to = math.max(1, i - 8), math.min(#lines, i + 8)
								local block = {p .. ":" .. i}
								for j = from, to do
									local t = trim(lines[j])
									if t ~= "" then block[#block + 1] = ("   %s%d  %s"):format(j == i and ">" or " ", j, short(t, 170)) end
								end
								sites.add(p .. ":" .. i, {where = p .. ":" .. i, line = short(trim(line), 140), block = block})
								shownTo = to
							end
							if relevant then
								for q, lit in line:gmatch("([\"'])(.-)%1") do
									if #lit >= 4 and #lit <= 200 and lit:find(" ") then
										local l = lit:lower()
										for _, w in ipairs(MSG) do
											if l:find(w, 1, true) then
												messages.add(lit, '"' .. lit .. '"   ' .. p .. ":" .. i)
												break
											end
										end
									end
									guessCodes(lit, p .. ":" .. i, guesses)
								end
								local cmp = line:match("[=~]=%s*[\"']([%w_!]+)[\"']")
								if cmp and #cmp >= 3 and (named or line:lower():find("code", 1, true)) then
									codeStrings.add(cmp, cmp .. "   compared at " .. p .. ":" .. i)
								end
							end
							-- table constructors: Codes = { ... }, or any top table of a module named like codes
							local id = line:match("([%a_][%w_]*)[\"'%]]*%s*=%s*{") or line:match("([%a_][%w_]*)%s*:%s*[%w_{}%[%]]+%s*=%s*{")
							local top = named and (line:find("^return%s*{") or line:find("^local%s+[%w_]+%s*=%s*{"))
							if (id and isCodey(id)) or top then
								local open = s:find("{", starts[i], true)
								local entries = open and tableEntries(s, open) or {}
								if #entries > 0 then
									local block = {p .. ":" .. i .. "  " .. short(trim(line), 100)}
									for n, e in ipairs(entries) do
										if n > 60 then block[#block + 1] = "    (" .. (#entries - 60) .. " more entries)" break end
										block[#block + 1] = "    " .. short(e:gsub("%s+", " "), 170)
										local key = e:match('^%[%s*"([^"]+)"%s*%]%s*=') or e:match('^"([^"]+)"$')
											or e:match('[Cc]ode%s*=%s*"([^"]+)"') or e:match("^([%a_][%w_]*)%s*=%s*{")
										if key then codeStrings.add(key, key .. "   table at " .. p .. ":" .. i) end
										breathe()
									end
									tables.add(p .. ":" .. i, block)
								end
							end
						end
					end
				end
			end
		end

		ctx.section("CODE REDEEM: REMOTE AND ARGUMENT", function(put)
			if #remotes.list == 0 then put("no remote has a code/redeem name (it may go through a shared remote, see call sites)") end
			for _, r in ipairs(remotes.list) do put(r) end
			if #sources == 0 then put("no decompiled sources: call sites and argument form unknown") return end
			put("client call sites near code words (> = the call; lines around show how the argument is built and the reply handled):")
			if #sites.list == 0 then put("    none found in " .. codeFiles .. " code-related script(s)") end
			for _, c in ipairs(sites.list) do
				for _, l in ipairs(c.block) do put(l) end
			end
			if sites.cut > 0 then put("(" .. sites.cut .. " more call sites)") end
		end)
		if #remotes.list > 0 then ctx.finding("Code/redeem remote by name: " .. remotes.list[1] .. (#remotes.list > 1 and (" (+" .. (#remotes.list - 1) .. " more)") or "")) end
		if sites.list[1] then ctx.finding("Code call (keyword match): " .. sites.list[1].where .. "  " .. sites.list[1].line) end

		ctx.section("CODE REDEEM: RESULT MESSAGES", function(put)
			if #sources == 0 then put("no decompiled sources; see the UI section for on-screen text") return end
			for _, m in ipairs(messages.list) do put(m) end
			if messages.cut > 0 then put("(" .. messages.cut .. " more)") end
		end)

		ctx.section("CODE REDEEM: CODE STRINGS AND TABLES", function(put)
			if #data.list > 0 then put("replicated instances with code/redeem names:") end
			for _, d in ipairs(data.list) do
				breathe()
				local a = ctx.attrs(d.inst)
				local v = get(d.inst, "Value")
				put("  " .. d.class .. "  " .. d.path .. (v ~= nil and (" = " .. short(v, 120)) or "") .. (a ~= "" and ("  {" .. short(a, 200) .. "}") or ""))
				local ok, kids = pcall(function() return d.inst:GetChildren() end)
				for i, k in ipairs(ok and kids or {}) do
					if i > 40 then put("      (" .. (#kids - 40) .. " more)") break end
					local kv, ka = get(k, "Value"), ctx.attrs(k)
					put("      " .. tostring(get(k, "Name")) .. (kv ~= nil and (" = " .. short(kv, 120)) or "") .. (ka ~= "" and ("  {" .. short(ka, 200) .. "}") or ""))
					breathe()
				end
			end
			if #attrLines.list > 0 then
				put("code-worded attributes:")
				for _, l in ipairs(attrLines.list) do put("  " .. l) end
			end
			if #tables.list > 0 then put("tables in client sources:") end
			for _, block in ipairs(tables.list) do
				for _, l in ipairs(block) do put("  " .. l) end
			end
			if #codeStrings.list > 0 then
				put("strings from those tables / comparisons (not proven redeemable):")
				for _, c in ipairs(codeStrings.list) do put("  " .. c) end
			end
			if #guesses.list > 0 then
				put("GUESS: words following 'code' in on-screen or script text:")
				for _, g in ipairs(guesses.list) do put("  " .. g) end
			end
		end)
		local found = {}
		for _, list in ipairs({codeStrings.list, guesses.list}) do
			for _, c in ipairs(list) do
				local tok = c:match("^(%S+)")
				if #found < 8 and tok and not table.find(found, tok) then found[#found + 1] = tok end
			end
		end
		if #found > 0 then ctx.finding("Possible codes (guess, verify): " .. table.concat(found, ", ")) end
	end
end

do
	-- quests, missions, daily and playtime rewards. Read only: names, properties, attributes and decompiled text.
	-- every match is by keyword, so everything reported here is a candidate to verify.
	local STRONG = {"quest", "mission", "bounty", "bounties", "daily", "playtime", "timeplayed", "claim", "streak", "milestone",
		"achievement", "loginbonus", "objective", "reward"}
	local WEAK = {"timegift", "freegift", "giftbox", "dailygift", "freespin", "spinwheel", "weekly", "redeem"}
	local DECOYS = {"request", "question", "permission", "transmission", "emission", "submission", "commission", "admission",
		"intermission", "disclaim"}
	local LIBS = {"Packages", "CmdrClient", "Cmdr", "PlayerModule", "node_modules", "React", "Roact", "_Index", "CorePackages"}
	local FIELDS = {"Progress", "Goal", "Target", "Required", "Amount", "Claimed", "Completed", "Complete", "LastClaim", "NextClaim",
		"LastClaimed", "ClaimedAt", "ResetAt", "ResetTime", "NextReset", "ExpiresAt", "Streak", "Day", "TimePlayed", "Playtime",
		"PlayTime", "QuestId", "QuestID", "ActiveQuest", "CurrentQuest", "Quests", "Missions", "DailyRewards", "Claimable"}
	local CALL_VERBS = {"claim", "accept", "start", "complete", "turnin", "redeem", "collect", "abandon", "cancel", "reroll", "skip",
		"get", "fetch", "request", "take", "submit", "finish", "spin"}

	local cache, cacheSize = {}, 0
	local function match(text)
		if type(text) ~= "string" or text == "" then return nil end
		local hit = cache[text]
		if hit ~= nil then return hit or nil end
		local s = text:lower():gsub("[^%a]", "")
		for _, d in ipairs(DECOYS) do s = s:gsub(d, "|") end
		local found = false
		for _, list in ipairs({STRONG, WEAK}) do
			for _, w in ipairs(list) do
				if not found and s:find(w, 1, true) then found = w end
			end
		end
		if not found then
			-- "task" only as its own word, never inside other words
			local spaced = " " .. text:gsub("(%l)(%u)", "%1 %2"):lower():gsub("[^%a]+", " ") .. " "
			if (spaced:find(" task ", 1, true) or spaced:find(" tasks ", 1, true)) and not text:find("task.", 1, true) then found = "task" end
		end
		if cacheSize < 40000 and #text < 200 then cache[text] = found cacheSize = cacheSize + 1 end
		return found or nil
	end

	local function prop(i, k)
		local ok, v = pcall(function() return i[k] end)
		if ok then return v end
		return nil
	end
	local function isA(i, class)
		local ok, v = pcall(function() return i:IsA(class) end)
		return ok and v or false
	end
	local function kids(i)
		local ok, v = pcall(function() return i:GetChildren() end)
		return ok and type(v) == "table" and v or {}
	end
	local function attrTable(i)
		local ok, v = pcall(function() return i:GetAttributes() end)
		return ok and type(v) == "table" and v or {}
	end
	local function service(name)
		local ok, v = pcall(function() return game:GetService(name) end)
		return ok and v or nil
	end
	local function chain(i)
		local out = {}
		local cur = i
		while cur and #out < 40 do
			out[#out + 1] = cur
			cur = prop(cur, "Parent")
		end
		return out
	end
	local function norm(p) return (p:gsub("%d+", "#")) end
	local function sorted(map)
		local out = {}
		for k in pairs(map) do out[#out + 1] = k end
		table.sort(out, function(a, b) return tostring(a) < tostring(b) end)
		return out
	end

	local function position(i)
		for _ = 1, 4 do
			if not i then return nil end
			local p = prop(i, "Position")
			if not prop(i, "Position") and isA(i, "Model") then
				local ok, cf = pcall(function() return i:GetPivot() end)
				p = ok and cf and prop(cf, "Position") or nil
			end
			if p and type(prop(p, "X")) == "number" then return p end
			i = prop(i, "Parent")
		end
		return nil
	end
	local function where(i, me)
		local p = position(i)
		if not p then return "" end
		local s = ("  pos=(%.0f, %.0f, %.0f)"):format(p.X, p.Y, p.Z)
		if me then
			local dx, dy, dz = p.X - me.X, p.Y - me.Y, p.Z - me.Z
			s = s .. (" d=%.0f"):format(math.sqrt(dx * dx + dy * dy + dz * dz))
		end
		return s
	end

	PARTS["quests"] = function(ctx)
		local players = service("Players")
		local lp = players and prop(players, "LocalPlayer")
		local char = lp and prop(lp, "Character")
		local me
		if char then
			for _, c in ipairs(kids(char)) do
				if prop(c, "Name") == "HumanoidRootPart" then me = prop(c, "Position") end
			end
		end
		local function suffix(i)
			local a = ctx.attrs(i)
			return a ~= "" and ("  {" .. ctx.short(a, 300) .. "}") or ""
		end

		-- ===== one pass over all instances =====
		local prompts, boards, named, attrHits, buttons = {}, {}, {}, {}, {}
		for _, i in ipairs(ctx.instances) do
			local class = prop(i, "ClassName")
			local name = prop(i, "Name")
			if class == "ProximityPrompt" or class == "ClickDetector" then prompts[#prompts + 1] = i end
			if class == "BillboardGui" then boards[#boards + 1] = i end
			if class == "TextButton" or class == "ImageButton" then buttons[#buttons + 1] = i end
			if match(name) then named[#named + 1] = i end
			for k in pairs(attrTable(i)) do
				if match(tostring(k)) then attrHits[#attrHits + 1] = i break end
			end
			ctx.breathe()
		end
		local isNamed = {}
		for _, i in ipairs(named) do isNamed[i] = true end

		-- "area" of an instance, and whether a higher ancestor already matched
		local function locate(i)
			local list = chain(i)
			local area, covered = "other", false
			for n, a in ipairs(list) do
				local class = prop(a, "ClassName")
				if n > 1 and isNamed[a] and class ~= "Player" and prop(prop(a, "Parent"), "ClassName") ~= "DataModel" then covered = true end
				if class == "PlayerGui" then area = (lp and prop(a, "Parent") == lp) and "gui" or "othergui"
				elseif class == "StarterGui" then area = "startergui"
				elseif class == "PlayerScripts" or class == "StarterPlayer" then area = "scripts" break
				elseif a == lp then if area == "other" then area = "player" end
				elseif class == "Workspace" then area = "world"
				elseif class == "ReplicatedStorage" or class == "ReplicatedFirst" then area = "storage"
				end
			end
			return area, covered
		end

		local roots = {player = {}, storage = {}, gui = {}, startergui = {}, world = {}}
		for _, i in ipairs(named) do
			local area, covered = locate(i)
			if not covered and roots[area] and i ~= lp and not isA(i, "LuaSourceContainer") and not ctx.isRemote(i) then
				table.insert(roots[area], i)
			end
			ctx.breathe()
		end

		-- ===== givers =====
		ctx.section("QUEST / REWARD GIVERS (keyword guess)", function(put)
			local groups, order = {}, {}
			local function add(kind, i, detail)
				local key = kind .. "  " .. norm(ctx.path(i)) .. detail
				local g = groups[key]
				if not g then
					g = {n = 0, first = i, kind = kind, detail = detail}
					groups[key] = g
					order[#order + 1] = key
				end
				g.n = g.n + 1
			end
			local maybe = 0
			for _, p in ipairs(prompts) do
				local action, object = tostring(prop(p, "ActionText") or ""), tostring(prop(p, "ObjectText") or "")
				local hit = match(action) or match(object) or match(prop(p, "Name"))
				local parent = prop(p, "Parent")
				for n, a in ipairs(chain(p)) do
					if n > 1 and n <= 5 and not hit and prop(a, "ClassName") ~= "Workspace" then
						hit = match(prop(a, "Name"))
						for k in pairs(attrTable(a)) do hit = hit or match(tostring(k)) end
					end
				end
				local detail = "  [" .. tostring(prop(p, "ClassName")) .. "]"
				if prop(p, "ClassName") == "ProximityPrompt" then
					detail = detail .. " action='" .. ctx.short(action, 40) .. "' object='" .. ctx.short(object, 40) .. "' hold="
						.. tostring(prop(p, "HoldDuration")) .. " range=" .. tostring(prop(p, "MaxActivationDistance"))
				end
				if hit then
					add("prompt", p, detail .. (parent and suffix(parent) or ""))
				elseif maybe < 25 and (action:lower():find("talk", 1, true) or action:lower():find("speak", 1, true)) then
					maybe = maybe + 1
					add("talk prompt (no quest keyword)", p, detail)
				end
				ctx.breathe()
			end
			for _, b in ipairs(boards) do
				if locate(b) == "world" or locate(b) == "storage" then
					local texts, hit = {}, match(prop(b, "Name"))
					for _, c in ipairs(kids(b)) do
						local t = prop(c, "Text")
						if type(t) == "string" and t ~= "" then
							texts[#texts + 1] = ctx.short(t, 40)
							if match(t) or t == "!" or t == "?" then hit = true end
						end
					end
					if hit then add("overhead label", b, "  '" .. table.concat(texts, "' '") .. "'") end
				end
				ctx.breathe()
			end
			for _, i in ipairs(roots.world) do
				add("named object", i, "  [" .. tostring(prop(i, "ClassName")) .. "]" .. suffix(i))
				ctx.breathe()
			end
			for _, i in ipairs(attrHits) do
				if locate(i) == "world" and not isNamed[i] then add("attribute carrier", i, suffix(i)) end
				ctx.breathe()
			end
			for n = 1, math.min(#order, 80) do
				local g = groups[order[n]]
				put(g.kind .. "  " .. ctx.path(g.first) .. g.detail .. where(g.first, me) .. (g.n > 1 and ("   x" .. g.n) or ""))
			end
			if #order > 80 then put((#order - 80) .. " more not listed") end
			if #order > 0 then
				local g = groups[order[1]]
				ctx.finding(#order .. " candidate quest/reward givers or objects, e.g. " .. ctx.short(ctx.path(g.first), 150))
			end
		end)

		-- ===== data and progress =====
		ctx.section("QUEST DATA AND PROGRESS FIELDS", function(put)
			local total, found = 0, {}
			local function dump(root)
				local lines, cut = 0, 0
				local shapes = {}
				local function walk(i, depth)
					if total >= 700 then return end
					if lines >= 70 then cut = cut + 1 return end
					lines, total = lines + 1, total + 1
					local v = ""
					if isA(i, "ValueBase") then v = " = " .. ctx.short(prop(i, "Value"), 80) end
					local label = depth == 0 and ctx.path(i) or (("  "):rep(depth) .. tostring(prop(i, "Name")))
					put(label .. " [" .. tostring(prop(i, "ClassName")) .. "]" .. v .. suffix(i))
					if depth >= 4 then return end
					local list = kids(i)
					local shown = 0
					for _, c in ipairs(list) do
						if shown >= 25 then put(("  "):rep(depth + 1) .. "... " .. (#list - shown) .. " more children") break end
						-- definitions often repeat: three of each shape is enough
						local shape = depth .. norm(tostring(prop(c, "Name"))) .. tostring(prop(c, "ClassName"))
						shapes[shape] = (shapes[shape] or 0) + 1
						if shapes[shape] <= 3 then walk(c, depth + 1) shown = shown + 1 end
						ctx.breathe()
					end
				end
				walk(root, 0)
				if cut > 0 then put("  (subtree cut)") end
			end
			local dumped = {}
			for _, pair in ipairs({{"on my player", roots.player}, {"in replicated storage (definitions or shared state)", roots.storage}}) do
				if #pair[2] > 0 then
					put("-- " .. pair[1])
					for n = 1, math.min(#pair[2], 30) do
						dump(pair[2][n])
						dumped[pair[2][n]] = true
						found[#found + 1] = ctx.path(pair[2][n])
					end
					if #pair[2] > 30 then put((#pair[2] - 30) .. " more roots not listed") end
				end
			end
			put("-- instances with quest/reward attribute names (outside the trees above)")
			local seen, count = {}, 0
			for _, i in ipairs(attrHits) do
				local area = locate(i)
				local inside = false
				for _, a in ipairs(chain(i)) do if dumped[a] then inside = true end end
				if not inside and area ~= "world" and area ~= "othergui" then
					local keys = {}
					for k in pairs(attrTable(i)) do if match(tostring(k)) then keys[#keys + 1] = tostring(k) end end
					table.sort(keys)
					local key = norm(ctx.path(i)) .. table.concat(keys, ",")
					if not seen[key] and count < 40 then
						seen[key] = true
						count = count + 1
						put(ctx.path(i) .. suffix(i))
						found[#found + 1] = ctx.path(i) .. " (" .. table.concat(keys, ",") .. ")"
					end
				end
				ctx.breathe()
			end
			if #found > 0 then
				ctx.finding("Quest/reward data candidates: " .. ctx.short(table.concat(found, "; ", 1, math.min(#found, 5)), 300))
			end
		end)

		-- ===== gui =====
		ctx.section("QUEST / REWARD GUI (hidden included)", function(put)
			local list = #roots.gui > 0 and roots.gui or roots.startergui
			local progress, printed = {}, {}
			local function describe(d, root)
				local text = prop(d, "Text")
				local button = isA(d, "GuiButton")
				local a = suffix(d)
				if not button and (type(text) ~= "string" or text == "") and a == "" then return nil end
				local rel = ctx.path(d)
				local rp = ctx.path(root)
				if rel:sub(1, #rp) == rp then rel = rel:sub(#rp + 2) end
				local hidden = false
				for _, c in ipairs(chain(d)) do
					if prop(c, "Visible") == false or prop(c, "Enabled") == false then hidden = true end
				end
				if type(text) == "string" and (text:find("%d%s*/%s*%d") or text:find("%d:%d%d")) and #progress < 5 then
					progress[#progress + 1] = "'" .. ctx.short(text, 40) .. "' at " .. ctx.path(d)
				end
				return "  " .. rel .. (button and " [button]" or "") .. (type(text) == "string" and text ~= "" and (" '" .. ctx.short(text, 80) .. "'") or "")
					.. (hidden and " (hidden)" or "") .. a
			end
			for n = 1, math.min(#list, 25) do
				local root = list[n]
				put(ctx.path(root) .. " [" .. tostring(prop(root, "ClassName")) .. "]" .. suffix(root))
				local queue, qi, lines, shapes = {root}, 1, 0, {}
				while qi <= #queue and qi <= 1500 do
					local d = queue[qi]
					qi = qi + 1
					printed[d] = true
					if d ~= root then
						local line = describe(d, root)
						if line then
							local shape = norm(line:gsub("'.-'", "''"))
							shapes[shape] = (shapes[shape] or 0) + 1
							if shapes[shape] <= 3 and lines < 45 then put(line) lines = lines + 1 end
						end
					end
					for _, c in ipairs(kids(d)) do queue[#queue + 1] = c end
					ctx.breathe()
				end
			end
			put("-- claim/quest buttons elsewhere in the GUI")
			local n = 0
			for _, b in ipairs(buttons) do
				local area = locate(b)
				if not printed[b] and n < 30 and (area == "gui" or (#roots.gui == 0 and area == "startergui"))
					and (match(prop(b, "Name")) or match(prop(b, "Text"))) then
					n = n + 1
					put(ctx.path(b) .. " '" .. ctx.short(prop(b, "Text") or "", 60) .. "'" .. suffix(b))
				end
				ctx.breathe()
			end
			if #progress > 0 then ctx.finding("Progress/timer text in quest GUI: " .. table.concat(progress, "; ")) end
		end)

		-- ===== sources =====
		local files = {}
		local function fileOf(src)
			local f = {path = src.path, name = src.name, src = src.source, lines = {}}
			for line in (src.source .. "\n"):gmatch("([^\n]*)\n") do
				f.lines[#f.lines + 1] = line
				if #f.lines % 500 == 0 then ctx.breathe() end
			end
			return f
		end
		local remotes = {}
		for _, r in ipairs(ctx.remotes) do
			if match(ctx.path(r)) and #remotes < 40 then remotes[#remotes + 1] = r end
			ctx.breathe()
		end
		-- quest-named scripts first, so the cap never drops them
		local ordered, rest = {}, {}
		for _, src in ipairs(ctx.sources) do
			local list = match(src.path) and ordered or rest
			list[#list + 1] = src
			ctx.breathe()
		end
		for _, src in ipairs(rest) do ordered[#ordered + 1] = src end
		for _, src in ipairs(ordered) do
			local lib = false
			for _, l in ipairs(LIBS) do if src.path:find(l, 1, true) then lib = true end end
			if not lib and type(src.source) == "string" then
				local low = src.source:lower()
				local relevant = match(src.path) ~= nil
				for _, w in ipairs({"quest", "mission", "bounty", "daily", "playtime", "claim", "streak", "milestone", "achievement", "reward"}) do
					relevant = relevant or low:find(w, 1, true) ~= nil
				end
				if relevant and #files < 250 then files[#files + 1] = fileOf(src) end
			end
			ctx.breathe()
		end
		table.sort(files, function(a, b)
			local x, y = match(a.path) ~= nil, match(b.path) ~= nil
			if x ~= y then return x end
			return a.path < b.path
		end)

		local shownAt = {}
		local function context(put, f, n, before, after)
			put("  " .. f.path .. ":" .. n)
			for i = math.max(1, n - before), math.min(#f.lines, n + after) do
				local line = f.lines[i]:gsub("%s*%-%- upvalues.*$", "")
				if line:find("%S") then put(("    %d%s %s"):format(i, i == n and ">" or " ", ctx.short(line, 160))) end
			end
			for i = n - 2, n + 2 do shownAt[f.path .. ":" .. i] = true end
		end

		local forms = {}
		ctx.section("QUEST / CLAIM REMOTES AND ARGUMENT FORMS (with surrounding code)", function(put)
			if #remotes == 0 then put("no remote with a quest/reward keyword in its path") end
			for _, r in ipairs(remotes) do
				local name = tostring(prop(r, "Name"))
				put(tostring(prop(r, "ClassName")) .. "  " .. ctx.path(r) .. suffix(r))
				local parent = tostring(prop(prop(r, "Parent"), "Name"))
				local generic = not match(name)
				local hits = 0
				for _, f in ipairs(files) do
					-- a generic name such as "Claim"/"Get" also needs its folder or service named in the file
					if hits < 6 and f.src:find(name, 1, true) and (not generic or f.src:find(parent, 1, true)
						or f.src:find(tostring(prop(prop(prop(r, "Parent"), "Parent"), "Name")), 1, true)) then
						for n, line in ipairs(f.lines) do
							local s, e = line:find(name, 1, true)
							if s and hits < 6 and not line:find("^%s*%-%-") and not line:sub(e + 1, e + 1):find("[%w_]")
								and not (s > 1 and line:sub(s - 1, s - 1):find("[%w_]")) and not shownAt[f.path .. ":" .. n] then
								hits = hits + 1
								context(put, f, n, 3, 3)
							end
						end
					end
					ctx.breathe()
				end
				if hits == 0 then put(#ctx.sources == 0 and "  (no decompiled sources: arguments unknown)" or "  (no further client reference found)") end
			end
			if #remotes > 0 then
				local names = {}
				for i = 1, math.min(#remotes, 8) do names[i] = ctx.path(remotes[i]) end
				ctx.finding(#remotes .. " quest/reward remotes: " .. ctx.short(table.concat(names, ", "), 400))
			end

			put("-- other calls that look like quest/reward requests (wrappers, frameworks)")
			local count, seenCall = 0, {}
			for _, f in ipairs(files) do
				local fileHit = match(f.path) ~= nil
				for n, line in ipairs(f.lines) do
					if count < 60 and line:find("(", 1, true) and not line:find("^%s*%-%-") and not line:find("function", 1, true) then
						local wanted = (fileHit or match(line)) and (line:find(":FireServer(", 1, true) or line:find(":InvokeServer(", 1, true)
							or line:find("InvokeServer,", 1, true) or line:find("FireServer,", 1, true))
						if not wanted then
							for recv, method, args in line:gmatch("([%a_][%w_]*)[:%.]([%a_][%w_]*)(%b())") do
								local low = method:lower()
								local verb = false
								for _, v in ipairs(CALL_VERBS) do if low:sub(1, #v) == v then verb = true end end
								if verb and recv ~= "game" and low ~= "getservice" and (match(method) or match(recv)) then
									wanted = true
									if #forms < 6 then forms[#forms + 1] = recv .. ":" .. method .. ctx.short(args, 60) .. " @ " .. f.path .. ":" .. n end
								end
							end
						end
						local key = wanted and norm(line:match("^%s*(.-)%s*$"))
						if wanted and not shownAt[f.path .. ":" .. n] and not seenCall[key] then
							seenCall[key] = true
							count = count + 1
							context(put, f, n, 3, 0)
						end
					end
					if n % 300 == 0 then ctx.breathe() end
				end
			end
			if #forms > 0 then ctx.finding("Quest/reward call forms (guess by name): " .. table.concat(forms, "; ")) end

			put("-- server -> client listeners in quest/reward scripts (payload parameter names)")
			local l = 0
			for _, f in ipairs(files) do
				for n, line in ipairs(f.lines) do
					if l < 25 and (line:find("OnClientEvent", 1, true) or line:find("OnClientInvoke", 1, true))
						and (match(f.path) or match(line)) then
						l = l + 1
						context(put, f, n, 0, 3)
					end
				end
				ctx.breathe()
			end
		end)

		ctx.section("QUEST DEFINITIONS AND FIELD USE (from client scripts)", function(put)
			if #ctx.sources == 0 then put("no decompiled sources") return end
			local mods = 0
			for _, f in ipairs(files) do
				if mods < 12 and match(f.path) then
					local out = {}
					for n, line in ipairs(f.lines) do
						-- table entries and data assignments, not code
						local rhs = line:match("^%s*[%[\"'%w_%]%.]+%s*=%s*(.+)$") or line:match("^%s*local%s+[%w_]+%s*=%s*(.+)$")
						if #out < 45 and rhs and (rhs:find("^{") or rhs:find("^%-?%d") or rhs:find("^[\"']")) then
							out[#out + 1] = ("    %d  %s"):format(n, ctx.short(line:match("^%s*(.-)%s*$"), 140))
						end
						if n % 300 == 0 then ctx.breathe() end
					end
					if #out >= 3 then
						mods = mods + 1
						put(f.path .. "  (" .. #f.lines .. " lines)")
						for _, o in ipairs(out) do put(o) end
					end
				end
			end
			put("-- field names used in code")
			local wanted, uses = {}, {}
			for _, name in ipairs(FIELDS) do wanted[name] = true end
			for _, f in ipairs(files) do
				for n, line in ipairs(f.lines) do
					local function use(name)
						if not wanted[name] then return end
						local u = uses[name]
						if not u then u = {n = 0, at = {}, per = {}} uses[name] = u end
						u.n = u.n + 1
						if #u.at < 4 and not u.per[f.path] then
							u.per[f.path] = true
							u.at[#u.at + 1] = "    " .. f.path .. ":" .. n .. "  " .. ctx.short(line:match("^%s*(.-)%s*$"), 120)
						end
					end
					for name in line:gmatch("%.([%a_][%w_]*)") do use(name) end
					for name in line:gmatch("[\"']([%a_][%w_]*)[\"']") do use(name) end
					if n % 300 == 0 then ctx.breathe() end
				end
			end
			for _, name in ipairs(sorted(uses)) do
				put(name .. "  x" .. uses[name].n)
				for _, a in ipairs(uses[name].at) do put(a) end
			end
		end)
	end
end

do
	-- ECONOMY: currencies, shops, price tables, buy/sell remotes. Reads properties, attributes and source text only.
	local MAX_SCAN = 6000000   -- source characters parsed for price tables
	local MAX_ROWS = 400       -- price rows printed from sources
	local MAX_PER_SRC = 80     -- price rows per script
	local MAX_SHOPS = 60
	local MAX_REMOTES = 40
	local MAX_SITES = 6        -- source sites per remote

	local function set(s)
		local t = {}
		for w in s:gmatch("%S+") do t[w] = true end
		return t
	end
	local CURRENCY = set("cash money coin coins gem gems gold silver diamond diamonds token tokens buck bucks credit credits currency balance wallet bank point points crystal crystals ruby rubies emerald emeralds candy snowflake snowflakes ticket tickets shard shards orb orbs yen dollar dollars")
	local SHOP = set("shop shops store vendor vendors merchant merchants dealer seller sell selling trader market marketplace stall buy buying")
	local ACTION = set("shop store buy sell purchase trade redeem upgrade vendor merchant unlock claim craft deposit withdraw")
	local REMOTE = set("shop store buy sell purchase trade redeem upgrade vendor merchant unlock claim craft deposit withdraw pay gift reward rewards cash money coin coins gem gems gold currency bank order product reroll spin roll")
	local PRICE = set("price prices cost costs worth sellprice buyprice sellvalue")
	local EXTRA = {"Currency", "CurrencyType", "Rarity", "Level", "LevelRequired", "RequiredLevel", "Stock", "Max", "Type", "Category", "ProductId", "GamePassId"}

	local wordCache = {}
	local function words(name)
		local w = wordCache[name]
		if not w then
			w = {}
			for part in name:gsub("(%l)(%u)", "%1 %2"):gsub("(%u)(%u%l)", "%1 %2"):lower():gmatch("%a+") do w[#w + 1] = part end
			wordCache[name] = w
		end
		return w
	end
	local function hit(name, dict)
		for _, w in ipairs(words(name)) do
			if dict[w] then return true end
		end
		return false
	end

	local function prop(inst, name)
		local ok, v = pcall(function() return inst[name] end)
		if ok then return v end
		return nil
	end
	local function isA(inst, class)
		local ok, r = pcall(function() return inst:IsA(class) end)
		return ok and r == true
	end
	local function attrTable(inst)
		local ok, r = pcall(function() return inst:GetAttributes() end)
		return ok and type(r) == "table" and r or {}
	end
	local function keys(t)
		local out = {}
		for k in pairs(t) do out[#out + 1] = k end
		table.sort(out, function(a, b) return tostring(a) < tostring(b) end)
		return out
	end
	local function under(path, root) return root ~= nil and path:sub(1, #root + 1) == root .. "." end

	-- "$1,250" -> 1250, "3.5K" -> 3500
	local function parseNumber(text)
		local num, suffix = text:gsub(",", ""):match("(%d+%.?%d*)%s*([KMBkmb]?)")
		local n = num and tonumber(num)
		if not n then return nil end
		local mult = ({k = 1e3, m = 1e6, b = 1e9})[suffix:lower()] or 1
		return n * mult
	end

	-- ===== price tables in source text =====
	-- small lexer: tracks table constructors and `key = literal` fields inside them
	local function priceRows(ctx, src, emit)
		local pos, len, stack, count = 1, #src, {}, 0
		local prev, prev2, key, line = nil, nil, nil, 1
		local negative = false
		local function priceKey(k)
			if type(k) ~= "string" then return false end
			return hit(k, PRICE) or k == "Sell" or k == "Buy"
		end
		local function close(frame)
			local f, found = frame.fields, {}
			local parentKey = frame.key
			local isMap = type(parentKey) == "string" and priceKey(parentKey)
			for _, k in ipairs(frame.order) do
				if type(f[k]) == "number" and (isMap or priceKey(k)) then found[#found + 1] = tostring(k) .. "=" .. tostring(f[k]) end
			end
			if #found == 0 then return end
			if isMap then
				local owner = stack[#stack]
				local label = (owner and (owner.fields.Name or owner.key)) or ""
				for _, item in ipairs(found) do emit(frame.line, tostring(label) .. " " .. parentKey .. ": " .. item) end
				return
			end
			local label = f.Name or f.name or f.DisplayName or f.ItemName or f.Id or f.id or frame.key or "?"
			for _, k in ipairs(EXTRA) do
				if f[k] ~= nil then found[#found + 1] = k .. "=" .. tostring(f[k]) end
			end
			emit(frame.line, tostring(label) .. "  " .. table.concat(found, " "))
		end
		local function value(v)
			local top = stack[#stack]
			if top and prev == "=" and key ~= nil then
				if top.fields[key] == nil then top.order[#top.order + 1] = key end
				top.fields[key] = v
			end
		end
		while pos <= len do
			local s = src:find("%S", pos)
			if not s then break end
			for _ in src:sub(pos, s - 1):gmatch("\n") do line = line + 1 end
			local c = src:sub(s, s)
			local tok
			if c == "-" and src:sub(s + 1, s + 1) == "-" then
				local long = src:match("^%[(=*)%[", s + 2)
				local e
				if long then _, e = src:find("]" .. long .. "]", s + 4, true) else e = (src:find("\n", s, true) or (len + 1)) - 1 end
				e = e or len
				for _ in src:sub(s, e):gmatch("\n") do line = line + 1 end
				pos = e + 1
			elseif c == '"' or c == "'" then
				local j = s + 1
				while true do
					local k = src:find("[\\\n" .. c .. "]", j)
					if not k then j = len + 1 break end
					if src:sub(k, k) ~= "\\" then j = k break end
					j = k + 2
				end
				local str = src:sub(s + 1, j - 1)
				value(str)
				tok, pos = "str", j + 1
				prev2, prev = prev, {str = str}
			else
				local word = src:match("^[%a_][%w_]*", s)
				local num = not word and src:match("^%d[%w_%.]*", s)
				if word then
					if word == "true" or word == "false" then value(word) end
					prev2, prev = prev, {id = word}
					pos = s + #word
				elseif num then
					local n = tonumber((num:gsub("_", "")))
					if n then value(negative and -n or n) end
					prev2, prev = prev, {num = n}
					pos = s + #num
				else
					pos = s + 1
					if c == "-" and prev == "=" then
						negative = true
						continue
					end
					if c == "{" then
						if #stack < 40 then
							local k = prev == "=" and key or nil
							stack[#stack + 1] = {key = k, fields = {}, order = {}, line = line}
						end
						prev2, prev = prev, "{"
					elseif c == "}" then
						local frame = table.remove(stack)
						if frame then close(frame) end
						prev2, prev = prev, "}"
					elseif c == "=" and src:sub(s + 1, s + 1) ~= "=" then
						-- key is `name =` or `["name"] =` / `[5] =`
						if type(prev) == "table" and prev.id then key = prev.id
						elseif prev == "]" and type(prev2) == "table" then key = prev2.str or prev2.num
						else key = nil end
						prev2, prev = prev, "="
					elseif c == "]" then
						-- keep the literal before the bracket in prev2
						prev2, prev = prev, "]"
					elseif c == "=" then
						pos = s + 2
						prev2, prev = prev, "=="
					else
						prev2, prev = prev, c
					end
				end
				negative = false
			end
			count = count + 1
			if count % 2000 == 0 then ctx.breathe() end
		end
	end

	local function splitLines(src)
		local lines = {}
		for l in (src .. "\n"):gmatch("([^\n]*)\n") do lines[#lines + 1] = l end
		return lines
	end

	PARTS["economy"] = function(ctx)
		local okP, lp = pcall(function() return game:GetService("Players").LocalPlayer end)
		if not okP then lp = nil end
		local lpPath = lp and ctx.path(lp)
		local lpName = lp and tostring(prop(lp, "Name"))
		local lpId = lp and tostring(prop(lp, "UserId"))
		local lpChar = lp and prop(lp, "Character")
		local charPath = lpChar and ctx.path(lpChar)

		local stores, storeSeen = {}, {}       -- where my numbers live
		local guiNumbers = {}
		local shopHits, prompts = {}, {}
		local priced = {}                      -- instances carrying a price
		local econRemotes = {}

		local function addStore(where, name, value, how)
			local k = where .. "|" .. name
			if storeSeen[k] or #stores >= 300 then return end
			storeSeen[k] = true
			stores[#stores + 1] = {where = where, name = name, value = value, how = how, money = hit(name, CURRENCY)}
		end

		local function look(d)
			local class = prop(d, "ClassName") or "?"
			local name = tostring(prop(d, "Name"))
			local path
			local function p() path = path or ctx.path(d) return path end
			local attrs = attrTable(d)
			local isValue = class:sub(-5) == "Value" and isA(d, "ValueBase")

			-- storage of my numbers: under me, my character, or a node named after me
			local hasNumber = isValue and type(prop(d, "Value")) == "number"
			for _, v in pairs(attrs) do
				if type(v) == "number" then hasNumber = true break end
			end
			if lp and (hasNumber or isValue) then
				local full = p()
				local mine = d == lp or d == lpChar or under(full, lpPath) or under(full, charPath)
				if not mine then
					local dotted = "." .. full .. "."
					mine = (dotted:find("." .. lpName .. ".", 1, true) or dotted:find("." .. lpId .. ".", 1, true)
						or dotted:find("_" .. lpId .. ".", 1, true)) ~= nil
				end
				local leader = full:find("leaderstats", 1, true) ~= nil
				if mine then
					if isValue then
						local v = prop(d, "Value")
						if type(v) == "number" or (type(v) == "string" and hit(name, CURRENCY)) then
							addStore(full, name, v, leader and class .. " in leaderstats" or class)
						end
					end
					for _, a in ipairs(keys(attrs)) do
						if type(attrs[a]) == "number" then addStore(full, a, attrs[a], "attribute") end
					end
				end
			end

			if class == "TextLabel" or class == "TextButton" then
				local text = prop(d, "Text")
				if type(text) == "string" and #text < 40 and text:find("%d") and under(p(), lpPath) then
					local n = parseNumber(text)
					if n and #guiNumbers < 400 then
						local money = hit(name, CURRENCY) or text:find("$", 1, true) ~= nil
						if not money then
							local parent = prop(d, "Parent")
							money = parent ~= nil and hit(tostring(prop(parent, "Name")), CURRENCY)
						end
						guiNumbers[#guiNumbers + 1] = {path = p(), text = text, n = n, money = money}
					end
				end
			end

			if class == "ProximityPrompt" or class == "ClickDetector" then
				local action = class == "ProximityPrompt" and tostring(prop(d, "ActionText") or "") or ""
				local object = class == "ProximityPrompt" and tostring(prop(d, "ObjectText") or "") or ""
				local parent = prop(d, "Parent")
				local owner = parent and tostring(prop(parent, "Name")) or ""
				if hit(action, ACTION) or hit(object, ACTION) or hit(name, ACTION) or hit(owner, SHOP) then
					if #prompts < 300 then
						prompts[#prompts + 1] = {path = p(), class = class, action = action, object = object, hold = prop(d, "HoldDuration"), range = prop(d, "MaxActivationDistance")}
					end
				end
			end

			if hit(name, SHOP) and not isValue and not class:find("Script") and not class:find("Remote") and class ~= "Sound"
				and class ~= "Animation" and #shopHits < 1500 then
				shopHits[#shopHits + 1] = {inst = d, path = p(), class = class, name = name}
			end

			local prices = {}
			for _, a in ipairs(keys(attrs)) do
				if hit(tostring(a), PRICE) then prices[#prices + 1] = tostring(a) .. "=" .. ctx.short(attrs[a], 30) end
			end
			if isValue and hit(name, PRICE) then prices[#prices + 1] = name .. "=" .. ctx.short(prop(d, "Value"), 30) end
			if #prices > 0 and #priced < 3000 then
				local target = isValue and prop(d, "Parent") or d
				if target then priced[#priced + 1] = {path = ctx.path(target), text = table.concat(prices, " ")} end
			end

			if ctx.isRemote(d) then
				local parent = prop(d, "Parent")
				local pname = parent and tostring(prop(parent, "Name")) or ""
				if hit(name, REMOTE) or hit(pname, ACTION) then
					econRemotes[#econRemotes + 1] = {path = p(), class = class, name = name, inst = d}
				end
			end
		end

		local seen = {}
		for _, d in ipairs(ctx.instances or {}) do
			if not seen[d] then
				seen[d] = true
				pcall(look, d)
			end
			ctx.breathe()
		end
		if lp and not seen[lp] then pcall(look, lp) end

		-- source cache of the game's own scripts
		local sources = ctx.sources or {}
		local lineCache = {}
		local function linesOf(s)
			lineCache[s] = lineCache[s] or splitLines(s.source)
			return lineCache[s]
		end
		local function thirdParty(s) return s.path:find("Packages", 1, true) or s.path:find("Cmdr", 1, true) or s.path:find("PlayerModule", 1, true) end

		-- ===== currencies =====
		table.sort(stores, function(a, b)
			if a.money ~= b.money then return a.money end
			return a.where .. a.name < b.where .. b.name
		end)
		local money = {}
		for _, s in ipairs(stores) do
			if s.money then money[#money + 1] = s end
		end

		ctx.section("ECONOMY: CURRENCIES AND MY STORED NUMBERS", function(put)
			if not lp then put("no LocalPlayer") return end
			put("-- [currency?] = guessed from the name; 'screen' = a PlayerGui text showing the same number (coincidence is possible)")
			for i, s in ipairs(stores) do
				if i > 80 then put((#stores - 80) .. " more not listed") break end
				local shown = {}
				if type(s.value) == "number" and s.value >= 10 then
					for _, g in ipairs(guiNumbers) do
						-- abbreviated text (3.5K) only has to agree to within its rounding
						local short = g.text:find("%d%s*[KMBkmb]")
						if g.n == s.value or (short and math.abs(g.n - s.value) <= s.value * 0.05 and g.money) then
							shown[#shown + 1] = g.path .. " '" .. g.text .. "'"
							if #shown >= 3 then break end
						end
					end
				end
				put((s.money and "[currency?] " or "[number]    ") .. s.where .. " : " .. s.name .. " = " .. ctx.short(s.value, 40) .. "  (" .. s.how .. ")"
					.. (#shown > 0 and ("  screen: " .. table.concat(shown, " | ")) or ""))
			end
			local any = false
			for _, g in ipairs(guiNumbers) do
				if g.money then
					if not any then put("") put("-- money-looking screen text (guess by name or $)") any = true end
					put(g.path .. " = '" .. g.text .. "'")
					ctx.breathe()
				end
			end
			-- where client code reads them
			local names, done = {}, {}
			for _, s in ipairs(money) do
				if not done[s.name] and #names < 10 then done[s.name] = true names[#names + 1] = s.name end
			end
			for _, n in ipairs(names) do
				local found = {}
				for _, src in ipairs(sources) do
					if #found >= 5 then break end
					if not thirdParty(src) and src.source:find(n, 1, true) then
						for i, l in ipairs(linesOf(src)) do
							if l:find('"' .. n .. '"', 1, true) or l:find("leaderstats." .. n, 1, true) then
								found[#found + 1] = src.path .. ":" .. i .. "  " .. ctx.short(l:match("^%s*(.*)$"), 130)
								if #found >= 5 then break end
							end
						end
					end
					ctx.breathe()
				end
				if #found > 0 then
					put("")
					put("-- client code naming '" .. n .. "'")
					for _, f in ipairs(found) do put(f) end
				end
			end
		end)

		-- ===== shops =====
		-- keep only the top-most match of each chain
		table.sort(shopHits, function(a, b) return #a.path < #b.path end)
		local shops, shopPaths = {}, {}
		for _, h in ipairs(shopHits) do
			local cur, nested = prop(h.inst, "Parent"), false
			for _ = 1, 30 do
				if not cur then break end
				if shopPaths[cur] then nested = true break end
				cur = prop(cur, "Parent")
			end
			if not nested then
				shopPaths[h.inst] = true
				shops[#shops + 1] = h
			end
			ctx.breathe()
		end
		local function rank(s) return s.path:find("^Workspace") and 1 or s.path:find("PlayerGui") and 2 or s.path:find("^StarterGui") and 4 or 3 end
		table.sort(shops, function(a, b)
			if rank(a) ~= rank(b) then return rank(a) < rank(b) end
			return a.path < b.path
		end)

		ctx.section("ECONOMY: SHOPS AND VENDORS (name/prompt matches, guess)", function(put)
			for i, s in ipairs(shops) do
				if i > MAX_SHOPS then put((#shops - MAX_SHOPS) .. " more not listed") break end
				local ok, kids = pcall(function() return s.inst:GetChildren() end)
				local names = {}
				if ok then
					for j = 1, math.min(#kids, 10) do names[j] = tostring(prop(kids[j], "Name")) end
				end
				local pos = prop(s.inst, "Position")
				if not pos then
					local okp, cf = pcall(function() return s.inst:GetPivot() end)
					pos = okp and cf and prop(cf, "Position") or nil
				end
				local a = ctx.attrs(s.inst)
				put(s.class .. "  " .. s.path .. (pos and ("  at " .. ctx.short(pos, 60)) or "")
					.. (#names > 0 and ("  children(" .. #kids .. "): " .. table.concat(names, ", ")) or "")
					.. (a ~= "" and ("  {" .. ctx.short(a, 200) .. "}") or ""))
				ctx.breathe()
			end
			if #prompts > 0 then
				put("")
				put("-- buy/sell style prompts and click detectors")
				ctx.grouped(prompts, function(p)
					return p.class .. " " .. p.path .. (p.class == "ProximityPrompt" and (" action='" .. p.action .. "' object='" .. p.object
						.. "' hold=" .. tostring(p.hold) .. " range=" .. tostring(p.range)) or "")
				end, put)
			end
		end)

		-- ===== prices =====
		local sourceRows, total, scanned = {}, 0, 0
		local ordered = {}
		for _, src in ipairs(sources) do
			if not thirdParty(src) then
				local low = src.source:lower()
				if low:find("price", 1, true) or low:find("cost", 1, true) or low:find("worth", 1, true) or low:find("sellvalue", 1, true) then
					ordered[#ordered + 1] = src
				end
			end
			ctx.breathe()
		end
		for _, src in ipairs(ordered) do
			if scanned >= MAX_SCAN or total >= MAX_ROWS then break end
			scanned = scanned + #src.source
			local rows, more, dup = {}, 0, {}
			pcall(priceRows, ctx, src.source, function(line, text)
				if dup[text] then return end
				dup[text] = true
				if #rows < MAX_PER_SRC and total < MAX_ROWS then
					total = total + 1
					rows[#rows + 1] = "    :" .. line .. "  " .. ctx.short(text, 180)
				else
					more = more + 1
				end
			end)
			if #rows > 0 then sourceRows[#sourceRows + 1] = {path = src.path, rows = rows, more = more} end
		end

		ctx.section("ECONOMY: PRICE TABLES", function(put)
			if #sources == 0 then put("(no decompiled sources: only prices replicated on instances are listed)") end
			for _, s in ipairs(sourceRows) do
				put(s.path .. "  (literal tables in source)")
				for _, r in ipairs(s.rows) do put(r) end
				if s.more > 0 then put("    (" .. s.more .. " more)") end
			end
			if #priced > 0 then
				put("")
				put("-- prices on instances (attributes / values), up to 25 per parent")
				local groups, order = {}, {}
				for _, r in ipairs(priced) do
					local parent, leaf = r.path:match("^(.*)%.([^%.]*)$")
					parent, leaf = parent or "", leaf or r.path
					if not groups[parent] then
						groups[parent] = {}
						order[#order + 1] = parent
					end
					table.insert(groups[parent], leaf .. " " .. r.text)
					ctx.breathe()
				end
				table.sort(order)
				for i, parent in ipairs(order) do
					if i > 60 then put((#order - 60) .. " more parents not listed") break end
					local g = groups[parent]
					put(parent .. "  (" .. #g .. ")")
					for j = 1, math.min(#g, 25) do put("    " .. g[j]) end
					ctx.breathe()
				end
			end
		end)

		-- ===== buy / sell remotes with the code around each call =====
		table.sort(econRemotes, function(a, b) return a.path < b.path end)
		local function context(put, src, i)
			local lines = linesOf(src)
			put("    " .. src.path .. ":" .. i)
			for j = math.max(1, i - 4), math.min(#lines, i + 1) do
				put("      " .. (j == i and "> " or "  ") .. ctx.short((lines[j]:gsub("^%s+", "")), 160))
			end
		end
		local printed = {}
		local function sitesFor(name)
			local found = {}
			local quoted = '"' .. name .. '"'
			for _, src in ipairs(sources) do
				if #found >= MAX_SITES then break end
				if not thirdParty(src) and src.source:find(name, 1, true) then
					local lines, alias = linesOf(src), {}
					for i, l in ipairs(lines) do
						local var = l:match("([%a_][%w_]*)%s*=%s*[^=]*$")
						if var and (l:find(quoted, 1, true) or l:match("%." .. name .. "%s*$")) and not l:find("Server%s*%(") then alias[var] = true end
						local calls = l:find("FireServer", 1, true) or l:find("InvokeServer", 1, true)
						local match = false
						if calls then
							match = l:find(quoted, 1, true) ~= nil or l:find("%f[%w_]" .. name .. "%f[^%w_]") ~= nil
							local recv = l:match("([%a_][%w_]*)[:%.]FireServer") or l:match("([%a_][%w_]*)[:%.]InvokeServer")
							match = match or (recv ~= nil and alias[recv] == true)
						elseif l:find(quoted, 1, true) then
							match = l:find("Fire%w*%(") ~= nil or l:find("Invoke%w*%(") ~= nil or l:find("Send%w*%(") ~= nil
						end
						if match and #found < MAX_SITES then found[#found + 1] = {src = src, line = i} end
					end
				end
				ctx.breathe()
			end
			return found
		end

		ctx.section("ECONOMY: BUY/SELL REMOTES AND CALL CODE", function(put)
			if #econRemotes > 0 then put("-- remotes picked by name (guess)") end
			for i, r in ipairs(econRemotes) do
				if i > MAX_REMOTES then put((#econRemotes - MAX_REMOTES) .. " more not listed") break end
				local a = ctx.attrs(r.inst)
				put(r.class .. "  " .. r.path .. (a ~= "" and ("  {" .. ctx.short(a, 200) .. "}") or ""))
				if #sources > 0 then
					local found = sitesFor(r.name)
					if #found == 0 then put("    (no call line found in client sources)") end
					for _, f in ipairs(found) do
						printed[f.src.path .. ":" .. f.line] = true
						context(put, f.src, f.line)
					end
				end
				ctx.breathe()
			end
			if #sources == 0 then put("(no decompiled sources: argument forms cannot be read)") return end
			-- generic remotes: calls made by shop scripts, or whose line says buy/sell
			local extra = 0
			for _, src in ipairs(sources) do
				if extra >= 30 then break end
				if not thirdParty(src) and (src.source:find("FireServer", 1, true) or src.source:find("InvokeServer", 1, true)) then
					local shopScript = hit(src.path, ACTION)
					for i, l in ipairs(linesOf(src)) do
						if (l:find("FireServer", 1, true) or l:find("InvokeServer", 1, true)) and not printed[src.path .. ":" .. i]
							and (shopScript or hit(l, ACTION)) then
							if extra == 0 then put("") put("-- other calls in shop-named scripts or on buy/sell-worded lines (guess)") end
							extra = extra + 1
							context(put, src, i)
							if extra >= 30 then break end
						end
					end
				end
				ctx.breathe()
			end
		end)

		ctx.section("ECONOMY: ROBUX PURCHASE PROMPTS IN CLIENT CODE", function(put)
			local n = 0
			for _, src in ipairs(sources) do
				if n >= 30 then break end
				if not thirdParty(src) and src.source:find("Prompt", 1, true) then
					for i, l in ipairs(linesOf(src)) do
						if l:find("PromptProductPurchase", 1, true) or l:find("PromptGamePassPurchase", 1, true) or l:find("PromptPurchase%(") then
							n = n + 1
							put(src.path .. ":" .. i .. "  " .. ctx.short((l:gsub("^%s+", "")), 160))
							if n >= 30 then break end
						end
					end
				end
				ctx.breathe()
			end
		end)

		if #money > 0 then
			local shown = {}
			for i = 1, math.min(6, #money) do shown[i] = money[i].name .. "=" .. ctx.short(money[i].value, 20) .. " at " .. money[i].where end
			ctx.finding("Currency (guess by name): " .. table.concat(shown, "; "))
		end
		if #shops > 0 or #prompts > 0 then ctx.finding(("Economy: %d shop-named objects, %d buy/sell prompts (name guess)"):format(#shops, #prompts)) end
		if total > 0 or #priced > 0 then ctx.finding(("Prices: %d rows from source tables, %d priced instances"):format(total, #priced)) end
		if #econRemotes > 0 then
			local shown = {}
			for i = 1, math.min(10, #econRemotes) do shown[i] = econRemotes[i].name end
			ctx.finding("Economy remotes (name guess): " .. table.concat(shown, ", "))
		end
	end
end

do
	-- INVENTORY: tools, items, skills. Read only: properties, attributes, tree shape and decompiled text.
	local MAX_SRC_BYTES, MAX_ONE_SRC = 6000000, 400000

	local function words(s)
		local out = {}
		s = tostring(s):gsub("(%l)(%u)", "%1 %2"):gsub("(%u)(%u%l)", "%1 %2"):lower()
		for w in s:gmatch("%a+") do out[w] = true end
		return out
	end
	local function set(text)
		local out = {}
		for w in text:gmatch("%a+") do out[w] = true end
		return out
	end
	local function matches(name, keys)
		for w in pairs(words(name)) do
			if keys[w] then return true end
		end
		return false
	end

	local STORE = set("inventory inventories backpack hotbar toolbar equipped equipment loadout item items tool tools weapon weapons gear skill skills ability abilities spell spells moveset slot slots")
	local REMOTE = set("equip unequip use activate cast skill skills ability abilities tool tools item items inventory hotbar toolbar slot drop pickup loadout weapon spell reload attack swing buy purchase sell craft upgrade unlock")
	local UI = set("hotbar toolbar backpack inventory loadout skillbar abilitybar skills abilities")
	-- field name (lowercase, no separators) contains one of these
	local STAT = {"cooldown", "cost", "price", "mana", "stamina", "energy", "damage", "range", "duration", "ammo", "uses", "charges", "reload", "firerate", "levelreq", "requiredlevel"}
	local function isStat(name)
		local n = tostring(name):lower():gsub("[%A]", "")
		if n == "cd" then return true end
		for _, s in ipairs(STAT) do
			if n:find(s, 1, true) then return true end
		end
		return false
	end

	local function prop(i, name)
		local ok, v = pcall(function() return i[name] end)
		if ok then return v end
		return nil
	end
	local function isA(i, class)
		local ok, v = pcall(function() return i:IsA(class) end)
		return ok and v
	end
	local function kids(i)
		local ok, v = pcall(function() return i:GetChildren() end)
		return ok and type(v) == "table" and v or {}
	end
	local function attrTable(i)
		local ok, v = pcall(function() return i:GetAttributes() end)
		return ok and type(v) == "table" and v or {}
	end

	-- ===== numbers out of client tables =====
	-- small tokenizer: enough to follow `Name = { Cooldown = 3 }` nesting, ignores comments and string bodies
	local function tokens(src, breathe)
		local out, i, line, n = {}, 1, 1, #src
		local count = 0
		local function newlines(a, b)
			local p = src:find("\n", a, true)
			while p and p <= b do
				line += 1
				p = src:find("\n", p + 1, true)
			end
		end
		while i <= n do
			local s, e = src:find("^%s+", i)
			if s then
				newlines(s, e)
				i = e + 1
			elseif src:sub(i, i + 1) == "--" then
				local eq = src:match("^%[(=*)%[", i + 2)
				if eq then
					local _, close = src:find("]" .. eq .. "]", i + 4, true)
					close = close or n
					newlines(i, close)
					i = close + 1
				else
					i = src:find("\n", i, true) or (n + 1)
				end
			else
				local c = src:sub(i, i)
				local kind, text, stop
				if c == '"' or c == "'" or c == "`" then
					local j = i + 1
					while j <= n do
						local d = src:sub(j, j)
						if d == "\\" then j += 2
						elseif d == c or d == "\n" then break
						else j += 1 end
					end
					kind, text, stop = "str", src:sub(i + 1, j - 1), j
				elseif c:match("[%a_]") then
					local _, b = src:find("^[%w_]+", i)
					kind, text, stop = "id", src:sub(i, b), b
				elseif c:match("%d") then
					local _, b = src:find("^[%w_%.]+", i)
					kind, text, stop = "num", src:sub(i, b), b
				else
					local two = src:sub(i, i + 1)
					if two == "==" or two == "~=" or two == "<=" or two == ">=" then
						kind, text, stop = "op", two, i + 1
					else
						kind, text, stop = "op", c, i
					end
				end
				out[#out + 1] = {kind, text, line}
				i = stop + 1
				count += 1
				if count % 2000 == 0 then breathe() end
			end
		end
		return out
	end

	local function tableStats(src, path, add, breathe)
		local t = tokens(src, breathe)
		local stack = {}
		local function at(i) return t[i] and t[i][2] or "" end
		local function keyBefore(i) -- token i is `=`
			local prev = t[i - 1]
			if not prev then return nil end
			if prev[1] == "id" then return prev[2] end
			if prev[2] == "]" and t[i - 2] and t[i - 2][1] == "str" and at(i - 3) == "[" then return t[i - 2][2] end
			return nil
		end
		for i = 1, #t do
			local kind, text = t[i][1], t[i][2]
			if text == "{" and kind == "op" then
				local name = at(i - 1) == "=" and keyBefore(i - 1) or nil
				stack[#stack + 1] = name or false
			elseif text == "}" and kind == "op" then
				stack[#stack] = nil
			elseif text == "=" and kind == "op" and #stack > 0 then
				local key = keyBefore(i)
				if key and isStat(key) then
					local v, after = at(i + 1), i + 2
					if v == "-" then v, after = "-" .. at(i + 2), i + 3 end
					local nextText = at(after)
					if tonumber((v:gsub("_", ""))) and (nextText == "," or nextText == ";" or nextText == "}") then
						local owner = {}
						for _, s in ipairs(stack) do
							if s then owner[#owner + 1] = s end
						end
						if #owner > 0 then add(table.concat(owner, "."), key, v, path, t[i][3]) end
					end
				end
			end
		end
	end

	PARTS["inventory"] = function(ctx)
		local lp
		local others = {}
		pcall(function()
			local players = game:GetService("Players")
			lp = players.LocalPlayer
			for _, p in ipairs(players:GetPlayers()) do
				if p ~= lp then others[#others + 1] = p.Name end
			end
		end)
		local function esc(s) return (s:gsub("%p", "%%%0")) end
		-- other players' usernames are not written to the report
		local function clean(text)
			for _, n in ipairs(others) do
				text = text:gsub("Players%." .. esc(n) .. "%f[^%w_]", "Players.<other>")
				text = text:gsub("Workspace%." .. esc(n) .. "%f[^%w_]", "Workspace.<other>")
			end
			return text
		end
		local function path(i) return clean(ctx.path(i)) end
		local function attrText(i)
			local a = ctx.attrs(i)
			return a ~= "" and ("  {" .. ctx.short(a, 240) .. "}") or ""
		end
		local function valueText(i)
			if isA(i, "ValueBase") then return "=" .. ctx.short(prop(i, "Value"), 40) end
			return ""
		end
		local myPath = lp and ctx.path(lp) .. "."
		local myChar = lp and prop(lp, "Character")
		local charPath = myChar and ctx.path(myChar) .. "."
		local function owner(full)
			if myPath and full:sub(1, #myPath) == myPath then return "me" end
			if charPath and full:sub(1, #charPath) == charPath then return "me" end
			if full:find("^Players%.") then return "other player" end
			return "shared"
		end

		-- ===== one pass =====
		local tools, stores, uiRoots, remotes, statHolders, statSeen = {}, {}, {}, {}, {}, {}
		local function holder(i)
			if i and not statSeen[i] and #statHolders < 600 then
				statSeen[i] = true
				statHolders[#statHolders + 1] = i
			end
		end
		for _, d in ipairs(ctx.instances) do
			ctx.breathe()
			local name = tostring(prop(d, "Name"))
			local class = prop(d, "ClassName")
			if class == "Tool" or class == "HopperBin" then
				if #tools < 1500 then tools[#tools + 1] = d end
			elseif ctx.isRemote(d) then
				if matches(name, REMOTE) then remotes[#remotes + 1] = d end
			elseif class == "ScreenGui" or class == "Frame" or class == "ScrollingFrame" or class == "BillboardGui" then
				if matches(name, UI) and #uiRoots < 200 then uiRoots[#uiRoots + 1] = d end
			elseif class == "Folder" or class == "Configuration" or class == "Model" or isA(d, "ValueBase") then
				if matches(name, STORE) and #stores < 400 then stores[#stores + 1] = d end
				if isA(d, "ValueBase") and isStat(name) then holder(prop(d, "Parent")) end
			end
			for k in pairs(attrTable(d)) do
				if isStat(k) then holder(d) break end
			end
		end

		local function byPath(list)
			local out = {}
			for _, i in ipairs(list) do out[#out + 1] = {inst = i, path = path(i)} ctx.breathe() end
			table.sort(out, function(a, b) return a.path < b.path end)
			return out
		end

		-- sources inside a given instance path
		local sources = ctx.sources or {}

		-- ===== tools =====
		local toolNames, toolOrder = {}, {}
		for _, t in ipairs(byPath(tools)) do
			local name = tostring(prop(t.inst, "Name"))
			local e = toolNames[name]
			if not e then
				e = {name = name, copies = {}, where = {}}
				toolNames[name] = e
				toolOrder[#toolOrder + 1] = e
			end
			e.copies[#e.copies + 1] = t
			local o = owner(t.path)
			e.where[o] = (e.where[o] or 0) + 1
		end
		ctx.section("INVENTORY: TOOL CATALOG", function(put)
			for n, e in ipairs(toolOrder) do
				if n > 60 then put("(" .. (#toolOrder - 60) .. " more tool names)") break end
				local pick = e.copies[1]
				for _, c in ipairs(e.copies) do
					if owner(c.path) == "me" then pick = c break end
				end
				local where = {}
				for _, o in ipairs({"me", "other player", "shared"}) do
					if e.where[o] then where[#where + 1] = o .. " x" .. e.where[o] end
				end
				put("tool '" .. e.name .. "'  [" .. table.concat(where, ", ") .. "]  " .. pick.path .. attrText(pick.inst))
				local flags = {}
				for _, f in ipairs({"RequiresHandle", "ManualActivationOnly", "CanBeDropped", "Enabled", "ToolTip", "TextureId"}) do
					local v = prop(pick.inst, f)
					if v ~= nil and v ~= "" then flags[#flags + 1] = f .. "=" .. ctx.short(v, 50) end
				end
				if #flags > 0 then put("    " .. table.concat(flags, "  ")) end
				local queue, qi, shown = {pick.inst}, 1, 0
				while queue[qi] and qi <= 200 do
					for _, c in ipairs(kids(queue[qi])) do
						queue[#queue + 1] = c
						local class = tostring(prop(c, "ClassName"))
						local line
						if ctx.isRemote(c) then line = "remote " .. path(c) .. " [" .. class .. "]"
						elseif class:find("Script") then line = "script " .. path(c) .. " [" .. class .. "]"
						elseif isA(c, "ValueBase") then line = "value " .. path(c) .. valueText(c)
						elseif class == "Animation" then line = "animation " .. path(c) .. " " .. ctx.short(prop(c, "AnimationId"), 50)
						elseif class == "Configuration" or next(attrTable(c)) ~= nil then line = class .. " " .. path(c) .. attrText(c) end
						if line and shown < 14 then shown += 1 put("    " .. line) end
					end
					qi += 1
					ctx.breathe()
				end
			end
		end)

		-- ===== data locations =====
		ctx.section("INVENTORY: DATA LOCATIONS (matched by name, a guess)", function(put)
			if lp then
				local roots = {lp}
				if myChar then roots[2] = myChar end
				for _, r in ipairs(roots) do
					for k, v in pairs(attrTable(r)) do
						if matches(k, STORE) or isStat(k) then put("my attribute " .. path(r) .. " @" .. tostring(k) .. " = " .. ctx.short(v, 160)) end
					end
				end
			end
			local rank = {me = 1, shared = 2, ["other player"] = 3}
			local list = byPath(stores)
			table.sort(list, function(a, b)
				local x, y = rank[owner(a.path)], rank[owner(b.path)]
				if x ~= y then return x < y end
				return a.path < b.path
			end)
			local n, mine = 0, 0
			local seenShape = {}
			for _, s in ipairs(list) do
				local o = owner(s.path)
				local shape = s.path:gsub("%d+", "#")
				local class = tostring(prop(s.inst, "ClassName"))
				if not seenShape[shape] and class ~= "Model" then
					seenShape[shape] = true
					n += 1
					if n > 50 then put("(more not shown)") break end
					local ch = kids(s.inst)
					put(o .. "  " .. s.path .. " [" .. class .. "]" .. valueText(s.inst) .. " children=" .. #ch .. attrText(s.inst))
					if o == "me" then
						mine += 1
						for i, c in ipairs(ch) do
							if i > 20 then put("    (" .. (#ch - 20) .. " more)") break end
							put("    " .. tostring(prop(c, "Name")) .. valueText(c) .. attrText(c))
						end
					end
					ctx.breathe()
				end
			end
			if mine > 0 then ctx.finding(mine .. " inventory-named containers on my player/character (name match), see DATA LOCATIONS") end
		end)

		-- ===== definitions =====
		ctx.section("INVENTORY: ITEM / SKILL DEFINITIONS AND PER-OBJECT NUMBERS", function(put)
			local n, seen = 0, {}
			for _, s in ipairs(byPath(stores)) do
				local ch = kids(s.inst)
				if owner(s.path) == "shared" and #ch > 0 and prop(s.inst, "ClassName") ~= "Model" and not s.path:find("^Workspace%.") then
					n += 1
					if n > 12 then put("(more containers not shown)") break end
					put("definitions? " .. s.path .. "  entries=" .. #ch)
					for i, c in ipairs(ch) do
						if i > 30 then put("    (" .. (#ch - 30) .. " more)") break end
						local vals = {}
						for _, v in ipairs(kids(c)) do
							if isA(v, "ValueBase") and #vals < 10 then vals[#vals + 1] = tostring(prop(v, "Name")) .. valueText(v) end
						end
						seen[c] = true
						put("    " .. tostring(prop(c, "Name")) .. " [" .. tostring(prop(c, "ClassName")) .. "]" .. valueText(c) .. attrText(c)
							.. (#vals > 0 and ("  values: " .. table.concat(vals, ", ")) or ""))
						ctx.breathe()
					end
				end
			end
			-- anything else carrying a cooldown / cost style number
			local rows = {}
			for _, h in ipairs(statHolders) do
				if not seen[h] then
					local found = {}
					for k, v in pairs(attrTable(h)) do
						if isStat(k) then found[#found + 1] = "@" .. tostring(k) .. "=" .. ctx.short(v, 30) end
					end
					for _, c in ipairs(kids(h)) do
						if isA(c, "ValueBase") and isStat(prop(c, "Name")) then found[#found + 1] = tostring(prop(c, "Name")) .. valueText(c) end
					end
					table.sort(found)
					if #found > 0 then rows[#rows + 1] = path(h) .. "  " .. table.concat(found, " ") end
				end
				ctx.breathe()
			end
			table.sort(rows)
			local shapes, order = {}, {}
			for _, r in ipairs(rows) do
				local k = r:gsub("%d+", "#")
				if not shapes[k] then shapes[k] = {first = r, n = 0} order[#order + 1] = k end
				shapes[k].n += 1
			end
			for i, k in ipairs(order) do
				if i > 80 then put("(" .. (#order - 80) .. " more)") break end
				local e = shapes[k]
				put("numbers " .. e.first .. (e.n > 1 and ("   (+" .. (e.n - 1) .. " alike)") or ""))
			end
		end)

		-- ===== UI =====
		ctx.section("INVENTORY: HOTBAR AND INVENTORY UI (matched by name, a guess)", function(put)
			local n, seen = 0, {}
			for _, r in ipairs(byPath(uiRoots)) do
				if owner(r.path) ~= "other player" and not seen[r.path] then
					seen[r.path] = true
					n += 1
					if n > 20 then put("(more not shown)") break end
					local ch = kids(r.inst)
					put(r.path .. " [" .. tostring(prop(r.inst, "ClassName")) .. "] children=" .. #ch .. attrText(r.inst))
					for i, c in ipairs(ch) do
						if i > 12 then put("    (" .. (#ch - 12) .. " more)") break end
						local texts = {}
						local queue, qi = {c}, 1
						while queue[qi] and qi <= 25 do
							local q = queue[qi]
							local text = prop(q, "Text")
							if type(text) == "string" and text ~= "" and #texts < 4 then texts[#texts + 1] = ctx.short(text, 30) end
							for _, k in ipairs(kids(q)) do queue[#queue + 1] = k end
							qi += 1
						end
						put("    " .. tostring(prop(c, "Name")) .. " [" .. tostring(prop(c, "ClassName")) .. "]" .. attrText(c)
							.. (#texts > 0 and ("  text: " .. table.concat(texts, " | ")) or ""))
						ctx.breathe()
					end
				end
			end
		end)

		-- ===== remotes and script lines, one pass over the text =====
		local wanted = {}
		local remoteList = byPath(remotes)
		for _, r in ipairs(remoteList) do wanted[tostring(prop(r.inst, "Name"))] = {} end
		local lines, lineSeen, total = {}, {}, 0
		local PATTERNS = {
			{"equip", "[%.:]EquipTool%s*%("}, {"unequip", "[%.:]UnequipTools%s*%("},
			{"backpack UI", "CoreGuiType%.Backpack"}, {"number key", "KeyCode%.One%f[%A]"},
			{"number key", "KeyCode%.Two%f[%A]"}, {"activate", "[%.:]Activated%s*:%s*Connect"},
			{"equip event", "[%.:]Equipped%s*:%s*Connect"},
		}
		local numbers, numberOrder = {}, {}
		local function addNumber(who, key, v, p, line)
			local id = who .. "\0" .. p
			local e = numbers[id]
			if not e then
				if #numberOrder >= 400 then return end
				e = {who = who, path = p, line = line, fields = {}, seen = {}}
				numbers[id] = e
				numberOrder[#numberOrder + 1] = e
			end
			local f = key .. "=" .. v
			if not e.seen[f] and #e.fields < 10 then
				e.seen[f] = true
				e.fields[#e.fields + 1] = f
			end
		end
		local skippedSources = 0
		for _, s in ipairs(sources) do
			local src = s.source
			if type(src) == "string" then
				if #src > MAX_ONE_SRC or total + #src > MAX_SRC_BYTES then
					skippedSources += 1
				else
					total += #src
					local p = clean(tostring(s.path))
					local n = 0
					for line in (src .. "\n"):gmatch("([^\n]*)\n") do
						n += 1
						if n % 300 == 0 then ctx.breathe() end
						if not line:find("^%s*%-%-") then
							for word in line:gmatch("[%w_]+") do
								local w = wanted[word]
								if w and #w < 5 and w.last ~= p .. n
									and (line:find("Server", 1, true) or line:find("Client", 1, true) or line:find("Child", 1, true) or line:find(":Fire", 1, true)) then
									w.last = p .. n
									w[#w + 1] = p .. ":" .. n .. "  " .. ctx.short(line:match("^%s*(.-)$"), 140)
								end
							end
							for _, spec in ipairs(PATTERNS) do
								if line:find(spec[2]) then
									local k = spec[1] .. p
									lineSeen[k] = (lineSeen[k] or 0) + 1
									if lineSeen[k] <= 3 and #lines < 90 then
										lines[#lines + 1] = "[" .. spec[1] .. "] " .. p .. ":" .. n .. "  " .. ctx.short(line:match("^%s*(.-)$"), 140)
									end
									break
								end
							end
						end
					end
					local low = src:lower()
					for _, stat in ipairs(STAT) do
						if low:find(stat, 1, true) then
							tableStats(src, p, addNumber, ctx.breathe)
							break
						end
					end
					ctx.breathe()
				end
			end
		end

		ctx.section("INVENTORY: EQUIP / USE / SHOP REMOTES (matched by name, a guess)", function(put)
			local referenced, first = 0, {}
			for i, r in ipairs(remoteList) do
				if i > 40 then put("(" .. (#remoteList - 40) .. " more)") break end
				put(tostring(prop(r.inst, "ClassName")) .. "  " .. r.path)
				local refs = wanted[tostring(prop(r.inst, "Name"))]
				for _, l in ipairs(refs) do put("    " .. l) end
				if #refs > 0 then referenced += 1 end
				if #first < 8 then first[#first + 1] = tostring(prop(r.inst, "Name")) end
			end
			if #remoteList > 0 then
				ctx.finding(#remoteList .. " equip/use/item-named remotes (guess), " .. referenced .. " seen in client code: " .. table.concat(first, ", "))
			end
		end)

		ctx.section("INVENTORY: EQUIP / KEYBIND / BACKPACK SCRIPT LINES", function(put)
			if #sources == 0 then put("no decompiled sources") return end
			for _, l in ipairs(lines) do put(l) end
		end)

		ctx.section("INVENTORY: SKILL / ITEM NUMBERS PER TABLE ENTRY (client values)", function(put)
			if #sources == 0 then put("no decompiled sources") return end
			table.sort(numberOrder, function(a, b)
				if a.path ~= b.path then return a.path < b.path end
				return a.line < b.line
			end)
			for i, e in ipairs(numberOrder) do
				if i > 150 then put("(" .. (#numberOrder - 150) .. " more)") break end
				put(e.who .. "  " .. table.concat(e.fields, " ") .. "   " .. e.path .. ":" .. e.line)
			end
			if skippedSources > 0 then put("(" .. skippedSources .. " large sources not parsed)") end
			if #numberOrder > 0 then
				ctx.finding(#numberOrder .. " client table entries carry cooldown/cost/damage style numbers, e.g. " .. numberOrder[1].who .. " at " .. numberOrder[1].path .. ":" .. numberOrder[1].line)
			end
		end)

		if #toolOrder > 0 then
			local names = {}
			for i = 1, math.min(8, #toolOrder) do names[i] = toolOrder[i].name end
			ctx.finding(#toolOrder .. " distinct Tool names: " .. ctx.short(table.concat(names, ", "), 200))
		end
	end
end

do
	local MAX_PARENT = 60      -- ancestor walk limit
	local MAX_SPAWNS, MAX_GUESS_SPAWN = 120, 60
	local MAX_PLACES, MAX_CHILDREN = 80, 60
	local MAX_LANDMARKS, MAX_MEASURE = 150, 600
	local MAX_LABELS = 150
	local MAX_DATA, MAX_LINES = 150, 100

	-- substrings of lowercased names; a match is only a guess
	local PLACE_WORDS = {"zone", "village", "town", "city", "area", "region", "island", "location", "waypoint",
		"teleport", "portal", "base", "camp", "cave", "dungeon", "arena", "shop", "safe", "biome", "district",
		"landmark", "checkpoint", "stage", "world", "house", "castle", "temple", "forest", "mountain", "lobby"}

	local function prop(inst, name)
		if inst == nil then return nil end
		local ok, v = pcall(function() return inst[name] end)
		if ok then return v end
		return nil
	end
	local function isA(inst, class)
		local ok, v = pcall(function() return inst:IsA(class) end)
		return ok and v == true
	end
	local function call(inst, method, ...)
		local args = {...}
		local ok, a, b = pcall(function() return inst[method](inst, table.unpack(args)) end)
		if ok then return a, b end
		return nil
	end
	local function service(name)
		local ok, s = pcall(function() return game:GetService(name) end)
		return ok and s or nil
	end
	local function finite(n) return type(n) == "number" and n == n and n > -1e9 and n < 1e9 end
	local function vec(v)
		local x, y, z = prop(v, "X"), prop(v, "Y"), prop(v, "Z")
		if finite(x) and finite(y) and finite(z) then return {x, y, z} end
		return nil
	end
	local function xyz(p)
		if not p then return "(?)" end
		return ("(%.0f, %.0f, %.0f)"):format(p[1], p[2], p[3])
	end
	local function dist(a, b)
		if not (a and b) then return nil end
		local x, y, z = a[1] - b[1], a[2] - b[2], a[3] - b[3]
		return math.sqrt(x * x + y * y + z * z)
	end
	local function dtext(a, b)
		local d = dist(a, b)
		return d and ("  d=%.0f"):format(d) or ""
	end
	local function placeWord(name)
		local l = tostring(name):lower():gsub("baseplate", "")
		for _, w in ipairs(PLACE_WORDS) do
			if l:find(w, 1, true) then return w end
		end
		return nil
	end
	local function enumName(v)
		if v == nil then return "?" end
		return prop(v, "Name") or tostring(v)
	end

	PARTS["map"] = function(ctx)
		local ws = service("Workspace")
		local Players = service("Players")
		local me = Players and prop(Players, "LocalPlayer")
		local function path(i)
			local ok, p = pcall(ctx.path, i)
			return ok and tostring(p) or "?"
		end
		local function short(v, n)
			local ok, s = pcall(ctx.short, v, n)
			return ok and tostring(s) or "?"
		end

		local characters = {}
		for _, p in ipairs(Players and call(Players, "GetPlayers") or {}) do
			local c = prop(p, "Character")
			if c then characters[c] = true end
		end

		-- is the instance in Workspace and not part of a player character (memoised)
		local where = {}
		if ws then where[ws] = true end
		local function inWorld(inst)
			local chain, cur, result = {}, inst, false
			for _ = 1, MAX_PARENT do
				if cur == nil then break end
				local known = where[cur]
				if known ~= nil then result = known break end
				if characters[cur] then break end
				chain[#chain + 1] = cur
				cur = prop(cur, "Parent")
			end
			for _, c in ipairs(chain) do where[c] = result end
			return result
		end

		local cam = prop(ws, "CurrentCamera")
		local myRoot = me and call(prop(me, "Character"), "FindFirstChild", "HumanoidRootPart")
		local origin = vec(prop(myRoot, "Position")) or vec(prop(prop(cam, "CFrame"), "Position"))

		-- ===== one pass over everything =====
		local parts, models, folders, spawns, humanoids = {}, {}, {}, {}, {}
		local guis, dataValues, attrHolders, spawnNamed = {}, {}, {}, {}
		local hasPart, farthest = {}, 0
		for _, inst in ipairs(ctx.instances) do
			ctx.breathe()
			local class = prop(inst, "ClassName")
			local name = tostring(prop(inst, "Name"))
			if class == "Vector3Value" or class == "CFrameValue" then dataValues[#dataValues + 1] = inst end
			local attributes = call(inst, "GetAttributes")
			if type(attributes) == "table" and next(attributes) ~= nil then attrHolders[#attrHolders + 1] = {inst, attributes} end
			if inWorld(inst) and inst ~= ws then
				if class == "Model" then
					models[#models + 1] = inst
				elseif class == "Folder" then
					folders[#folders + 1] = inst
				elseif class == "Humanoid" then
					local m = prop(inst, "Parent")
					if m then humanoids[m] = true end
				elseif class == "BillboardGui" or class == "SurfaceGui" then
					guis[#guis + 1] = inst
				elseif class == "SpawnLocation" then
					spawns[#spawns + 1] = inst
				end
				if isA(inst, "BasePart") and class ~= "Terrain" then
					parts[#parts + 1] = inst
					local d = dist(vec(prop(inst, "Position")), origin)
					if d and d > farthest then farthest = d end
					local cur = prop(inst, "Parent")
					for _ = 1, MAX_PARENT do
						if cur == nil or cur == ws or hasPart[cur] then break end
						hasPart[cur] = true
						cur = prop(cur, "Parent")
					end
				end
				if class ~= "SpawnLocation" and name:lower():find("spawn", 1, true) then spawnNamed[#spawnNamed + 1] = inst end
			end
		end

		-- centre and size; nil centre means nothing is loaded to measure
		local cache, measured = {}, 0
		local function locate(inst)
			local hit = cache[inst]
			if hit then return hit.pos, hit.size end
			local pos, size
			if isA(inst, "BasePart") then
				pos, size = vec(prop(inst, "Position")), vec(prop(inst, "Size"))
			elseif isA(inst, "Attachment") then
				pos = vec(prop(inst, "WorldPosition"))
			elseif isA(inst, "Model") then
				if hasPart[inst] and measured < MAX_MEASURE then
					measured += 1
					local cf, s = call(inst, "GetBoundingBox")
					pos, size = vec(prop(cf, "Position")), vec(s)
				end
				if not pos then pos = vec(prop(call(inst, "GetPivot"), "Position")) end
			else
				local x, y, z, n = 0, 0, 0, 0
				for _, c in ipairs(call(inst, "GetChildren") or {}) do
					if n >= 50 then break end
					if isA(c, "BasePart") or isA(c, "Model") then
						local p = locate(c)
						if p then x, y, z, n = x + p[1], y + p[2], z + p[3], n + 1 end
					end
				end
				if n > 0 then pos = {x / n, y / n, z / n} end
			end
			cache[inst] = {pos = pos, size = size}
			return pos, size
		end
		local function streamNote(inst)
			if isA(inst, "Model") and not hasPart[inst] then return "  [no loaded parts: pivot only]" end
			return ""
		end

		-- ===== streaming =====
		local streaming = prop(ws, "StreamingEnabled")
		ctx.section("MAP: STREAMING", function(put)
			if streaming == true then
				put("Workspace.StreamingEnabled=true: far parts and models may be MISSING from this report and from the client.")
				put("Coordinates below cover only what was loaded at scan time; rescan from other places to fill in the rest.")
				ctx.finding("StreamingEnabled is on: far locations/objects can be missing on the client (radar/teleport list is partial)")
			elseif streaming == false then
				put("Workspace.StreamingEnabled=false: the workspace is not streamed (server scripts can still add objects later).")
			else
				put("Workspace.StreamingEnabled could not be read: treat far objects as possibly missing.")
			end
			for _, n in ipairs({"StreamingTargetRadius", "StreamingMinRadius", "StreamOutBehavior", "StreamingIntegrityMode"}) do
				local v = prop(ws, n)
				if v ~= nil then put(n .. "=" .. tostring(enumName(v))) end
			end
			put("scan origin (my character or camera) = " .. xyz(origin))
			put(("loaded BaseParts=%d, farthest loaded part is %.0f studs from the origin"):format(#parts, farthest))
			local empty, modes = 0, {}
			for _, m in ipairs(models) do
				if not hasPart[m] then empty += 1 end
				local mode = enumName(prop(m, "ModelStreamingMode"))
				if mode ~= "?" and mode ~= "Default" then
					modes[mode] = modes[mode] or {}
					table.insert(modes[mode], m)
				end
				ctx.breathe()
			end
			put(("workspace models=%d, with no loaded BasePart=%d (streamed out, or simply empty)"):format(#models, empty))
			for _, mode in ipairs({"Persistent", "PersistentPerPlayer", "Atomic", "Nonatomic"}) do
				local list = modes[mode]
				if list then
					put("ModelStreamingMode=" .. mode .. ": " .. #list)
					if mode:find("Persistent", 1, true) then
						for i = 1, math.min(#list, 40) do put("  " .. path(list[i]) .. "  " .. xyz((locate(list[i])))) end
					end
				end
			end
		end)

		-- ===== spawn points =====
		ctx.section("MAP: SPAWN POINTS", function(put)
			local teams = service("Teams")
			for _, t in ipairs(teams and call(teams, "GetTeams") or {}) do
				put("team " .. tostring(prop(t, "Name")) .. "  color=" .. tostring(enumName(prop(t, "TeamColor"))))
			end
			local respawn = prop(me, "RespawnLocation")
			if respawn then put("my RespawnLocation = " .. path(respawn) .. "  " .. xyz((locate(respawn)))) end
			for i = 1, math.min(#spawns, MAX_SPAWNS) do
				local s = spawns[i]
				local pos, size = locate(s)
				local neutral = prop(s, "Neutral")
				put("SpawnLocation " .. path(s) .. "  pos=" .. xyz(pos) .. " size=" .. xyz(size) .. dtext(pos, origin)
					.. " enabled=" .. tostring(prop(s, "Enabled")) .. " neutral=" .. tostring(neutral)
					.. (neutral == false and (" teamColor=" .. tostring(enumName(prop(s, "TeamColor")))) or ""))
				ctx.breathe()
			end
			if #spawns > MAX_SPAWNS then put((#spawns - MAX_SPAWNS) .. " more SpawnLocations not listed") end
			if #spawns > 0 then ctx.finding(#spawns .. " SpawnLocation(s) in Workspace, see MAP: SPAWN POINTS") end
			if #spawnNamed > 0 then
				put("-- other objects with 'spawn' in the name (guess: may be NPC or item spawners)")
				local seen, n = {}, 0
				for _, s in ipairs(spawnNamed) do
					local key = path(prop(s, "Parent")) .. " / " .. tostring(prop(s, "Name")):gsub("%d+", "#")
					if not seen[key] then
						seen[key] = {inst = s, count = 1}
						n += 1
						seen[n] = key
					else
						seen[key].count += 1
					end
					ctx.breathe()
				end
				for i = 1, math.min(n, MAX_GUESS_SPAWN) do
					local g = seen[seen[i]]
					local pos = locate(g.inst)
					put(path(g.inst) .. "  [" .. tostring(prop(g.inst, "ClassName")) .. "]  pos=" .. xyz(pos) .. dtext(pos, origin)
						.. (g.count > 1 and ("  x" .. g.count .. " similar") or ""))
				end
				if n > MAX_GUESS_SPAWN then put((n - MAX_GUESS_SPAWN) .. " more groups not listed") end
			end
		end)

		-- ===== named places =====
		local shown = {}
		ctx.section("MAP: NAMED PLACES (guess: matched by name keyword)", function(put)
			local found = {}
			local function consider(list, rank)
				for _, inst in ipairs(list) do
					local w = placeWord(prop(inst, "Name"))
					if w and not humanoids[inst] then found[#found + 1] = {inst = inst, word = w, rank = rank, path = path(inst)} end
					ctx.breathe()
				end
			end
			consider(folders, 1)
			consider(models, 2)
			consider(parts, 3)
			table.sort(found, function(a, b)
				if a.rank ~= b.rank then return a.rank < b.rank end
				return a.path < b.path
			end)
			local names, count, extra = {}, 0, 0
			local groups = {}
			for _, f in ipairs(found) do
				ctx.breathe()
				local key = path(prop(f.inst, "Parent")) .. " / " .. tostring(prop(f.inst, "Name")):gsub("%d+", "#")
				groups[key] = (groups[key] or 0) + 1
				if shown[f.inst] then continue end
				if groups[key] > 12 or count >= MAX_PLACES then extra += 1 continue end
				count += 1
				shown[f.inst] = true
				local pos, size = locate(f.inst)
				put(f.path .. "  [" .. tostring(prop(f.inst, "ClassName")) .. ", '" .. f.word .. "']  pos=" .. xyz(pos)
					.. (size and (" size=" .. xyz(size)) or "") .. dtext(pos, origin) .. streamNote(f.inst))
				if #names < 8 then names[#names + 1] = tostring(prop(f.inst, "Name")) end
				-- a container's children are usually the individual places
				if f.rank < 3 then
					local listed = 0
					for _, c in ipairs(call(f.inst, "GetChildren") or {}) do
						if (isA(c, "BasePart") or isA(c, "Model") or isA(c, "Folder")) and not shown[c] and not characters[c] then
							-- only containers that group things, not the parts that make up one building
							if f.rank == 1 or placeWord(prop(c, "Name")) then
								if listed >= MAX_CHILDREN then put("    (more children not listed)") break end
								listed += 1
								shown[c] = true
								local p, s = locate(c)
								put("    " .. tostring(prop(c, "Name")) .. "  pos=" .. xyz(p) .. (s and (" size=" .. xyz(s)) or "") .. streamNote(c))
							end
						end
						ctx.breathe()
					end
				end
			end
			if extra > 0 then put(extra .. " more keyword matches not listed") end
			if count > 0 then
				ctx.finding("Possible named places (name keyword guess): " .. short(table.concat(names, ", "), 250))
			end
		end)

		-- ===== text shown in the world =====
		ctx.section("MAP: NAME LABELS IN THE WORLD (text on BillboardGui / SurfaceGui)", function(put)
			local seen, rows, order = {}, 0, {}
			for _, g in ipairs(guis) do
				ctx.breathe()
				local anchor = prop(g, "Adornee") or prop(g, "Parent")
				-- labels over players and NPCs are name tags, not places
				local skip, cur = false, anchor
				for _ = 1, 4 do
					if cur == nil or cur == ws then break end
					if humanoids[cur] or characters[cur] then skip = true break end
					cur = prop(cur, "Parent")
				end
				if skip or not anchor or not inWorld(anchor) then continue end
				local texts = {}
				for _, d in ipairs(call(g, "GetDescendants") or {}) do
					if #texts >= 3 then break end
					if isA(d, "TextLabel") or isA(d, "TextButton") then
						local t = prop(d, "Text")
						if type(t) == "string" and t:find("%a") then texts[#texts + 1] = short(t, 50) end
					end
				end
				if #texts > 0 then
					local key = table.concat(texts, " | ")
					if not seen[key] then
						seen[key] = {count = 1, anchor = anchor}
						order[#order + 1] = key
					else
						seen[key].count += 1
					end
				end
			end
			table.sort(order, function(a, b)
				if seen[a].count ~= seen[b].count then return seen[a].count < seen[b].count end
				return a < b
			end)
			for _, key in ipairs(order) do
				if rows >= MAX_LABELS then put((#order - rows) .. " more texts not listed") break end
				rows += 1
				local e = seen[key]
				local pos = locate(e.anchor)
				put("\"" .. key .. "\"  pos=" .. xyz(pos) .. dtext(pos, origin) .. "  on " .. path(e.anchor)
					.. (e.count > 1 and ("  x" .. e.count) or ""))
				ctx.breathe()
			end
		end)

		-- ===== landmark models =====
		ctx.section("MAP: LANDMARK MODELS (unique names, largest first)", function(put)
			-- models outside other models: whole buildings and set pieces
			local top, counts = {}, {}
			for _, m in ipairs(models) do
				ctx.breathe()
				if humanoids[m] then continue end
				local cur, nested = prop(m, "Parent"), false
				for _ = 1, MAX_PARENT do
					if cur == nil or cur == ws then break end
					if isA(cur, "Model") then nested = true break end
					cur = prop(cur, "Parent")
				end
				if not nested then
					local n = tostring(prop(m, "Name"))
					counts[n] = (counts[n] or 0) + 1
					top[#top + 1] = m
				end
			end
			local rows = {}
			for _, m in ipairs(top) do
				local n = tostring(prop(m, "Name"))
				if counts[n] <= 2 and n ~= "Model" and not shown[m] then
					local pos, size = locate(m)
					if pos then
						rows[#rows + 1] = {m = m, pos = pos, size = size, volume = size and size[1] * size[2] * size[3] or 0, path = path(m)}
					end
				end
				ctx.breathe()
			end
			table.sort(rows, function(a, b)
				if a.volume ~= b.volume then return a.volume > b.volume end
				return a.path < b.path
			end)
			for i = 1, math.min(#rows, MAX_LANDMARKS) do
				local r = rows[i]
				local mode = enumName(prop(r.m, "ModelStreamingMode"))
				put(r.path .. "  pos=" .. xyz(r.pos) .. (r.size and (" size=" .. xyz(r.size)) or "") .. dtext(r.pos, origin)
					.. ((mode ~= "?" and mode ~= "Default") and (" streaming=" .. mode) or "") .. streamNote(r.m))
				ctx.breathe()
			end
			if #rows > MAX_LANDMARKS then put((#rows - MAX_LANDMARKS) .. " more models not listed") end
			if measured >= MAX_MEASURE then put("(bounding box limit reached: some models show pivot only)") end
		end)

		-- ===== coordinates kept as data: these survive streaming =====
		local function position(v)
			local t = typeof(v)
			if t == "Vector3" then return vec(v) end
			if t == "CFrame" then return vec(prop(v, "Position")) end
			return nil
		end
		local function locationish(s)
			local l = tostring(s):lower()
			return placeWord(l) ~= nil or l:find("spawn", 1, true) ~= nil or l:find("warp", 1, true) ~= nil
		end
		ctx.section("MAP: COORDINATES STORED AS DATA (values and attributes, location-like names only)", function(put)
			local n, cut = 0, 0
			local function row(text)
				if n >= MAX_DATA then cut += 1 return end
				n += 1
				put(text)
			end
			for _, v in ipairs(dataValues) do
				local p = position(prop(v, "Value"))
				local full = path(v)
				if p and locationish(full) then row(full .. " = " .. xyz(p)) end
				ctx.breathe()
			end
			for _, h in ipairs(attrHolders) do
				local full
				local keys = {}
				for k in pairs(h[2]) do keys[#keys + 1] = tostring(k) end
				table.sort(keys)
				for _, k in ipairs(keys) do
					local p = position(h[2][k])
					if p then
						full = full or path(h[1])
						if locationish(full .. "." .. k) then row(full .. " @" .. k .. " = " .. xyz(p)) end
					end
				end
				ctx.breathe()
			end
			if cut > 0 then put(cut .. " more not listed") end
		end)

		ctx.section("MAP: COORDINATE LINES IN CLIENT SCRIPTS (guess: location keyword nearby)", function(put)
			if #ctx.sources == 0 then put("no decompiled sources, skipped") return end
			local NUM = "%s*%-?%d+%.?%d*%s*"
			local TRIPLE = "%(" .. NUM .. "," .. NUM .. "," .. NUM .. "[,%)]"
			local n, seen = 0, {}
			for _, s in ipairs(ctx.sources) do
				if n >= MAX_LINES then break end
				local src = s.source
				if not (src:find("Vector3.new", 1, true) or src:find("CFrame.new", 1, true)) then continue end
				local lineNo, prev1, prev2 = 0, "", ""
				for line in (src .. "\n"):gmatch("([^\n]*)\n") do
					lineNo += 1
					local hit = line:find("Vector3%.new" .. TRIPLE) or line:find("CFrame%.new" .. TRIPLE)
					if hit and n < MAX_LINES then
						local x, y, z = line:match("new%(%s*(%-?[%d%.]+)%s*,%s*(%-?[%d%.]+)%s*,%s*(%-?[%d%.]+)", hit)
						x, y, z = tonumber(x), tonumber(y), tonumber(z)
						-- small triples are offsets and sizes, not map positions
						local far = x and y and z and math.abs(x) + math.abs(y) + math.abs(z) >= 100
						if far and locationish(s.path .. " " .. prev2 .. " " .. prev1 .. " " .. line) then
							local text = short((line:gsub("^%s+", "")), 160)
							if not seen[text] then
								seen[text] = true
								n += 1
								put(s.path .. ":" .. lineNo .. "  " .. text)
							end
						end
					end
					prev2, prev1 = prev1, line
					if lineNo % 200 == 0 then ctx.breathe() end
				end
				ctx.breathe()
			end
			if n >= MAX_LINES then put("(line limit reached)") end
		end)
	end
end

do
	local MAX_INST, MAX_TIMERS, MAX_ROWS, MAX_LINES, MAX_HITS = 200000, 150, 40, 60, 4000
	local SAMPLE_GAP = 2

	local function set(s)
		local t = {}
		for w in s:gmatch("%S+") do t[w] = true end
		return t
	end
	-- whole words of a name (CamelCase / snake_case split), so "Train" does not match "rain"
	local SPAWNY = set("boss meteor meteorite comet airdrop supplydrop raid invasion weather storm blizzard eclipse bloodmoon " ..
		"event spawn spawner spawned rare legendary mythic mythical secret golden rainbow shiny mutation mutated merchant trader " ..
		"treasure chest crate egg wave sighting limited")
	local ANNOUNCE = set("announce announcement announcer notify notification notifier alert broadcast message globalmessage " ..
		"countdown timer restock warning banner")
	local TIMEY = set("time timer countdown next cooldown restock duration remaining until ends end starts start refresh respawn " ..
		"spawn event boss weather wave round phase intermission meteor raid")
	local VARIANT = set("rarity variant mutation type tier grade kind special quality")
	local PHRASES = {"spawned", "has appeared", "appeared", "incoming", "meteor", "boss", "airdrop", "event", "restock",
		"starts in", "starting in", "ends in", "next ", "legendary", "mythic", "invasion", "raid", "weather"}
	local SERVICES = {"Workspace", "ReplicatedStorage", "Lighting"}

	local wordMemo, memoSize = {}, 0
	local function words(name)
		local w = wordMemo[name]
		if w then return w end
		w = {}
		local s = tostring(name):sub(1, 80):gsub("(%l)(%u)", "%1 %2"):gsub("(%u)(%u%l)", "%1 %2")
		local prev
		for part in s:gmatch("%a+") do
			local low = part:lower()
			w[#w + 1] = low
			if #low > 3 and low:sub(-1) == "s" and low:sub(-2) ~= "ss" then w[#w + 1] = low:sub(1, -2) end
			if prev then w[#w + 1] = prev .. low end
			prev = low
		end
		if memoSize < 20000 then wordMemo[name] = w memoSize += 1 end
		return w
	end
	local function hit(name, dict)
		for _, w in ipairs(words(name)) do
			if dict[w] then return w end
		end
		return nil
	end

	local function prop(inst, key)
		local ok, v = pcall(function() return inst[key] end)
		if ok then return v end
		return nil
	end
	local function isA(inst, class)
		local ok, v = pcall(function() return inst:IsA(class) end)
		return ok and v == true
	end
	local function attrTable(inst)
		local ok, a = pcall(function() return inst:GetAttributes() end)
		return ok and type(a) == "table" and a or {}
	end
	local function childCount(inst)
		local ok, c = pcall(function() return inst:GetChildren() end)
		if not ok then return 0, {} end
		return #c, c
	end
	local function service(name)
		local ok, s = pcall(function() return game:GetService(name) end)
		return ok and s or nil
	end
	local function norm(name) return (tostring(name):gsub("%d+", "#")) end
	local function sortedKeys(t)
		local k = {}
		for key in pairs(t) do k[#k + 1] = key end
		table.sort(k, function(a, b) return tostring(a) < tostring(b) end)
		return k
	end
	local function hasPhrase(text)
		local low = text:lower()
		for _, p in ipairs(PHRASES) do
			if low:find(p, 1, true) then return true end
		end
		return false
	end
	local function clock(text)
		return text:find("%d+:%d%d") ~= nil or text:find("%d+%s*[hms]%s+%d+%s*[ms]") ~= nil
	end

	-- one pass over the instance list, everything else works from these buckets
	local function collect(ctx)
		local chars = {}
		local players = service("Players")
		if players then
			pcall(function()
				for _, p in ipairs(players:GetPlayers()) do
					if p.Character then chars[p.Character] = true end
				end
			end)
		end
		local inCharMemo = {}
		local function inChar(inst)
			local cur, depth = inst, 0
			local result = false
			while cur and depth < 12 do
				if chars[cur] then result = true break end
				if inCharMemo[cur] ~= nil then result = inCharMemo[cur] break end
				cur = prop(cur, "Parent")
				depth += 1
			end
			inCharMemo[inst] = result
			return result
		end

		local b = {timers = {}, labels = {}, named = {}, namedOrder = {}, containers = {}, containerOrder = {},
			humanoids = {}, folders = {}, timerOverflow = 0}
		local ws = service("Workspace")

		local function addTimer(inst, attr, value)
			local t = type(value)
			if t ~= "number" and t ~= "string" and t ~= "boolean" then return end
			if #b.timers >= MAX_TIMERS then b.timerOverflow += 1 return end
			b.timers[#b.timers + 1] = {inst = inst, attr = attr, first = value}
		end
		local function attrsOf(inst)
			for k, v in pairs(attrTable(inst)) do
				if hit(tostring(k), TIMEY) then addTimer(inst, k, v) end
			end
		end
		for _, name in ipairs(SERVICES) do
			local s = service(name)
			if s then attrsOf(s) end
		end

		local function classify(d)
			local class = prop(d, "ClassName")
			local name = tostring(prop(d, "Name"))
			local parent = prop(d, "Parent")
			if class == "TextLabel" or class == "TextButton" then
				local text = prop(d, "Text")
				if type(text) == "string" and text ~= "" and #b.labels < 200 and (clock(text) or hasPhrase(text)) then
					local p = ctx.path(d)
					if not p:find("StarterGui", 1, true) and not p:find("CoreGui", 1, true) then
						b.labels[#b.labels + 1] = {inst = d, first = text, path = p, name = name}
					end
				end
				return
			end
			if inChar(d) then return end
			attrsOf(d)
			if isA(d, "ValueBase") then
				if hit(name, TIMEY) or (parent and hit(tostring(prop(parent, "Name")), TIMEY)) then addTimer(d, nil, prop(d, "Value")) end
				return
			end
			if class == "Humanoid" then
				local hp = prop(d, "MaxHealth")
				if type(hp) == "number" and hp == hp and hp < math.huge then b.humanoids[#b.humanoids + 1] = {inst = d, hp = hp} end
				return
			end
			local isModel, isFolder = class == "Model", class == "Folder"
			if not (isModel or isFolder or isA(d, "BasePart")) or class == "SpawnLocation" or class == "Terrain" then return end
			local word = hit(name, SPAWNY)
			if word then
				-- keyed by the parent object: tostring(instance) is only its name
				local holder = b.named[parent or d]
				if not holder then holder = {} b.named[parent or d] = holder end
				local key = norm(name)
				local g = holder[key]
				if not g and #b.namedOrder < 600 then
					g = {inst = d, word = word, n = 0, rank = isFolder and 1 or (isModel and 2 or 3)}
					holder[key] = g
					b.namedOrder[#b.namedOrder + 1] = g
				end
				if g then g.n += 1 end
				if (isFolder or isModel) and #b.folders < 300 and (isFolder or word == "spawn" or word == "spawner" or word == "event") then
					b.folders[#b.folders + 1] = d
				end
			end
			if parent and ws and not isFolder and (isModel or parent == ws or prop(parent, "ClassName") == "Folder") then
				local c = b.containers[parent]
				if not c then
					if #b.containerOrder >= 2000 then return end
					c = {total = 0, names = {}, order = {}, attrs = {}}
					b.containers[parent] = c
					b.containerOrder[#b.containerOrder + 1] = parent
				end
				c.total += 1
				local key = norm(name)
				local g = c.names[key]
				if not g then
					g = {n = 0, first = d}
					c.names[key] = g
					c.order[#c.order + 1] = key
				end
				g.n += 1
				for k, v in pairs(attrTable(d)) do
					if hit(tostring(k), VARIANT) then
						local at = c.attrs[k]
						if not at then at = {total = 0, values = {}, distinct = 0} c.attrs[k] = at end
						at.total += 1
						local vk = tostring(v)
						local e = at.values[vk]
						if not e then
							if at.distinct < 40 then
								at.values[vk] = {n = 1, first = d}
								at.distinct += 1
							end
						else
							e.n += 1
						end
					end
				end
			end
		end

		for i = 1, math.min(#ctx.instances, MAX_INST) do
			pcall(classify, ctx.instances[i])
			ctx.breathe()
		end
		return b
	end

	local function readTimer(t)
		if t.attr then
			local a = attrTable(t.inst)
			return a[t.attr]
		end
		return prop(t.inst, "Value")
	end

	local function describeNumber(v)
		if type(v) == "number" and v > 1400000000 and v < 2500000000 then
			local d = math.floor(v - os.time())
			return d >= 0 and ("  (unix time, %ds from now)"):format(d) or ("  (unix time, %ds ago)"):format(-d)
		end
		return ""
	end

	local function timers(ctx, b)
		local waited = false
		if #b.timers > 0 or #b.labels > 0 then
			waited = pcall(function() task.wait(SAMPLE_GAP) end)
		end
		local moving = {}
		ctx.section("EVENTS: TIMERS AND EVENT STATE (two samples, " .. SAMPLE_GAP .. "s apart)", function(put)
			local rows = {}
			for _, t in ipairs(b.timers) do
				local now = readTimer(t)
				local changed = waited and now ~= t.first
				local tag = ""
				if changed and type(now) == "number" and type(t.first) == "number" then
					tag = now < t.first and "  COUNTING DOWN" or "  COUNTING UP"
				elseif changed then
					tag = "  CHANGED"
				end
				local label = ctx.path(t.inst) .. (t.attr and (" @" .. tostring(t.attr)) or " .Value")
				local line = label .. " = " .. ctx.short(t.first, 80) .. (changed and (" -> " .. ctx.short(now, 80)) or "")
					.. tag .. describeNumber(now)
				rows[#rows + 1] = {line = line, changed = changed}
				if changed and #moving < 6 then moving[#moving + 1] = label end
				ctx.breathe()
			end
			table.sort(rows, function(x, y)
				if x.changed ~= y.changed then return x.changed end
				return x.line < y.line
			end)
			for _, r in ipairs(rows) do put(r.line) end
			if b.timerOverflow > 0 then put("(" .. b.timerOverflow .. " more timer-like values not sampled)") end
			local n = 0
			for _, l in ipairs(b.labels) do
				if n >= MAX_ROWS then break end
				n += 1
				local now = prop(l.inst, "Text")
				put("text " .. l.path .. " = '" .. ctx.short(l.first, 100) .. "'"
					.. (now ~= nil and now ~= l.first and (" -> '" .. ctx.short(now, 100) .. "'") or ""))
			end
		end)
		if #moving > 0 then ctx.finding("Event timers/state that changed while watched: " .. table.concat(moving, ", ")) end
	end

	local function candidates(ctx, b)
		local rare, bosses = {}, {}
		ctx.section("EVENTS: BOSS AND RARE SPAWN CANDIDATES (guesses, check each)", function(put)
			put("-- rare variants: few among many similar siblings")
			local shown = 0
			for _, parent in ipairs(b.containerOrder) do
				if shown >= MAX_ROWS then break end
				local c = b.containers[parent]
				if c.total >= 10 then
					local biggest = 0
					for _, key in ipairs(c.order) do biggest = math.max(biggest, c.names[key].n) end
					local limit = math.max(1, math.floor(c.total * 0.03))
					if biggest >= 5 and #c.order <= math.max(3, c.total / 4) then
						for _, key in ipairs(c.order) do
							local g = c.names[key]
							if g.n <= limit and shown < MAX_ROWS then
								shown += 1
								local p = ctx.path(g.first)
								put(("name %s  %d of %d  attrs: %s"):format(p, g.n, c.total, ctx.short(ctx.attrs(g.first), 200)))
								if #rare < 6 then rare[#rare + 1] = p end
							end
						end
					end
					for _, k in ipairs(sortedKeys(c.attrs)) do
						local at = c.attrs[k]
						if at.total >= 10 and at.distinct >= 2 and at.distinct <= math.max(8, at.total / 4) then
							for _, v in ipairs(sortedKeys(at.values)) do
								local e = at.values[v]
								if e.n <= math.max(1, math.floor(at.total * 0.03)) and shown < MAX_ROWS then
									shown += 1
									local p = ctx.path(e.first)
									put(("attr %s=%s  %d of %d  e.g. %s"):format(tostring(k), ctx.short(v, 40), e.n, at.total, p))
									if #rare < 6 then rare[#rare + 1] = p .. " (" .. tostring(k) .. "=" .. ctx.short(v, 30) .. ")" end
								end
							end
						end
					end
				end
				ctx.breathe()
			end

			put("-- humanoids with far more MaxHealth than the rest")
			if #b.humanoids > 0 then
				local hp = {}
				for _, h in ipairs(b.humanoids) do hp[#hp + 1] = h.hp end
				table.sort(hp)
				local median = hp[math.ceil(#hp / 2)]
				table.sort(b.humanoids, function(x, y) return x.hp > y.hp end)
				local n = 0
				for _, h in ipairs(b.humanoids) do
					if n >= 15 or h.hp < math.max(median * 5, 500) then break end
					n += 1
					local owner = prop(h.inst, "Parent") or h.inst
					local p = ctx.path(owner)
					put(("%s  MaxHealth=%s (median %s)"):format(p, tostring(h.hp), tostring(median)))
					if #bosses < 5 then bosses[#bosses + 1] = p .. " hp=" .. tostring(h.hp) end
				end
			end

			put("-- names containing spawn/event words")
			table.sort(b.namedOrder, function(x, y)
				if x.rank ~= y.rank then return x.rank < y.rank end
				return x.n < y.n
			end)
			for i = 1, math.min(#b.namedOrder, MAX_ROWS) do
				local g = b.namedOrder[i]
				local a = ctx.attrs(g.inst)
				put(("[%s] %s  [%s]%s%s"):format(g.word, ctx.path(g.inst), tostring(prop(g.inst, "ClassName")),
					g.n > 1 and ("  x" .. g.n) or "", a ~= "" and ("  {" .. ctx.short(a, 160) .. "}") or ""))
				ctx.breathe()
			end
			if #b.namedOrder > MAX_ROWS then put("(" .. (#b.namedOrder - MAX_ROWS) .. " more name groups)") end
		end)
		if #rare > 0 then ctx.finding("Rare variants among siblings (possible rare spawns): " .. table.concat(rare, ", ")) end
		if #bosses > 0 then ctx.finding("High-health humanoids (possible bosses): " .. table.concat(bosses, ", ")) end
	end

	local function splitSources(ctx)
		local out, total = {}, 0
		for _, src in ipairs(ctx.sources or {}) do
			if type(src) == "table" and type(src.source) == "string" and total < 400000 then
				local lines = {}
				for line in (src.source .. "\n"):gmatch("([^\n]*)\n") do
					lines[#lines + 1] = #line > 400 and line:sub(1, 400) or line
					total += 1
					if total % 2000 == 0 then ctx.breathe() end
				end
				out[#out + 1] = {path = tostring(src.path), text = src.source, lines = lines}
			end
		end
		return out
	end

	local function esc(s) return (s:gsub("%W", "%%%0")) end
	local function writesText(line)
		return line:find("%.Text%s*=[^=]") ~= nil or line:find("DisplaySystemMessage", 1, true) ~= nil
			or line:find("ChatMakeSystemMessage", 1, true) ~= nil or line:find("SendNotification", 1, true) ~= nil
	end
	local function at(ctx, s, n) return s.path .. ":" .. n .. "  " .. ctx.short((s.lines[n]:gsub("^%s+", "")), 170) end

	local function remoteSection(ctx, scripts)
		local list = {}
		for _, r in ipairs(ctx.remotes or {}) do
			local name = tostring(prop(r, "Name"))
			local word = hit(name, ANNOUNCE) or hit(name, SPAWNY)
			if word then list[#list + 1] = {remote = r, name = name, word = word} end
			ctx.breathe()
		end
		local heard = {}
		ctx.section("EVENTS: ANNOUNCEMENT / SPAWN REMOTES (matched by name = guess) WITH THEIR HANDLERS", function(put)
			for i = 1, math.min(#list, MAX_ROWS) do
				local e = list[i]
				put(tostring(prop(e.remote, "ClassName")) .. "  " .. ctx.path(e.remote) .. "  [" .. e.word .. "]")
				local found = 0
				local quoted = "[\"']" .. esc(e.name) .. "[\"']"
				local field = "%." .. esc(e.name) .. "%f[^%w_]"
				for _, s in ipairs(scripts) do
					if found >= 4 then break end
					if s.text:find(e.name, 1, true) then
						local alias = {}
						for n, line in ipairs(s.lines) do
							if line:find(quoted) or line:find(field) then
								local a = line:match("local%s+([%a_][%w_]*)%s*=")
								if a then alias[a] = true end
							end
							local direct = (line:find(quoted) or line:find(field)) and line:find("OnClient", 1, true)
							local a = line:match("([%a_][%w_]*)%.OnClient")
							if found < 4 and (direct or (a and alias[a])) then
								found += 1
								put("    handler " .. at(ctx, s, n))
								local shownText = 0
								for m = n, math.min(n + 30, #s.lines) do
									-- stop at the next handler so its lines are not credited to this remote
									if m > n and s.lines[m]:find("OnClient", 1, true) then break end
									if shownText < 3 and writesText(s.lines[m]) then
										shownText += 1
										put("      text write within 30 lines  " .. at(ctx, s, m))
									end
								end
								if #heard < 6 then heard[#heard + 1] = e.name .. " @ " .. s.path .. ":" .. n end
							end
						end
					end
					ctx.breathe()
				end
				if found == 0 and #scripts > 0 then put("    (no OnClient handler resolved in client scripts)") end
			end
			if #list > MAX_ROWS then put("(" .. (#list - MAX_ROWS) .. " more matching remotes)") end
		end)
		if #heard > 0 then
			ctx.finding("Event/announcement remote handlers: " .. table.concat(heard, ", "))
		elseif #list > 0 then
			local names = {}
			for i = 1, math.min(#list, 8) do names[#names + 1] = list[i].name end
			ctx.finding(#list .. " remotes named like events/announcements (guess): " .. table.concat(names, ", "))
		end
	end

	local function folderSection(ctx, b, scripts)
		ctx.section("EVENTS: FOLDERS THAT RECEIVE SPAWNS", function(put)
			put("-- containers named like spawn/event holders (name match = guess)")
			for i = 1, math.min(#b.folders, MAX_ROWS) do
				local f = b.folders[i]
				local n, kids = childCount(f)
				local names, seen = {}, {}
				for _, k in ipairs(kids) do
					local name = norm(prop(k, "Name"))
					if not seen[name] and #names < 6 then
						seen[name] = true
						names[#names + 1] = name
					end
				end
				put(ctx.path(f) .. "  children=" .. n .. (n == 0 and " (empty now)" or ("  e.g. " .. table.concat(names, ", "))))
				ctx.breathe()
			end
			put("-- client scripts that react to new objects")
			local count = 0
			for _, s in ipairs(scripts) do
				if count >= MAX_LINES then break end
				if s.text:find("Added", 1, true) then
					local defs = {}
					for n, line in ipairs(s.lines) do
						local var = line:match("local%s+([%a_][%w_]*)%s*=")
						if var then defs[var] = n end
						local recv = line:match("([%w_%.%[%]\"'%(%):]-)[%.:]ChildAdded")
							or line:match("([%w_%.%[%]\"'%(%):]-)[%.:]DescendantAdded")
						local tag = line:match("GetInstanceAddedSignal%s*%(%s*[\"']([^\"']+)[\"']")
						if (recv or tag) and count < MAX_LINES then
							local first = recv and recv:match("^([%a_][%w_]*)")
							local def = first and defs[first] and s.lines[defs[first]]
							local context = (recv or tag) .. " " .. (def or "")
							if tag or context:lower():find("workspace", 1, true) or hit(context, SPAWNY) then
								count += 1
								put(at(ctx, s, n) .. (def and defs[first] ~= n and ("   where " .. ctx.short((def:gsub("^%s+", "")), 120)) or ""))
							end
						end
					end
				end
				ctx.breathe()
			end
			if #scripts == 0 then put("(no decompiled sources)") end
		end)
	end

	local function textSection(ctx, b, scripts)
		local first
		ctx.section("EVENTS: SCRIPT LINES THAT WRITE EVENT / TIMER TEXT", function(put)
			if #scripts == 0 then put("no decompiled sources, cannot link UI text to code") return end
			local count, done = 0, {}
			local function emit(s, n, why)
				local key = s.path .. ":" .. n
				if done[key] or count >= MAX_LINES then return end
				done[key] = true
				count += 1
				if not first then first = key end
				put(why .. at(ctx, s, n))
			end
			-- 1) code that writes into the event/timer labels seen on screen
			local seenName, asked = {}, 0
			for _, l in ipairs(b.labels) do
				local name = l.name
				if asked >= 25 or count >= MAX_LINES then break end
				if not seenName[name] and name ~= "TextLabel" and name ~= "TextButton" and #name > 2 then
					seenName[name] = true
					asked += 1
					local ref = "%f[%w_]" .. esc(name) .. "%f[^%w_]"
					local per = 0
					for _, s in ipairs(scripts) do
						if s.text:find(name, 1, true) then
							local alias = {}
							for n, line in ipairs(s.lines) do
								if line:find(ref) then
									local a = line:match("local%s+([%a_][%w_]*)%s*=")
									if a then alias[a] = true end
								end
								local target = line:match("([%a_][%w_]*)%.Text%s*=[^=]")
								if target and per < 4 and (target == name or alias[target]) then
									per += 1
									emit(s, n, "label '" .. name .. "' (" .. l.path .. ")  ")
								end
							end
						end
						ctx.breathe()
					end
				end
			end
			-- 2) message strings about spawns/events
			local hits = 0
			for _, s in ipairs(scripts) do
				if count >= MAX_LINES or hits >= MAX_HITS then break end
				for n, line in ipairs(s.lines) do
					if line:find("[\"'`]") and (writesText(line) or line:find("Notif") or line:find("Announce")
						or line:lower():find("spawned", 1, true) or line:lower():find("has appeared", 1, true)) then
						for literal in line:gmatch("[\"'`]([^\"'`]+)[\"'`]") do
							if literal:find(" ", 1, true) and hasPhrase(literal) then
								hits += 1
								emit(s, n, "message  ")
								break
							end
						end
					end
				end
				ctx.breathe()
			end
		end)
		if first then ctx.finding("Event/timer UI text is written in client code, first hit " .. first) end
	end

	PARTS["events"] = function(ctx)
		local b = collect(ctx)
		timers(ctx, b)
		candidates(ctx, b)
		local scripts = splitSources(ctx)
		remoteSection(ctx, scripts)
		folderSection(ctx, b, scripts)
		textSection(ctx, b, scripts)
	end
end

do
	-- input bindings (keyboard, mouse, gamepad, touch) -> actions -> remotes. Reads text and properties only.
	local MAX_FILES, MAX_BYTES, MAX_FILE = 2500, 12000000, 900000
	local MAX_BINDS, MAX_ROWS, MAX_LIVE, MAX_DEPTH = 1500, 400, 200, 3

	local SIGNALS = {
		InputBegan = "input", InputEnded = "input", InputChanged = "input", KeyDown = "mousekey", KeyUp = "mousekey",
		JumpRequest = "any", TouchTap = "any", TouchTapInWorld = "any", TouchSwipe = "any", TouchPinch = "any",
		TouchLongPress = "any", TouchStarted = "any", TouchEnded = "any", TouchMoved = "any", TouchPan = "any",
		Button1Down = "any", Button1Up = "any", Button2Down = "any", Button2Up = "any", WheelForward = "any", WheelBackward = "any",
		Activated = "button", Deactivated = "button", MouseButton1Click = "button", MouseButton1Down = "button",
		MouseButton1Up = "button", MouseButton2Click = "button", MouseButton2Down = "button",
		Pressed = "any", Released = "any", StateChanged = false, Triggered = "button",
	}
	local TRIGGERS = {"Input", "BindAction", "BindCoreAction", "Activated", "MouseButton", "Button1", "Button2", "KeyDown", "KeyUp",
		"Enum.KeyCode", "Touch", "Triggered", "Pressed", "JumpRequest", "Wheel"}

	local function short(s, n)
		s = tostring(s):gsub("%s+", " ")
		if #s > n then s = s:sub(1, n) .. "..." end
		return s
	end

	-- same length as src, with comment and string contents blanked, so patterns only see code
	local function mask(ctx, src)
		local out, last, i, n = {}, 1, 1, 0
		local function blank(a, b) -- a..b inclusive
			if b < a then return end
			out[#out + 1] = src:sub(last, a - 1)
			out[#out + 1] = (src:sub(a, b):gsub("[^\n]", " "))
			last = b + 1
		end
		while true do
			local k = src:find("[-\"'`%[]", i)
			if not k then break end
			local c = src:sub(k, k)
			if c == "-" then
				if src:sub(k + 1, k + 1) == "-" then
					local eq = src:match("^%[(=*)%[", k + 2)
					local stop
					if eq then
						local _, e = src:find("]" .. eq .. "]", k + 2, true)
						stop = e or #src
					else
						stop = (src:find("\n", k, true) or (#src + 1)) - 1
					end
					blank(k, stop)
					i = stop + 1
				else
					i = k + 1
				end
			elseif c == "[" then
				local eq = src:match("^%[(=*)%[", k)
				if eq then
					local s, e = src:find("]" .. eq .. "]", k + 2, true)
					blank(k + 2 + #eq, (s or (#src + 1)) - 1)
					i = (e or #src) + 1
				else
					i = k + 1
				end
			else
				local j = k + 1
				while true do
					local q = src:find("[\\\n" .. c .. "]", j)
					if not q then j = #src + 1 break end
					if src:sub(q, q) == "\\" then j = q + 2 else j = q break end
				end
				blank(k + 1, math.min(j - 1, #src))
				i = j + 1
			end
			n += 1
			if n % 200 == 0 then ctx.breathe() end
		end
		out[#out + 1] = src:sub(last)
		return table.concat(out)
	end

	local EXPR_BEFORE = {["="] = true, ["("] = true, [","] = true, ["{"] = true, ["["] = true, ["+"] = true, ["*"] = true,
		["/"] = true, ["<"] = true, [">"] = true, ["."] = true}
	local EXPR_WORD = {["return"] = true, ["and"] = true, ["or"] = true, ["not"] = true}

	-- block structure: functions and if-chains with exact byte ranges
	local function parse(ctx, f)
		if f.funcs then return f end
		local m = mask(ctx, f.src)
		local funcs, chains, stack, byName = {}, {}, {}, {}
		local pos, count, exprIf = 1, 0, 0
		while true do
			local s, e, w = m:find("([%a_][%w_]*)", pos)
			if not s then break end
			pos = e + 1
			local prev = s > 1 and m:sub(s - 1, s - 1) or ""
			if prev ~= "." and prev ~= ":" or m:sub(s - 2, s - 2) == "." then
				if w == "function" then
					local name, params = m:match("^%s*([%w_%.:]*)%s*(%b())", e + 1)
					if name == "" or not name then
						name = m:sub(math.max(1, s - 120), s - 1):match("([%w_%.]+)%s*=%s*$")
					end
					local fn = {kind = "function", start = s, stop = #m, name = name, params = params}
					funcs[#funcs + 1] = fn
					stack[#stack + 1] = fn
					if name then
						local last = name:match("([%w_]+)$")
						if last then byName[last] = byName[last] or fn end
					end
				elseif w == "do" or w == "repeat" then
					stack[#stack + 1] = {kind = w}
				elseif w == "if" then
					local p = s - 1
					while p > 0 and m:find("^%s", p) do p -= 1 end
					local ch = p > 0 and m:sub(p, p) or ""
					local word = m:sub(math.max(1, p - 6), p):match("([%a_]+)$")
					local isExpr = EXPR_BEFORE[ch] or (word and EXPR_WORD[word])
					if isExpr then
						exprIf += 1
					else
						local chain = {kind = "if", start = s, stop = #m, branches = {{cond = e + 1}}}
						chains[#chains + 1] = chain
						stack[#stack + 1] = chain
					end
				elseif exprIf > 0 and (w == "then" or w == "elseif" or w == "else") then
					-- belongs to an if-expression (which has no "end"); its "else" closes it
					if w == "else" then exprIf -= 1 end
				elseif w == "then" or w == "elseif" or w == "else" then
					local top = stack[#stack]
					if top and top.kind == "if" then
						local b = top.branches[#top.branches]
						if w == "then" then
							if b.cond and not b.body then b.condEnd, b.body = s - 1, e + 1 end
						elseif b.body then
							if not b.bodyEnd then b.bodyEnd = s - 1 end
							if w == "elseif" then top.branches[#top.branches + 1] = {cond = e + 1}
							else top.branches[#top.branches + 1] = {body = e + 1} end
						end
					end
				elseif w == "end" or w == "until" then
					local top = table.remove(stack)
					if top then
						top.stop = e
						if top.kind == "if" then
							local b = top.branches[#top.branches]
							if b.body and not b.bodyEnd then b.bodyEnd = s - 1 end
						end
					end
				end
			end
			count += 1
			if count % 1500 == 0 then ctx.breathe() end
		end
		local nl, at = {}, 1
		while true do
			local k = m:find("\n", at, true)
			if not k then break end
			nl[#nl + 1] = k
			at = k + 1
		end
		f.m, f.funcs, f.chains, f.byName, f.nl = m, funcs, chains, byName, nl
		ctx.breathe()
		return f
	end

	local function lineOf(f, pos)
		local lo, hi = 1, #f.nl + 1
		while lo < hi do
			local mid = (lo + hi) // 2
			if f.nl[mid] >= pos then hi = mid else lo = mid + 1 end
		end
		return lo
	end

	local function at(f, pos) return f.path .. ":" .. lineOf(f, pos) end

	-- argument ranges of the call whose "(" is at open
	local function args(f, open)
		local m, list, depth, from, i = f.m, {}, 0, open + 1, open + 1
		local limit = math.min(#m, open + 20000)
		while i <= limit do
			local k = m:find("[%(%)%[%]{},fdie]", i)
			if not k or k > limit then break end
			local c = m:sub(k, k)
			if c == "(" or c == "[" or c == "{" then depth += 1
			elseif c == ")" or c == "]" or c == "}" then
				if depth == 0 then list[#list + 1] = {from, k - 1} return list end
				depth -= 1
			elseif c == "," then
				if depth == 0 then list[#list + 1] = {from, k - 1} from = k + 1 end
			elseif c == "f" and m:find("^function%f[^%w_]", k) and not m:find("^[%w_]", k - 1) then
				-- jump over a whole inline function so its commas and ends do not count
				for _, fn in ipairs(f.funcs) do
					if fn.start == k then k = fn.stop break end
				end
			end
			i = k + 1
		end
		return list
	end

	local function text(f, r) return (f.src:sub(r[1], r[2]):match("^%s*(.-)%s*$")) end

	-- the expression that ends right before position p (receiver of a :Method call)
	local function receiver(f, p)
		local m, i, depth = f.m, p - 1, 0
		local low = math.max(1, p - 250)
		while i >= low do
			local c = m:sub(i, i)
			if c == ")" or c == "]" then depth += 1
			elseif c == "(" or c == "[" then
				if depth == 0 then break end
				depth -= 1
			elseif depth == 0 and not c:find("^[%w_%.:]") then break end
			i -= 1
		end
		return f.src:sub(i + 1, p - 1)
	end

	local function lastName(expr)
		local lit
		for _, s in expr:gmatch("([\"'])([^\"'\n]-)%1") do lit = s end
		if lit then return lit end
		return expr:match("([%a_][%w_]*)%s*$")
	end

	local function remoteName(st, f, recv, pos)
		local name = lastName(recv)
		if recv:find("^[%a_][%w_]*$") then
			-- local variable: take the closest earlier assignment
			local found
			local p = 1
			while true do
				local s, e = f.m:find("%f[%w_]" .. recv .. "%s*=%f[^=]", p)
				if not s or s > pos then break end
				found, p = e, e + 1
			end
			if found then
				local rhs = f.src:sub(found + 1, (f.src:find("\n", found + 1, true) or (#f.src + 1)) - 1)
				rhs = rhs:gsub("%s*%-%-.*$", ""):gsub("[;%s]+$", "")
				name = lastName((rhs:gsub("%)+$", ""))) or name
			end
		end
		if not name then return short(recv, 60) .. " (name unresolved)" end
		if st.known[name] then return name end
		return name .. " (name not among replicated remotes: " .. short(recv, 50) .. ")"
	end

	local function remoteCalls(ctx, st, f)
		if f.calls then return f.calls end
		local calls, p = {}, 1
		while #calls < 800 do
			local s, e, method = f.m:find("[:%.]%s*(%a+Server)%s*%(", p)
			if not s then break end
			p = e + 1
			if method == "FireServer" or method == "InvokeServer" then
				calls[#calls + 1] = {pos = s, label = remoteName(st, f, receiver(f, s), s) .. " :" .. method .. " @" .. at(f, s)}
				ctx.breathe()
			end
		end
		-- wrapper libraries: Something.Fire("RemoteName", ...) where the literal is a real remote name
		p = 1
		while #calls < 1000 do
			local s, e, verb = f.m:find("[:%.]([%a_]*)%s*%(%s*[\"']", p)
			if not s then break end
			p = e + 1
			if verb:find("Fire") and verb ~= "FireServer" or verb:find("Invoke") and verb ~= "InvokeServer" or verb:find("^Send") then
				local lit = f.src:match("^([^\"'\n]*)", e + 1)
				if lit and st.known[lit] then
					calls[#calls + 1] = {pos = s, label = lit .. " (guess: via wrapper " .. verb .. ") @" .. at(f, s)}
				end
			end
			ctx.breathe()
		end
		f.calls = calls
		return calls
	end

	-- remotes called inside [a,b], following local functions and required modules
	local function reach(ctx, st, f, a, b, depth, seen, out)
		for _, c in ipairs(remoteCalls(ctx, st, f)) do
			if c.pos >= a and c.pos <= b and not out[c.label] and #out < 12 then
				out[c.label] = true
				out[#out + 1] = c.label
			end
		end
		if depth >= MAX_DEPTH then return out end
		if not f.requires then
			f.requires = {}
			for var, expr in f.src:gmatch("local%s+([%a_][%w_]*)%s*=%s*require%s*(%b())") do
				local mod = lastName(expr:sub(2, -2):gsub("%)+$", ""))
				if mod and st.modules[mod] then f.requires[var] = st.modules[mod] end
			end
		end
		local body = f.m:sub(a, b)
		local n = 0
		for prefix, name in body:gmatch("([%a_]?[%w_]*[%.:]?)%f[%w_]([%a_][%w_]*)%s*%(") do
			local target
			local owner, sep = prefix:match("^([%a_][%w_]*)([%.:])$")
			if owner and f.requires[owner] then
				target = parse(ctx, f.requires[owner])
			elseif prefix == "" or (owner == "self" and sep) then
				target = f
			end
			local fn = target and target.byName[name]
			if fn and not seen[fn] and not (target == f and fn.start >= a and fn.stop <= b) then
				seen[fn] = true
				reach(ctx, st, target, fn.start, fn.stop, depth + 1, seen, out)
			end
			n += 1
			if n > 200 then break end
		end
		ctx.breathe()
		return out
	end

	local function reached(ctx, st, f, a, b)
		return reach(ctx, st, f, a, b, 0, {}, {})
	end

	-- handler argument -> byte range and description
	local function handler(f, r)
		local m = f.m
		local s = m:find("%S", r[1])
		if not s or s > r[2] then return nil end
		if m:find("^function%f[^%w_]", s) then
			for _, fn in ipairs(f.funcs) do
				if fn.start == s then return fn.start, fn.stop, "inline function" end
			end
		end
		local t = text(f, r)
		local name = t:match("^[%a_][%w_%.:]*$") and t:match("([%w_]+)$")
		local fn = name and f.byName[name]
		if fn then return fn.start, fn.stop, t end
		return nil, nil, short(t, 50)
	end

	local function join(list, empty)
		if not list or #list == 0 then return empty or "no remote call visible" end
		return table.concat(list, " ; ")
	end

	local function enclosingBranch(f, pos)
		local best, bchain, bi
		for _, chain in ipairs(f.chains) do
			if chain.start > pos then break end
			if chain.stop >= pos then
				for i, b in ipairs(chain.branches) do
					if b.cond and b.condEnd and pos >= b.cond and pos <= b.condEnd then best, bchain, bi = b, chain, i end
				end
			end
		end
		return best, bchain, bi
	end

	local function addBind(st, rec)
		if #st.binds >= MAX_BINDS then st.dropped += 1 return end
		st.binds[#st.binds + 1] = rec
	end

	-- one row per key tested inside an input handler
	local function keysInHandler(ctx, st, f, a, b, signal, kind)
		local found = {}
		local function hit(key, pos)
			if #found < 60 then found[#found + 1] = {key = key, pos = pos} end
		end
		local p = a
		while true do
			local s, e, group, item = f.m:find("Enum%.(%a+)%.([%w_]+)", p)
			if not s or s > b then break end
			p = e + 1
			if group == "KeyCode" then hit(item, s)
			elseif group == "UserInputType" then hit("UserInputType." .. item, s) end
		end
		if kind == "mousekey" then
			p = a
			while true do
				local s, e = f.m:find("==%s*[\"']", p)
				if not s or s > b then break end
				p = e + 1
				local lit = f.src:match("^([^\"'\n]*)", e + 1)
				if lit and #lit <= 12 then hit("'" .. lit .. "'", s) end
			end
		end
		local done, rows = {}, 0
		for _, h in ipairs(found) do
			local br, chain = enclosingBranch(f, h.pos)
			local from, to, note = nil, nil, ""
			if br and br.body then
				local cond = f.src:sub(br.cond, br.condEnd)
				local rel = h.pos - br.cond
				local negated = cond:sub(1, rel):find("~=%s*$") ~= nil
				local body = f.m:sub(br.body, br.bodyEnd or br.body)
				if negated and body:find("^%s*return") then
					from, to, note = chain.stop + 1, b, " (after early return)"
				else
					from, to = br.body, br.bodyEnd or chain.stop
				end
			else
				local nxt = f.m:match("^Enum%.%a+%.[%w_]+%s*%]%s*=%s*()function", h.pos)
				if nxt then
					for _, fn in ipairs(f.funcs) do
						if fn.start == nxt then from, to = fn.start, fn.stop end
					end
				end
				if not from then from, to, note = a, b, " (whole handler, key not in an if)" end
			end
			local id = h.key .. ":" .. from
			if not done[id] then
				done[id] = true
				rows += 1
				st.claimed[f.path .. ":" .. h.pos] = true
				addBind(st, {key = h.key, how = signal .. note, where = at(f, h.pos), file = f.path, remotes = reached(ctx, st, f, from, to)})
			end
		end
		return rows
	end

	local function scanFile(ctx, st, f)
		parse(ctx, f)
		local m = f.m
		-- ContextActionService
		local p = 1
		while true do
			local s, e, method = m:find("[:%.](Bind%a*Action%a*)%s*%(", p)
			if not s then break end
			p = e + 1
			if method == "BindAction" or method == "BindActionAtPriority" or method == "BindCoreAction" or method == "BindCoreActionAtPriority" then
				local list = args(f, e - #(m:sub(s, e):match("%(%s*$") or "(") + 1)
				if #list >= 3 then
					local nameExpr = text(f, list[1])
					local name = nameExpr:match("^[\"'](.*)[\"']$") or nameExpr
					local first = method:find("AtPriority") and 5 or 4
					local inputs = {}
					for i = first, math.min(#list, first + 11) do
						inputs[#inputs + 1] = (text(f, list[i]):gsub("Enum%.KeyCode%.", ""):gsub("Enum%.", ""))
					end
					local a, b, desc = handler(f, list[2])
					local rem = a and reached(ctx, st, f, a, b) or {}
					local touch = text(f, list[3])
					st.actions[name] = st.actions[name] or {remotes = rem, where = at(f, s)}
					if a then
						for q in m:sub(a, b):gmatch("()Enum%.%a+%.") do st.claimed[f.path .. ":" .. (a + q - 1)] = true end
					end
					for _, r in ipairs(list) do
						for q in m:sub(r[1], r[2]):gmatch("()Enum%.%a+%.") do st.claimed[f.path .. ":" .. (r[1] + q - 1)] = true end
					end
					addBind(st, {key = #inputs > 0 and short(table.concat(inputs, "/"), 80) or "(no inputs listed)",
						how = method .. " '" .. short(name, 40) .. "' touchButton=" .. short(touch, 20) .. " handler=" .. short(desc or "?", 40),
						where = at(f, s), file = f.path, remotes = rem, unresolved = not a})
				end
			end
			ctx.breathe()
		end
		-- signal connections
		p = 1
		while true do
			local s, e, signal, how = m:find("[%.:]([%a%d_]+)%s*:%s*([%a]+)%s*%(", p)
			if not s then break end
			p = s + 1
			local kind = SIGNALS[signal]
			if kind and (how == "Connect" or how == "connect" or how == "Once" or how == "ConnectParallel") then
				local list = args(f, e)
				if list[1] then
					local a, b, desc = handler(f, list[1])
					local from = short(receiver(f, s), 90)
					local label = from .. "." .. signal
					if not a then
						addBind(st, {key = kind == "button" and "button/tap" or signal, how = label .. " -> " .. (desc or "?") .. " (handler not found)",
							where = at(f, s), file = f.path, remotes = {}, unresolved = true, button = kind == "button"})
					else
						local rows = 0
						if kind == "input" or kind == "mousekey" then rows = keysInHandler(ctx, st, f, a, b, label, kind) end
						if rows == 0 then
							addBind(st, {key = kind == "button" and "button/tap" or signal, how = label, where = at(f, s), file = f.path,
								remotes = reached(ctx, st, f, a, b), button = kind == "button"})
						end
					end
				end
			end
			ctx.breathe()
		end
		-- key constants outside any handler found above (keybind tables, IsKeyDown polling)
		p = 1
		while #st.consts < 600 do
			local s, e, group, item = m:find("Enum%.(%a+)%.([%w_]+)", p)
			if not s then break end
			p = e + 1
			if group == "KeyCode" and item ~= "Unknown" and not st.claimed[f.path .. ":" .. s] then
				local a = (f.src:sub(1, s):match(".*\n()")) or 1
				local b = f.src:find("\n", s, true) or (#f.src + 1)
				local rem
				local br, chain = enclosingBranch(f, s)
				if br and br.body then rem = reached(ctx, st, f, br.body, br.bodyEnd or chain.stop) end
				st.consts[#st.consts + 1] = {key = item, where = at(f, s), line = short(f.src:sub(a, b - 1):match("^%s*(.-)%s*$"), 110), remotes = rem}
			end
			ctx.breathe()
		end
	end

	local function liveActions(ctx, st, put)
		local ok, all = pcall(function() return game:GetService("ContextActionService"):GetAllBoundActionInfo() end)
		if not ok or type(all) ~= "table" then put("GetAllBoundActionInfo not available") return 0 end
		local names = {}
		for name in pairs(all) do names[#names + 1] = tostring(name) end
		table.sort(names)
		local stock, shown = {}, 0
		for _, name in ipairs(names) do
			local info = all[name]
			if name:find("^Rbx") or name:find("^move%a+Action$") or name == "jumpAction" or name:find("^BaseCamera") then
				stock[#stock + 1] = name
			elseif shown < MAX_LIVE and type(info) == "table" then
				shown += 1
				local inputs = {}
				for _, v in pairs(type(info.inputTypes) == "table" and info.inputTypes or {}) do
					inputs[#inputs + 1] = (tostring(v):gsub("Enum%.KeyCode%.", ""):gsub("Enum%.", ""))
				end
				table.sort(inputs)
				local src = st.actions[name]
				put(short(name, 60) .. "  inputs=" .. table.concat(inputs, "/") .. "  touchButton=" .. tostring(info.createTouchButton)
					.. (info.title and ("  title='" .. short(info.title, 30) .. "'") or "")
					.. (info.priorityLevel and ("  priority=" .. tostring(info.priorityLevel)) or "")
					.. (src and ("  bound at " .. src.where .. " -> " .. join(src.remotes)) or "  (no BindAction with this name in sources)"))
			end
			ctx.breathe()
		end
		if #stock > 0 then put("probably Roblox defaults (guess by name): " .. short(table.concat(stock, ", "), 400)) end
		return shown
	end

	local function actionInstances(ctx, put)
		local n, more = 0, 0
		for _, d in ipairs(ctx.instances or {}) do
			local ok, class = pcall(function() return d.ClassName end)
			if ok and (class == "InputAction" or class == "InputBinding") then
				if n >= MAX_LIVE then
					more += 1
				else
					n += 1
					local bits = {}
					local props = class == "InputAction" and {"Type", "Enabled"} or {"KeyCode", "UIButton", "Up", "Down", "Left", "Right"}
					for _, k in ipairs(props) do
						local okv, v = pcall(function() return d[k] end)
						if okv and v ~= nil then
							local s = tostring(v)
							if k == "UIButton" then s = ctx.path(v) end
							if not s:find("Unknown$") then bits[#bits + 1] = k .. "=" .. short(s:gsub("Enum%.", ""), 100) end
						end
					end
					put(class .. "  " .. ctx.path(d) .. "  " .. table.concat(bits, " "))
				end
			end
			ctx.breathe()
		end
		if more > 0 then put(more .. " more not listed") end
		return n
	end

	PARTS["input"] = function(ctx)
		local st = {binds = {}, consts = {}, claimed = {}, actions = {}, known = {}, modules = {}, dropped = 0, errors = {}}
		for _, r in ipairs(ctx.remotes or {}) do
			local ok, name = pcall(function() return r.Name end)
			if ok then st.known[name] = true end
			ctx.breathe()
		end
		local files, seenSrc, bytes, skipped = {}, {}, 0, 0
		for _, s in ipairs(ctx.sources or {}) do
			local path = tostring(s.path)
			if type(s.source) == "string" and not seenSrc[s.source]
				and not (path:find("PlayerModule") or path:find("RbxCharacterSounds") or path:find("CorePackages") or path:find("CmdrClient")) then
				seenSrc[s.source] = true
				path = path:gsub("^ReplicatedStorage%.", "RS."):gsub("^Players%.[^%.]+%.", "")
				local f = {path = path, name = s.name, src = s.source}
				files[#files + 1] = f
				if s.class == "ModuleScript" and s.name and not st.modules[s.name] then st.modules[s.name] = f end
			end
			ctx.breathe()
		end
		local scanned = 0
		for _, f in ipairs(files) do
			local wanted = false
			for _, t in ipairs(TRIGGERS) do
				if f.src:find(t, 1, true) then wanted = true break end
			end
			if wanted then
				if scanned >= MAX_FILES or bytes + #f.src > MAX_BYTES or #f.src > MAX_FILE then
					skipped += 1
				else
					scanned += 1
					bytes += #f.src
					local ok, err = pcall(scanFile, ctx, st, f)
					if not ok and #st.errors < 5 then st.errors[#st.errors + 1] = f.path .. ": " .. short(err, 160) end
				end
			end
			ctx.breathe()
		end

		local keyRows, byKey, order, buttons = {}, {}, {}, {}
		for _, b in ipairs(st.binds) do
			if #b.remotes > 0 then
				if b.button then
					buttons[#buttons + 1] = b
				else
					if not byKey[b.key] then byKey[b.key] = {} order[#order + 1] = b.key end
					table.insert(byKey[b.key], b)
					keyRows[#keyRows + 1] = b
				end
			end
		end
		table.sort(order)

		ctx.section("INPUT: KEY / BUTTON -> REMOTE (static, from client scripts)", function(put)
			if #(ctx.sources or {}) == 0 then put("no decompiled sources, static analysis skipped") return end
			put(("-- %d scripts with input code, %d bindings; remotes are what the handler branch can call, conditions not evaluated"):format(scanned, #st.binds))
			put("-- keyboard / mouse / gamepad / touch")
			local n = 0
			for _, key in ipairs(order) do
				for _, b in ipairs(byKey[key]) do
					n += 1
					if n <= MAX_ROWS then put(key .. " -> " .. join(b.remotes) .. "   [bound " .. b.where .. ", " .. short(b.how, 110) .. "]") end
				end
			end
			if n == 0 then put("(no key binding with a visible remote call)") end
			if n > MAX_ROWS then put((n - MAX_ROWS) .. " more not listed") end
			put("-- on-screen buttons / tool and prompt activation")
			for i = 1, math.min(#buttons, MAX_ROWS) do
				local b = buttons[i]
				put(b.how .. " -> " .. join(b.remotes) .. "   [" .. b.where .. "]")
			end
			if #buttons == 0 then put("(none with a visible remote call)") end
			if #buttons > MAX_ROWS then put((#buttons - MAX_ROWS) .. " more not listed") end
			if skipped > 0 then put(skipped .. " scripts skipped by size limits") end
			if st.dropped > 0 then put(st.dropped .. " bindings over the cap were dropped") end
			for _, e in ipairs(st.errors) do put("parse error " .. e) end
		end)

		if #(ctx.sources or {}) > 0 then
			ctx.section("INPUT: BINDINGS WITH NO VISIBLE REMOTE (client-side or indirect)", function(put)
				local rows = {}
				for _, b in ipairs(st.binds) do
					if #b.remotes == 0 and not (b.button and not b.unresolved) then
						rows[#rows + 1] = b.key .. "  " .. short(b.how, 130) .. "  [" .. b.where .. "]"
					end
				end
				for i = 1, math.min(#rows, MAX_ROWS) do put(rows[i]) end
				if #rows > MAX_ROWS then put((#rows - MAX_ROWS) .. " more not listed") end
			end)
			ctx.section("INPUT: OTHER KEYCODE USES (keybind tables, IsKeyDown)", function(put)
				for i = 1, math.min(#st.consts, MAX_ROWS) do
					local c = st.consts[i]
					put(c.key .. "  " .. c.where .. "  " .. c.line .. ((c.remotes and #c.remotes > 0) and ("  -> " .. join(c.remotes)) or ""))
				end
				if #st.consts > MAX_ROWS then put((#st.consts - MAX_ROWS) .. " more not listed") end
			end)
		end

		local live = 0
		ctx.section("INPUT: ACTIONS BOUND RIGHT NOW (ContextActionService)", function(put)
			local ok, uis = pcall(function() return game:GetService("UserInputService") end)
			if ok and uis then
				local bits = {}
				for _, k in ipairs({"KeyboardEnabled", "MouseEnabled", "TouchEnabled", "GamepadEnabled"}) do
					local okv, v = pcall(function() return uis[k] end)
					if okv and v ~= nil then bits[#bits + 1] = k .. "=" .. tostring(v) end
				end
				if #bits > 0 then put("this device: " .. table.concat(bits, " ")) end
			end
			live = liveActions(ctx, st, put)
		end)

		local objects = 0
		ctx.section("INPUT: INPUTACTION INSTANCES", function(put) objects = actionInstances(ctx, put) end)

		if #keyRows > 0 then
			local top = {}
			for _, key in ipairs(order) do
				if #top >= 8 then break end
				local r = byKey[key][1].remotes[1]
				top[#top + 1] = key .. " -> " .. (r:match("^(.-) :%a+Server @") or r:match("^(.-) @") or r)
			end
			ctx.finding("Input -> remote (static): " .. short(table.concat(top, "; "), 400) .. " (" .. #keyRows .. " bindings)")
		end
		if #buttons > 0 then ctx.finding(#buttons .. " button/tool activation handlers reach a remote (see INPUT section)") end
		if live > 0 then ctx.finding(live .. " game actions bound in ContextActionService right now") end
		if objects > 0 then ctx.finding(objects .. " InputAction/InputBinding instances") end
	end
end

do
	-- Read only: walks PlayerGui, reads decompiled text, and lists existing connections when the executor allows it.
	local MAX_BUTTONS, MAX_TREE, MAX_PER_GUI, MAX_KIDS, MAX_DEPTH = 800, 3000, 350, 40, 14
	local MAX_LINES, MAX_SITES = 400000, 1500
	local EVENTS = {"Activated", "MouseButton1Click", "MouseButton1Down", "MouseButton1Up", "MouseButton2Click", "TouchTap"}
	local EVENT_SET = {FocusLost = true}
	for _, e in ipairs(EVENTS) do EVENT_SET[e] = true end
	local GENERIC = {TextButton = true, ImageButton = true, Button = true, TextBox = true, Frame = true}
	local CATS = {
		{"main menu", {"mainmenu", "menu", "titlescreen", "lobby", "intro", "startscreen"}},
		{"character creation", {"creat", "customi", "character", "avatar", "appearance", "wardrobe", "charselect", "slot"}},
		{"confirm dialog", {"confirm", "dialog", "dialogue", "prompt", "popup", "modal", "areyousure", "warning"}},
		{"notification", {"notif", "toast", "alert", "announce"}},
	}

	local function prop(o, k)
		local ok, v = pcall(function() return o[k] end)
		if ok then return v end
		return nil
	end
	local function isA(o, c)
		local ok, v = pcall(function() return o:IsA(c) end)
		return ok and v == true
	end
	local function kids(o)
		local ok, v = pcall(function() return o:GetChildren() end)
		return ok and v or {}
	end

	------------------------------------------------------------------ live tree
	local function buildTree(ctx, gui)
		local buttons, roots, count = {}, {}, 0
		local function walk(inst, parent, depth)
			count += 1
			if count > 60000 then return nil end
			local node = {inst = inst, name = tostring(prop(inst, "Name")), class = tostring(prop(inst, "ClassName")), parent = parent, kids = {}}
			node.segs = {}
			if parent then for i, s in ipairs(parent.segs) do node.segs[i] = s end end
			node.segs[#node.segs + 1] = node.name
			local shown = true
			if isA(inst, "GuiObject") then shown = prop(inst, "Visible") ~= false
			elseif isA(inst, "LayerCollector") then shown = prop(inst, "Enabled") ~= false end
			node.shown = shown
			node.visible = shown and (not parent or parent.visible)
			node.button = isA(inst, "GuiButton")
			node.box = isA(inst, "TextBox")
			if node.box or isA(inst, "TextLabel") or isA(inst, "TextButton") then
				local t = prop(inst, "Text")
				if type(t) == "string" and t ~= "" then node.text = ctx.short(t, 80) end
				if node.box then
					local h = prop(inst, "PlaceholderText")
					if type(h) == "string" and h ~= "" then node.hint = ctx.short(h, 50) end
				end
			end
			node.nButtons = node.button and 1 or 0
			node.useful = node.button or node.box or node.text ~= nil
			if depth < 30 then
				for _, c in ipairs(kids(inst)) do
					local k = walk(c, node, depth + 1)
					if k then
						node.kids[#node.kids + 1] = k
						node.nButtons += k.nButtons
						node.useful = node.useful or k.useful
					end
				end
			end
			table.sort(node.kids, function(a, b) return a.name < b.name end)
			if node.button and #buttons < MAX_BUTTONS then buttons[#buttons + 1] = node end
			ctx.breathe()
			return node
		end
		for _, c in ipairs(kids(gui)) do
			local n = walk(c, nil, 1)
			if n then roots[#roots + 1] = n end
		end
		table.sort(roots, function(a, b)
			local x, y = tonumber(prop(a.inst, "DisplayOrder")) or 0, tonumber(prop(b.inst, "DisplayOrder")) or 0
			if x ~= y then return x > y end
			return a.name < b.name
		end)
		return roots, buttons
	end

	local function dotted(node) return table.concat(node.segs, ".") end
	local function subtreeTexts(node, out, max)
		if #out >= max then return out end
		if node.text then out[#out + 1] = "'" .. node.text .. "'" end
		for _, k in ipairs(node.kids) do subtreeTexts(k, out, max) end
		return out
	end
	local function label(node)
		local s = node.name .. " [" .. node.class .. "]"
		if node.text then s = s .. " '" .. node.text .. "'"
		elseif node.button then
			local t = subtreeTexts(node, {}, 3)
			if #t > 0 then s = s .. " label=" .. table.concat(t, " ") end
		end
		if node.hint then s = s .. " placeholder='" .. node.hint .. "'" end
		return s
	end

	------------------------------------------------------------------ script text
	-- "a.b:WaitForChild('c')['d']" -> root identifier and a list of steps, or nil if not a plain path
	local function parsePath(expr)
		local root, pos = expr:match("^%s*([%a_][%w_]*)()")
		if not root then return nil end
		local steps = {}
		while true do
			local a, p = expr:match("^%s*%.%s*([%a_][%w_]*)()", pos)
			if not a then a, p = expr:match("^%s*%[%s*\"([^\"]*)\"%s*%]()", pos) end
			if not a then a, p = expr:match("^%s*%[%s*'([^']*)'%s*%]()", pos) end
			if a then
				steps[#steps + 1] = a
				pos = p
			else
				local method, args, q = expr:match("^%s*:%s*([%a_]+)%s*(%b())()", pos)
				if not method then break end
				local arg = args:match("^%(%s*[\"']([^\"']*)[\"']")
				if method == "WaitForChild" or method == "FindFirstChild" then
					steps[#steps + 1] = arg or "*"
				elseif method == "GetService" and arg then
					steps[#steps + 1] = arg
				elseif method == "FindFirstChildOfClass" or method == "FindFirstChildWhichIsA" or method == "FindFirstAncestorOfClass" then
					steps[#steps + 1] = arg == "PlayerGui" and "PlayerGui" or "*"
				else
					return nil
				end
				pos = q
			end
		end
		if not expr:match("^%s*;?%s*$", pos) then return nil end
		return root, steps
	end

	-- drop everything up to PlayerGui / StarterGui: what is left is relative to the live PlayerGui
	local function anchor(segs, anchored)
		for i, s in ipairs(segs) do
			if s == "PlayerGui" or s == "StarterGui" then
				local out = {}
				for j = i + 1, #segs do out[#out + 1] = segs[j] end
				return {segs = out, anchored = true}
			end
		end
		return {segs = segs, anchored = anchored}
	end

	local function resolve(expr, aliases, scriptSegs)
		local root, steps = parsePath(expr)
		if not root then return nil end
		local base, anchored, deep = {}, false, false
		if root == "script" then
			for i, s in ipairs(scriptSegs.segs) do base[i] = s end
			anchored = scriptSegs.anchored
		elseif aliases[root] then
			local al = aliases[root]
			for i, s in ipairs(al.segs) do base[i] = s end
			anchored, deep = al.anchored, al.deep
		elseif root ~= "game" and #steps == 0 then
			return nil
		end
		for _, s in ipairs(steps) do
			if s == "Parent" then
				if #base > 0 then table.remove(base) else anchored = false end
			elseif s == "LocalPlayer" then
				base[#base + 1] = "LocalPlayer"
			else
				base[#base + 1] = s
			end
		end
		local r = anchor(base, anchored)
		r.deep = deep
		return r
	end

	-- the longest path expression that ends the given text
	local function tail(prefix)
		if #prefix > 240 then prefix = prefix:sub(-240) end
		local from = 1
		while true do
			local s = prefix:find("[%a_][%w_]*", from)
			if not s then return nil end
			local sub = prefix:sub(s)
			local before = s > 1 and prefix:sub(s - 1, s - 1) or ""
			if not before:match("[%w_%.:]") and parsePath(sub) then return sub end
			local _, e = prefix:find("^[%a_][%w_]*", s)
			from = e + 1
		end
	end

	-- remote calls made inside the block that starts at line i
	local function bodyCalls(lines, i, aliases, scriptSegs)
		local out = {}
		local indent = #(lines[i]:match("^%s*"))
		local last = i
		if not lines[i]:match("%f[%a]end%f[%A][%s%);,]*$") then
			for j = i + 1, math.min(#lines, i + 80) do
				local l = lines[j]
				if l:match("%S") and #(l:match("^%s*")) <= indent and l:match("^%s*end%f[%A]") then last = j break end
				last = j
			end
		end
		-- locals declared inside the block, without touching the caller's table
		local inner = setmetatable({}, {__index = aliases})
		for j = i, last do
			local l = lines[j]
			local var, value = l:match("^%s*local%s+([%a_][%w_]*)%s*=%s*(.-)%s*;?%s*$")
			if var then inner[var] = resolve(value, inner, scriptSegs) or false end
			local s, _, method = l:find(":(%a+Server)%s*%(")
			if s and (method == "FireServer" or method == "InvokeServer") then
				local expr = tail(l:sub(1, s - 1))
				local r = expr and resolve(expr, inner, scriptSegs)
				local name = r and r.segs[#r.segs] or expr or "?"
				out[#out + 1] = name .. ":" .. method .. " @" .. j
				if #out >= 3 then break end
			end
		end
		return out
	end

	local function scanScripts(ctx, wanted)
		local sites, notes, mentions = {}, {}, {}
		local total = 0
		for _, src in ipairs(ctx.sources or {}) do
			local text = src.source
			if type(text) == "string" and total < MAX_LINES
				and (text:find("onnect", 1, true) or text:find("otif") or text:find("onfirm") or text:find("rompt")) then
				local path = tostring(src.path):gsub("^Players%.[^%.]+%.PlayerGui", "PlayerGui")
				local segs = {}
				for s in path:gmatch("[^%.]+") do segs[#segs + 1] = s end
				local scriptSegs = anchor(segs, false)
				local lines = string.split(text, "\n")
				local aliases, funcs = {}, {}
				for i, line in ipairs(lines) do
					total += 1
					if total >= MAX_LINES then break end
					if i % 500 == 0 then ctx.breathe() end
					if #line < 600 then
						local fname, params = line:match("function%s+([%w_%.:]+)%s*(%b())")
						if not fname then fname, params = line:match("([%a_][%w_]*)%s*=%s*function%s*(%b())") end
						if not params then params = line:match("function%s*(%b())") end
						if params then
							for p in params:gmatch("[%a_][%w_]*") do aliases[p] = nil end
						end
						if fname then
							funcs[fname] = i
							local low = fname:lower()
							if (low:find("notif") or low:find("confirm") or low:find("prompt") or low:find("dialog") or low:find("popup") or low:find("toast")) and #notes < 150 then
								notes[#notes + 1] = {kind = "function " .. fname .. (params or ""), where = path .. ":" .. i}
							end
						end
						if line:find("SetCore", 1, true) and (line:find("SendNotification", 1, true) or line:find("MakeSystemMessage", 1, true)) and #notes < 150 then
							notes[#notes + 1] = {kind = "SetCore notification: " .. ctx.short(line:match("^%s*(.-)%s*$"), 120), where = path .. ":" .. i}
						end

						local var, expr = line:match("^%s*local%s+([%a_][%w_]*)%s*=%s*(.-)%s*;?%s*$")
						if not var then var, expr = line:match("^%s*([%a_][%w_]*)%s*=%s*(.-)%s*;?%s*$") end
						if var and not expr:find("^function") then aliases[var] = resolve(expr, aliases, scriptSegs) end

						local v1, v2, iter = line:match("^%s*for%s+([%a_][%w_]*)%s*,%s*([%a_][%w_]*)%s+in%s+(.-)%s+do%f[%A]")
						if v1 then
							local inner = iter:match("^i?pairs%s*%((.*)%)$") or iter:match("^next%s*,%s*(.*)$") or iter
							local base, how = inner:match("^(.-):(Get%a+)%(%)%s*$")
							aliases[v1], aliases[v2] = nil, nil
							if how == "GetChildren" or how == "GetDescendants" then
								local r = resolve(base, aliases, scriptSegs)
								if r and #r.segs > 0 then
									local s = {}
									for k, x in ipairs(r.segs) do s[k] = x end
									s[#s + 1] = "*"
									aliases[v2] = {segs = s, anchored = r.anchored, deep = how == "GetDescendants"}
								end
							end
						end

						local from = 1
						while #sites < MAX_SITES do
							local s, e, event = line:find("%.%s*([%a%d]+)%s*:%s*[Cc]onnect%s*%(", from)
							if not s then break end
							from = e + 1
							if EVENT_SET[event] then
								local receiver = tail(line:sub(1, s - 1))
								local rest = line:sub(e + 1)
								local site = {event = event, where = path .. ":" .. i, expr = receiver or ctx.short(line:sub(1, s - 1), 80),
									ref = receiver and resolve(receiver, aliases, scriptSegs)}
								local named = rest:match("^%s*([%a_][%w_%.]*)%s*%)")
								local at = i
								if named and funcs[named] then
									at = funcs[named]
									site.fn = named .. " @" .. at
								end
								site.calls = bodyCalls(lines, at, aliases, scriptSegs)
								sites[#sites + 1] = site
							end
						end
						for name in line:gmatch("[%.\"']([%a_][%w_]*)") do
							if wanted[name] then
								local m = mentions[name]
								if not m then m = {} mentions[name] = m end
								if #m < 2 and m[#m] ~= path .. ":" .. i then m[#m + 1] = path .. ":" .. i end
							end
						end
					end
				end
				ctx.breathe()
			end
		end
		return sites, notes, mentions
	end

	-- rank: 4 full path, 3 partial path, 2 name only, 1 loop over a container. nil = no match
	local function matchRef(ref, segs)
		local want = ref.segs
		local i, j, literal, wild = #want, #segs, 0, false
		while i > 0 do
			if want[i] == "*" then
				wild = true
				i -= 1
				if j < 1 then return nil end
				j -= 1
				if ref.deep and i > 0 then
					while j > 0 and segs[j] ~= want[i] do j -= 1 end
				end
			else
				if segs[j] ~= want[i] then return nil end
				literal += 1
				i -= 1
				j -= 1
			end
		end
		if literal == 0 then return nil end
		if wild then return 1, literal end
		if ref.anchored and j == 0 then return 4, literal end
		if ref.anchored then return nil end
		return literal >= 2 and 3 or 2, literal
	end

	local RANK = {"guess: loop over container", "guess: name only", "path suffix", "full path"}

	local function attach(sites, buttons, ctx)
		local byName = {}
		for _, b in ipairs(buttons) do byName[b.name] = (byName[b.name] or 0) + 1 end
		for _, site in ipairs(sites) do
			if site.ref then
				local best, bestLit, hits = 0, 0, {}
				for _, b in ipairs(buttons) do
					local rank, lit = matchRef(site.ref, b.segs)
					if rank and (rank > best or (rank == best and lit > bestLit)) then best, bestLit, hits = rank, lit, {b}
					elseif rank and rank == best and lit == bestLit then hits[#hits + 1] = b end
				end
				for _, b in ipairs(hits) do
					local how = RANK[best]
					if best == 2 and byName[b.name] > 1 then how = how .. ", " .. byName[b.name] .. " buttons share it" end
					b.static = b.static or {}
					if #b.static < 6 then b.static[#b.static + 1] = {site = site, how = how, rank = best} end
					site.used = true
				end
				ctx.breathe()
			end
		end
		for _, b in ipairs(buttons) do
			if b.static then table.sort(b.static, function(x, y) return x.rank > y.rank end) end
		end
	end

	local function runtime(ctx, buttons)
		local ok, gc = pcall(function() return getconnections end)
		if not ok or type(gc) ~= "function" then return false, 0 end
		local found = 0
		for _, b in ipairs(buttons) do
			for _, ev in ipairs(EVENTS) do
				pcall(function()
					local n = 0
					for _, c in ipairs(gc(b.inst[ev])) do
						local good, src, line, name = pcall(function() return debug.info(c.Function, "sln") end)
						if good and src and src ~= "[C]" then
							b.live = b.live or {}
							src = tostring(src):gsub("Players%.[^%.]+%.PlayerGui", "PlayerGui")
							b.live[#b.live + 1] = ev .. " -> " .. src .. ":" .. tostring(line) .. (name and name ~= "" and (" " .. name) or "")
							found += 1
							n += 1
							if n >= 3 then break end
						end
					end
				end)
			end
			ctx.breathe()
		end
		return true, found
	end

	local function brief(b)
		if b.live then return "  -> " .. b.live[1]:match("%-> (.*)$") .. " (runtime)" end
		if b.static then
			local h = b.static[1]
			return "  -> " .. h.site.where .. (h.rank < 4 and (" (" .. h.how .. ")") or "") .. (#b.static > 1 and (" +" .. (#b.static - 1)) or "")
		end
		return ""
	end

	local function category(node)
		local low = node.name:lower():gsub("[%s_%-]", "")
		for _, c in ipairs(CATS) do
			for _, w in ipairs(c[2]) do
				if low:find(w, 1, true) then return c[1], "name has '" .. w .. "'" end
			end
		end
		local yes, no, sure = false, false, false
		for _, k in ipairs(node.kids) do
			local t = (subtreeTexts(k, {}, 1)[1] or ""):lower()
			if k.button and (t == "'yes'" or t == "'confirm'" or t == "'accept'") then yes = true end
			if k.button and (t == "'no'" or t == "'cancel'" or t == "'decline'") then no = true end
			if t:find("are you sure", 1, true) then sure = true end
		end
		if sure or (yes and no) then return "confirm dialog", sure and "text 'are you sure'" or "yes/no button pair" end
		return nil
	end

	PARTS["ui"] = function(ctx)
		local gui
		pcall(function() gui = game:GetService("Players").LocalPlayer:FindFirstChildOfClass("PlayerGui") end)
		if not gui then
			ctx.section("UI TREE (visible ScreenGuis)", function(put) put("no PlayerGui readable") end)
			return
		end
		local roots, buttons = buildTree(ctx, gui)
		local wanted = {}
		for _, b in ipairs(buttons) do if not GENERIC[b.name] then wanted[b.name] = true end end
		local okScan, sites, notes, mentions = pcall(scanScripts, ctx, wanted)
		local scanError
		if not okScan then scanError, sites, notes, mentions = tostring(sites), {}, {}, {} end
		attach(sites, buttons, ctx)
		local hasRuntime, nLive = runtime(ctx, buttons)

		local used = 0
		local function tree(put, node, depth, budget, all)
			if used >= MAX_TREE or budget.n >= MAX_PER_GUI then budget.cut = true return end
			local pad = string.rep("  ", depth)
			if not node.shown and not all then
				if node.useful then
					put(pad .. "(hidden) " .. node.name .. " [" .. node.class .. "] buttons=" .. node.nButtons .. " texts=" .. table.concat(subtreeTexts(node, {}, 4), " "))
					used += 1
					budget.n += 1
				end
				return
			end
			if not node.useful then return end
			put(pad .. (node.shown and "" or "(hidden) ") .. label(node) .. (node.button and brief(node) or ""))
			used += 1
			budget.n += 1
			if depth >= MAX_DEPTH then return end
			local listed, skipped = 0, 0
			for _, k in ipairs(node.kids) do
				if k.useful then
					if listed >= MAX_KIDS then skipped += 1
					else
						listed += 1
						tree(put, k, depth + 1, budget, all)
					end
				end
			end
			if skipped > 0 then put(pad .. "  ... " .. skipped .. " more siblings not listed") end
			ctx.breathe()
		end

		ctx.section("UI TREE (visible ScreenGuis; paths are under PlayerGui)", function(put)
			local off = {}
			for _, r in ipairs(roots) do
				if r.shown then
					if r.useful then
						put("## " .. r.name .. "  DisplayOrder=" .. tostring(prop(r.inst, "DisplayOrder") or "?") .. " buttons=" .. r.nButtons)
						local budget = {n = 0}
						tree(put, r, 1, budget, false)
						if budget.cut then put("  (tree cut)") end
					end
				else
					off[#off + 1] = r.name .. "(" .. r.nButtons .. ")"
				end
			end
			if #off > 0 then put("disabled ScreenGuis (button count): " .. ctx.short(table.concat(off, ", "), 900)) end
		end)

		ctx.section("UI BUTTON HANDLERS (script:line per button)", function(put)
			put("getconnections: " .. (hasRuntime and "used (runtime line = where the function is defined, engine numbering)" or "not available, static text only"))
			put("static lines refer to the decompiled text" .. (#(ctx.sources or {}) == 0 and "; NO decompiled sources in this run" or ""))
			if scanError then put("script scan failed: " .. scanError) end
			local ordered, none = {}, {}
			for _, visibleFirst in ipairs({true, false}) do
				for _, b in ipairs(buttons) do if (b.visible == true) == visibleFirst then ordered[#ordered + 1] = b end end
			end
			for _, b in ipairs(ordered) do
				local mention = mentions[b.name]
				if b.live or b.static or mention then
					put((b.visible and "" or "(hidden) ") .. dotted(b) .. (b.text and (" '" .. b.text .. "'") or ""))
					for _, l in ipairs(b.live or {}) do put("    runtime " .. l) end
					for _, h in ipairs(b.static or {}) do
						local s = h.site
						put("    " .. s.event .. " " .. s.where .. " [" .. h.how .. "]" .. (s.fn and (" handler " .. s.fn) or "")
							.. (#s.calls > 0 and (" calls in body: " .. table.concat(s.calls, ", ")) or ""))
					end
					if not b.live and not b.static then put("    name mentioned at " .. table.concat(mention, ", ") .. " (guess)") end
				else
					none[#none + 1] = b
				end
				ctx.breathe()
			end
			if #none > 0 then
				put("-- no handler found (" .. #none .. ")")
				ctx.grouped(none, dotted, put)
			end
			if #buttons >= MAX_BUTTONS then put("(button list capped at " .. MAX_BUTTONS .. ")") end
		end)

		local screens = {}
		local function classify(node, parentCat)
			if #screens >= 40 then return end
			local cat, why
			if node.useful and (isA(node.inst, "GuiObject") or isA(node.inst, "LayerCollector")) and not node.button then
				cat, why = category(node)
			end
			if cat and cat ~= parentCat then screens[#screens + 1] = {node = node, cat = cat, why = why} end
			for _, k in ipairs(node.kids) do classify(k, cat or parentCat) end
		end
		for _, r in ipairs(roots) do classify(r, nil) end

		ctx.section("UI MENU / CREATION / CONFIRM / NOTIFICATION SCREENS (guess by name or text, hidden included)", function(put)
			used = 0
			for _, s in ipairs(screens) do
				put("## " .. s.cat .. " (guess: " .. s.why .. "): " .. dotted(s.node) .. (s.node.visible and "  visible" or "  hidden"))
				tree(put, s.node, 1, {n = MAX_PER_GUI - 80}, true)
			end
		end)

		ctx.section("UI NOTIFY / CONFIRM CODE AND UNMATCHED CLICK HANDLERS", function(put)
			for i = 1, #notes do put(notes[i].where .. "  " .. notes[i].kind) end
			local n = 0
			for _, s in ipairs(sites) do
				if not s.used and n < 200 then
					n += 1
					put("unmatched " .. s.where .. "  " .. ctx.short(s.expr, 80) .. "." .. s.event
						.. (#s.calls > 0 and ("  calls " .. table.concat(s.calls, ", ")) or ""))
				end
			end
		end)

		if #buttons > 0 then
			local mapped = 0
			for _, b in ipairs(buttons) do if b.live or b.static then mapped += 1 end end
			ctx.finding(("UI: %d buttons, %d with a handler line found (%d runtime connections)"):format(#buttons, mapped, nLive))
		end
		if #screens > 0 then
			local list = {}
			for i = 1, math.min(#screens, 8) do list[i] = screens[i].cat .. "=" .. dotted(screens[i].node) end
			ctx.finding("UI screens (guess): " .. ctx.short(table.concat(list, "; "), 400))
		end
	end
end

do
	-- character lifecycle: identity of a "life", death/respawn/new-life calls, readiness, late fields. Read only.
	local MAX_FIELDS = 120   -- snapshot lines per subject
	local MAX_REMOTES = 30
	local MAX_SITES = 6      -- call sites per remote
	local MAX_SIGNAL = 12    -- lines per signal kind
	local MAX_WAITS = 60

	-- whole words only, so "Die" does not hit "Audio" and "age" does not hit "Damage"
	local ID_WORDS = {id = 1, uid = 1, uuid = 1, guid = 1, life = 1, lives = 1, slot = 1, age = 1, ages = 1, born = 1, birth = 1,
		birthday = 1, stage = 1, trait = 1, traits = 1, generation = 1, gen = 1, seed = 1, species = 1, gender = 1,
		created = 1, spawn = 1, spawned = 1, death = 1, deaths = 1, dead = 1, alive = 1, died = 1, health = 1, loaded = 1,
		loading = 1, ready = 1, newborn = 1, baby = 1, adult = 1, elder = 1, parent = 1, mother = 1, father = 1,
		family = 1, rebirth = 1, rebirths = 1, years = 1, year = 1, character = 1}
	local CALL_WORDS = {reset = 1, respawn = 1, die = 1, died = 1, death = 1, spawn = 1, life = 1, reincarnate = 1,
		reincarnation = 1, rebirth = 1, revive = 1, wipe = 1, restart = 1, play = 1, character = 1, born = 1, birth = 1,
		loadcharacter = 1, newlife = 1, suicide = 1, kill = 1, menu = 1, avatar = 1, age = 1, slot = 1}
	local SIGNALS = {
		{"ResetButtonCallback", "reset button override"},
		{"BreakJoints", "BreakJoints"},
		{"Enum.HumanoidStateType.Dead", "Dead state"},
		{".Died", "Humanoid.Died"},
		{"CharacterAdded", "CharacterAdded"},
		{"CharacterAppearanceLoaded", "CharacterAppearanceLoaded"},
		{"CharacterRemoving", "CharacterRemoving"},
		{"LoadCharacter", "LoadCharacter"},
		{"ResetOnSpawn", "ResetOnSpawn"},
		{"game.Loaded", "game.Loaded"},
		{"game:IsLoaded", "game:IsLoaded"},
	}
	local VERBS = {"FireServer", "InvokeServer", ":Fire(", ":Send(", ":Invoke(", ":Call("}

	local function words(name)
		local s = tostring(name):gsub("(%l)(%u)", "%1 %2"):gsub("(%u)(%u%l)", "%1 %2"):lower()
		local out = {}
		for w in s:gmatch("%a+") do out[#out + 1] = w end
		return out
	end
	local function matches(name, set)
		local w = words(name)
		for i, a in ipairs(w) do
			if set[a] then return true end
			if w[i + 1] and set[a .. w[i + 1]] then return true end
		end
		return false
	end

	local function prop(inst, name)
		if inst == nil then return nil end
		local ok, v = pcall(function() return inst[name] end)
		if ok then return v end
		return nil
	end
	local function list(inst, method)
		if inst == nil then return {} end
		local ok, v = pcall(function() return inst[method](inst) end)
		return ok and type(v) == "table" and v or {}
	end
	local function clean(line)
		return (line:gsub("%s*%-%- upvalues.*$", ""):gsub("^%s+", ""):gsub("%s+$", ""))
	end

	PARTS["lifecycle"] = function(ctx)
		local players, lp, others = nil, nil, {}
		pcall(function() players = game:GetService("Players") end)
		lp = prop(players, "LocalPlayer")
		local n = 0
		for _, p in ipairs(list(players, "GetPlayers")) do
			if p ~= lp then n = n + 1 others[#others + 1] = {label = "P" .. n, player = p} end
		end

		-- usernames are left out of every path
		local names = {}
		local function hide(name, label)
			if type(name) == "string" and name ~= "" then names[#names + 1] = {name, label} end
		end
		hide(prop(lp, "Name"), "ME")
		for _, o in ipairs(others) do hide(prop(o.player, "Name"), o.label) end
		local function mask(text)
			for _, e in ipairs(names) do
				local pat = e[1]:gsub("%W", "%%%0")
				text = text:gsub("%f[%w_]" .. pat .. "%f[^%w_]", e[2])
			end
			return text
		end
		local function path(inst) return mask(ctx.path(inst)) end

		local function attrTable(inst)
			if inst == nil then return {} end
			local ok, a = pcall(function() return inst:GetAttributes() end)
			return ok and type(a) == "table" and a or {}
		end

		-- every attribute and value object on a player or character, as field -> {value, path}
		local function fields(root, prefix, out)
			if root == nil then return out end
			local function take(inst, rel)
				for k, v in pairs(attrTable(inst)) do
					out[prefix .. rel .. "@" .. tostring(k)] = {value = mask(ctx.short(v, 60)), path = path(inst), name = tostring(k)}
				end
				local class = prop(inst, "ClassName")
				if type(class) == "string" and class:find("Value$") then
					out[prefix .. rel .. "(" .. class .. ")"] = {value = mask(ctx.short(prop(inst, "Value"), 60)), path = path(inst),
						name = tostring(prop(inst, "Name"))}
				end
			end
			take(root, "")
			local count = 0
			local function walk(inst, rel, depth)
				for _, c in ipairs(list(inst, "GetChildren")) do
					local class = prop(c, "ClassName")
					if count < 1500 and class ~= "PlayerGui" and class ~= "PlayerScripts" then
						count = count + 1
						local r = rel .. "/" .. mask(tostring(prop(c, "Name")))
						take(c, r)
						if depth < 4 then walk(c, r, depth + 1) end
						ctx.breathe()
					end
				end
			end
			walk(root, "", 1)
			return out
		end

		local function sortedKeys(t)
			local keys = {}
			for k in pairs(t) do keys[#keys + 1] = k end
			table.sort(keys)
			return keys
		end

		local char = prop(lp, "Character")
		local hum
		for _, c in ipairs(list(char, "GetChildren")) do
			if prop(c, "ClassName") == "Humanoid" then hum = c break end
		end
		local mine = fields(char, "character", fields(lp, "player", {}))

		ctx.section("LIFECYCLE: SNAPSHOT (compare with a later run / a new life)", function(put)
			if not lp then put("no LocalPlayer") return end
			local function snap(k, v) put("SNAP " .. k .. " = " .. tostring(v)) end
			pcall(function() snap("os.time", os.time()) end)
			snap("game.PlaceId", prop(game, "PlaceId"))
			snap("game.PlaceVersion", prop(game, "PlaceVersion"))
			snap("game.JobId", prop(game, "JobId"))
			snap("Players.CharacterAutoLoads", prop(players, "CharacterAutoLoads"))
			snap("Players.RespawnTime", prop(players, "RespawnTime"))
			if not char then
				put("no character right now (dead or not spawned): character fields are missing from this run")
			else
				snap("character.path", path(char))
				snap("character.parent", path(prop(char, "Parent")))
				local children = {}
				for _, c in ipairs(list(char, "GetChildren")) do
					children[#children + 1] = mask(tostring(prop(c, "Name"))) .. ":" .. tostring(prop(c, "ClassName"))
					if #children >= 60 then break end
				end
				table.sort(children)
				snap("character.children", table.concat(children, " "))
				if hum then
					for _, k in ipairs({"Health", "MaxHealth", "BreakJointsOnDeath", "RequiresNeck", "DisplayDistanceType"}) do
						snap("humanoid." .. k, ctx.short(prop(hum, k), 60))
					end
					pcall(function() snap("humanoid.state", tostring(hum:GetState())) end)
				else
					put("no Humanoid under the character")
				end
			end
			local shown, cut = 0, 0
			-- identity-like names first so the cap cannot drop them
			for pass = 1, 2 do
				for _, k in ipairs(sortedKeys(mine)) do
					local f = mine[k]
					local hit = matches(f.name, ID_WORDS)
					if hit == (pass == 1) then
						if shown < MAX_FIELDS then
							shown = shown + 1
							put("SNAP " .. k .. " = " .. f.value .. (hit and "   [identity/age/state by NAME, a guess]  " .. f.path or ""))
						else
							cut = cut + 1
						end
					end
				end
			end
			if cut > 0 then put("(" .. cut .. " more fields not shown)") end
			if shown == 0 then put("no attributes or value objects on my player or character") end
		end)

		local idHits = {}
		for _, k in ipairs(sortedKeys(mine)) do
			local f = mine[k]
			if #idHits < 10 and matches(f.name, ID_WORDS) then idHits[#idHits + 1] = k .. "=" .. f.value end
		end
		if #idHits > 0 then
			ctx.finding("Lifecycle fields on me now (matched by name): " .. ctx.short(table.concat(idHits, ", "), 400))
		end

		ctx.section("LIFECYCLE: IDENTITY / AGE OUTSIDE MY PLAYER", function(put)
			-- data folders and on-screen text that name this player or show age
			local uid = tostring(prop(lp, "UserId"))
			local myName = prop(lp, "Name")
			local keyed, texts, seenText = 0, 0, {}
			for _, inst in ipairs(ctx.instances) do
				local name, class = prop(inst, "Name"), prop(inst, "ClassName")
				if keyed < 15 and (name == uid or name == myName) and inst ~= lp and inst ~= char then
					keyed = keyed + 1
					put("keyed by me: " .. path(inst) .. " [" .. tostring(class) .. "] " .. mask(ctx.short(ctx.attrs(inst), 200)))
					local sub = fields(inst, "", {})
					local m = 0
					for _, k in ipairs(sortedKeys(sub)) do
						if m < 25 then m = m + 1 put("    SNAP " .. k .. " = " .. sub[k].value) end
					end
				elseif texts < 20 and (class == "TextLabel" or class == "TextButton") then
					local text = prop(inst, "Text")
					if type(text) == "string" and #text < 80 then
						local low = text:lower()
						if (low:find("%f[%a]age%f[%A]") or low:find("years? old") or low:find("generation") or low:find("%f[%a]trait")
							or low:find("new life") or low:find("you died") or low:find("respawn") or low:find("reincarnat")) then
							local line = path(inst) .. " = " .. mask(ctx.short(text, 80))
							if not seenText[line] then
								seenText[line] = true
								texts = texts + 1
								put("text: " .. line)
							end
						end
					end
				end
				ctx.breathe()
			end
		end)

		-- fields others have and I lack (or the reverse) are candidates for late or optional data
		ctx.section("LIFECYCLE: FIELDS NOT PRESENT ON EVERY PLAYER (late or optional)", function(put)
			if #others == 0 then put("no other players to compare against") return end
			local have, total = {}, 1
			local function addSubject(set, label)
				for k in pairs(set) do
					local h = have[k]
					if not h then h = {n = 0, who = {}} have[k] = h end
					h.n = h.n + 1
					if #h.who < 6 then h.who[#h.who + 1] = label end
				end
			end
			addSubject(mine, "ME")
			for i, o in ipairs(others) do
				if i > 30 then break end
				total = total + 1
				addSubject(fields(prop(o.player, "Character"), "character", fields(o.player, "player", {})), o.label)
			end
			local shown = 0
			for _, k in ipairs(sortedKeys(have)) do
				if have[k].n < total and shown < 50 then
					shown = shown + 1
					put(k .. "  on " .. have[k].n .. "/" .. total .. " (" .. table.concat(have[k].who, " ") .. ")")
				end
			end
		end)

		-- ===== remotes and bindables named like a lifecycle action =====
		local targets = {}
		local function consider(inst)
			if #targets < MAX_REMOTES and matches(prop(inst, "Name"), CALL_WORDS) then targets[#targets + 1] = inst end
		end
		for _, r in ipairs(ctx.remotes) do consider(r) ctx.breathe() end
		for _, inst in ipairs(ctx.instances) do
			local class = prop(inst, "ClassName")
			if class == "BindableEvent" or class == "BindableFunction" then
				local p = ctx.path(inst)
				if not (p:find("PlayerModule") or p:find("CoreGui") or p:find("CorePackages")) then consider(inst) end
			end
			ctx.breathe()
		end

		-- one pass over sources: split lines once
		local files = {}
		for _, s in ipairs(ctx.sources) do
			local p = tostring(s.path)
			if type(s.source) == "string" and not (p:find("PlayerModule") or p:find("RbxCharacterSounds") or p:find("CorePackages")
				or p:find("Packages", 1, true) or p:find("Cmdr", 1, true)) then
				local lines = {}
				for line in (s.source .. "\n"):gmatch("([^\n]*)\n") do
					lines[#lines + 1] = line
					if #lines % 500 == 0 then ctx.breathe() end
				end
				files[#files + 1] = {path = mask(p), lines = lines}
				ctx.breathe()
			end
		end

		local sites, listens, signals, waits, waitOrder, changed, changedOrder = {}, {}, {}, {}, {}, {}, {}
		local byName = {}
		for _, t in ipairs(targets) do
			local name = tostring(prop(t, "Name"))
			byName[name] = true
		end
		local wanted = sortedKeys(byName)

		for _, f in ipairs(files) do
			local alias = {} -- variable -> remote name, from x = ...WaitForChild("Name") or x = a.b.Name
			for i, line in ipairs(f.lines) do
				local code = clean(line)
				if code ~= "" and code:sub(1, 2) ~= "--" then
					local var, rhs = code:match("^local%s+([%a_][%w_]*)%s*=%s*(.+)$")
					if not var then var, rhs = code:match("^([%a_][%w_]*)%s*=%s*([^=].*)$") end
					if var then
						alias[var] = nil
						local leaf = rhs:match('WaitForChild%(%s*"([^"]+)"[^%(%)]*%)$') or rhs:match('FindFirstChild%(%s*"([^"]+)"[^%(%)]*%)$')
							or rhs:match("%.([%a_][%w_]*)$")
						if leaf and byName[leaf] then alias[var] = leaf end
					end

					local verb = false
					for _, v in ipairs(VERBS) do
						if code:find(v, 1, true) then verb = true break end
					end
					local listen = code:find("OnClientEvent", 1, true) or code:find("OnClientInvoke", 1, true)
					if verb or listen then
						for _, name in ipairs(wanted) do
							local esc = name:gsub("%W", "%%%0")
							local hit = code:find('"' .. name .. '"', 1, true) or code:find("%f[%w_]" .. esc .. "%f[^%w_]")
							if not hit then
								for v, leaf in pairs(alias) do
									if leaf == name and code:find("%f[%w_]" .. v .. "[%.:]") then hit = true break end
								end
							end
							if hit then
								local store = listen and listens or sites
								local l = store[name]
								if not l then l = {n = 0} store[name] = l end
								l.n = l.n + 1
								if #l < MAX_SITES then
									local before = i > 1 and clean(f.lines[i - 1]) or ""
									l[#l + 1] = f.path .. ":" .. i .. "  " .. mask(ctx.short(code, 160))
										.. (before ~= "" and "   | line above: " .. mask(ctx.short(before, 90)) or "")
								end
							end
						end
					end

					for _, sig in ipairs(SIGNALS) do
						if code:find(sig[1], 1, true) then
							local l = signals[sig[2]]
							if not l then l = {n = 0} signals[sig[2]] = l end
							l.n = l.n + 1
							if #l < MAX_SIGNAL then l[#l + 1] = f.path .. ":" .. i .. "  " .. mask(ctx.short(code, 140)) end
						end
					end
					if code:find("Health%s*=%s*0%f[^%d%.]") and not code:find("[=~<>]=%s*0") then
						local l = signals["Health set to 0"]
						if not l then l = {n = 0} signals["Health set to 0"] = l end
						l.n = l.n + 1
						if #l < MAX_SIGNAL then l[#l + 1] = f.path .. ":" .. i .. "  " .. mask(ctx.short(code, 140)) end
					end

					-- what the game itself waits for: those fields are not there at spawn
					for recv, child in code:gmatch('([%a_][%w_%.]*):WaitForChild%(%s*"([^"]+)"') do
						local low = recv:lower()
						local kind = (low:find("char", 1, true) and "character") or (low:find("hum", 1, true) and "humanoid")
							or ((low:find("player$") or low == "plr" or low == "lp") and "player")
						if kind then
							local key = kind .. " / " .. child
							if not waits[key] then
								waits[key] = {kind = kind, child = child, where = f.path .. ":" .. i, n = 0}
								waitOrder[#waitOrder + 1] = key
							end
							waits[key].n = waits[key].n + 1
						end
					end
					for attr in code:gmatch('GetAttributeChangedSignal%(%s*"([^"]+)"') do
						if matches(attr, ID_WORDS) then
							if not changed[attr] then changed[attr] = f.path .. ":" .. i changedOrder[#changedOrder + 1] = attr end
						end
					end
				end
				if i % 300 == 0 then ctx.breathe() end
			end
			ctx.breathe()
		end

		ctx.section("LIFECYCLE: DEATH / RESPAWN / NEW-LIFE CALLS AND ARGUMENT FORMS", function(put)
			if #targets == 0 then put("no remote or bindable with a lifecycle-like name") return end
			put("matched by NAME (a guess); argument forms are the script lines that mention them")
			if #files == 0 then put("no decompiled sources: argument forms unknown") end
			local printed = {}
			for _, t in ipairs(targets) do
				local name = tostring(prop(t, "Name"))
				put(path(t) .. " [" .. tostring(prop(t, "ClassName")) .. "] " .. mask(ctx.short(ctx.attrs(t), 120)))
				if not printed[name] then
					printed[name] = true
					for _, s in ipairs(sites[name] or {}) do put("    call " .. s) end
					for _, s in ipairs(listens[name] or {}) do put("    listen " .. s) end
					if #files > 0 and not sites[name] and not listens[name] then put("    no script line found") end
				end
			end
		end)

		ctx.section("LIFECYCLE: READINESS AND SPAWN SIGNALS", function(put)
			if #files == 0 then put("no decompiled sources") return end
			for _, kind in ipairs(sortedKeys(signals)) do
				local l = signals[kind]
				put(kind .. " (" .. l.n .. " lines)")
				for _, s in ipairs(l) do put("    " .. s) end
			end
			for _, attr in ipairs(changedOrder) do put("attribute watched: " .. attr .. "  at " .. changed[attr]) end
		end)

		local missingNow = {}
		ctx.section("LIFECYCLE: FIELDS THE GAME WAITS FOR (late after spawn)", function(put)
			if #files == 0 then put("no decompiled sources") return end
			local subject = {character = char, humanoid = hum, player = lp}
			for i, key in ipairs(waitOrder) do
				if i > MAX_WAITS then put("(" .. (#waitOrder - MAX_WAITS) .. " more)") break end
				local w = waits[key]
				local state = "cannot check (no " .. w.kind .. " now)"
				local root = subject[w.kind]
				if root then
					local ok, found = pcall(function() return root:FindFirstChild(w.child) end)
					if ok then state = found and "present now" or "MISSING now" end
					if ok and not found and w.kind ~= "player" then missingNow[#missingNow + 1] = key end
				end
				put(key .. "  " .. state .. "  (" .. w.n .. " waits, first " .. w.where .. ")")
			end
		end)

		local called = {}
		for _, name in ipairs(wanted) do
			if sites[name] and #called < 6 then called[#called + 1] = name .. " (" .. (sites[name][1]:match("^(.-:%d+)") or "?") .. ")" end
		end
		if #called > 0 then ctx.finding("Lifecycle-named calls with script sites: " .. table.concat(called, ", ")) end
		if signals["reset button override"] then
			ctx.finding("Game touches ResetButtonCallback: " .. (signals["reset button override"][1]:match("^(.-:%d+)") or "?"))
		end
		if #missingNow > 0 then
			ctx.finding("Waited for by scripts but missing now: " .. ctx.short(table.concat(missingNow, ", "), 300))
		end
	end
end

do
  local BUDGET, MAX_BYTES, MAX_SRC = 4, 6000000, 400000
  local MAX_LINES, MAX_TABLES, PER_TABLE, WIDTH, MAX_DEPTH = 420, 70, 40, 190, 12

  local CATS = {
    {"damage", {"damage", "dmg", "crit", "knockback", "hitbox"}},
    {"cooldown", {"cooldown", "debounce", "delay", "duration", "attackspeed", "stun"}},
    {"rarity", {"rarity", "rarities", "legendary", "mythic", "uncommon", "chance", "weight", "pity", "droprate"}},
    {"weapon", {"weapon", "sword", "katana", "blade", "gun", "ammo", "firerate", "range", "combo"}},
    {"clan", {"clan", "bloodline", "race", "family"}},
    {"skill", {"skill", "ability", "abilities", "breath", "style", "move", "mana", "stamina", "energy"}},
    {"stats", {"health", "speed", "jump", "defense", "level", "exp", "stat"}},
    {"economy", {"price", "cost", "reward", "sell", "shop", "coin", "cash", "gems", "drop", "spawn", "quest"}},
  }
  local UI = {}
  for _, k in ipairs({"size", "position", "anchorpoint", "backgroundcolor3", "backgroundtransparency", "textcolor3", "textsize",
    "textscaled", "font", "zindex", "layoutorder", "visible", "text", "image", "imagecolor3", "bordersizepixel", "cornerradius",
    "transparency", "thickness", "padding", "automaticsize", "scaletype", "rotation"}) do UI[k] = true end

  local SYM2 = {["=="] = true, ["~="] = true, ["<="] = true, [">="] = true, [".."] = true, ["::"] = true, ["->"] = true,
    ["+="] = true, ["-="] = true, ["*="] = true, ["/="] = true, ["//"] = true, ["%="] = true, ["^="] = true}
  local BINOP = {["+"] = true, ["-"] = true, ["*"] = true, ["/"] = true, ["//"] = true, ["%"] = true, ["^"] = true, [".."] = true,
    ["=="] = true, ["~="] = true, ["<="] = true, [">="] = true, ["<"] = true, [">"] = true, ["and"] = true, ["or"] = true, ["::"] = true}
  local CTOR = {Vector3 = true, Vector2 = true, Color3 = true, CFrame = true, UDim = true, UDim2 = true, NumberRange = true,
    BrickColor = true, TweenInfo = true}

  -- tokens: K kind (n number, s string, w word, y symbol), V text, L line
  local function lex(src, breathe)
    local K, V, L, n, i, line, len = {}, {}, {}, 0, 1, 1, #src
    local find, sub = string.find, string.sub
    local function newlines(a, b)
      local p = find(src, "\n", a, true)
      while p and p <= b do
        line += 1
        p = find(src, "\n", p + 1, true)
      end
    end
    local function push(k, v)
      n += 1
      K[n], V[n], L[n] = k, v, line
      if n % 4000 == 0 then breathe() end
    end
    while i <= len do
      local c = sub(src, i, i)
      local _, e = find(src, "^%s+", i)
      if e then
        newlines(i, e)
        i = e + 1
      elseif sub(src, i, i + 1) == "--" then
        local _, o, eq = find(src, "^%[(=*)%[", i + 2)
        if o then
          local _, z = find(src, "]" .. eq .. "]", o + 1, true)
          z = z or len
          newlines(i, z)
          i = z + 1
        else
          i = find(src, "\n", i, true) or (len + 1)
        end
      elseif c == '"' or c == "'" or c == "`" then
        local j = i + 1
        while j <= len do
          local d = sub(src, j, j)
          if d == "\\" then j += 2
          elseif d == c or d == "\n" then break
          else j += 1 end
        end
        push("s", sub(src, i + 1, j - 1))
        newlines(i, math.min(j, len))
        i = j + 1
      else
        local _, o, eq = find(src, "^%[(=*)%[", i)
        if o then
          local a, z = find(src, "]" .. eq .. "]", o + 1, true)
          push("s", sub(src, o + 1, (a or len + 1) - 1))
          newlines(i, z or len)
          i = (z or len) + 1
        else
          local _, we = find(src, "^[%a_][%w_]*", i)
          local ne
          if not we then
            _, ne = find(src, "^0[xXbB][%x_]+", i)
            if not ne and find(src, "^%.?%d", i) then
              _, ne = find(src, "^[%d_]*%.?[%d_]*", i)
              local _, x = find(src, "^[eE][%+%-]?%d+", ne + 1)
              ne = x or ne
            end
          end
          if we then
            push("w", sub(src, i, we))
            i = we + 1
          elseif ne then
            push("n", sub(src, i, ne))
            i = ne + 1
          elseif sub(src, i, i + 2) == "..." then
            push("y", "...")
            i += 3
          elseif SYM2[sub(src, i, i + 1)] then
            push("y", sub(src, i, i + 1))
            i += 2
          else
            push("y", c)
            i += 1
          end
        end
      end
    end
    return K, V, L, n
  end

  local function parse(src, breathe)
    local K, V, L, n = lex(src, breathe)
    local vars, roots, queue = {}, {}, {}
    local parseTable

    local function is(i, s) return (K[i] == "y" or K[i] == "w") and V[i] == s end

    -- index just past the expression starting at i (stops at , ; } ) ] on depth 0)
    local function skip(i)
      local depth = 0
      while i <= n do
        local k, v = K[i], V[i]
        if k == "y" then
          if v == "(" or v == "{" or v == "[" then depth += 1
          elseif v == ")" or v == "}" or v == "]" then
            if depth == 0 then return i end
            depth -= 1
          elseif (v == "," or v == ";") and depth == 0 then return i end
        elseif k == "w" then
          if v == "function" or v == "do" or v == "repeat" then depth += 1
          elseif v == "if" then
            local p = V[i - 1]
            if not (p == "=" or p == "(" or p == "," or p == "{" or p == "return" or BINOP[p]) then depth += 1 end
          elseif v == "end" or v == "until" then depth -= 1 end
        end
        i += 1
      end
      return i
    end

    local function ends(i)
      local k, v = K[i], V[i]
      return not (k == "y" and (BINOP[v] or v == "." or v == ":" or v == "(" or v == "["))
        and not (k == "w" and (v == "and" or v == "or"))
    end

    -- value node and next index. inTable: the expression is delimited, so unknown code can be skipped whole
    local function expr(i, depth, inTable)
      local k, v = K[i], V[i]
      local node, j
      if k == "y" and v == "{" and depth < MAX_DEPTH then
        node, j = parseTable(i, depth + 1)
      elseif k == "n" then
        node, j = {t = "n", x = v}, i + 1
      elseif k == "s" then
        node, j = {t = "s", x = v}, i + 1
      elseif k == "y" and v == "-" and K[i + 1] == "n" then
        node, j = {t = "n", x = "-" .. V[i + 1]}, i + 2
      elseif k == "w" and (v == "true" or v == "false") then
        node, j = {t = "b", x = v}, i + 1
      elseif k == "w" and v == "function" then
        j = inTable and skip(i) or i + 1
        if inTable then queue[#queue + 1] = {i + 1, j - 1} end
        return {t = "u"}, j
      elseif k == "w" and (CTOR[v] or v == "Enum") then
        j = i + 1
        while is(j, ".") do j += 2 end
        if is(j, "(") then j = skip(j + 1)
          while is(j, ",") do j = skip(j + 1) end
          j += 1
        end
        if j - i <= 24 then node = {t = "r", x = table.concat(V, "", i, j - 1)} end
      elseif k == "w" and vars[v] and ends(i + 1) then
        node, j = vars[v], i + 1
        node.used = true
      end
      if node and ends(j) then return node, j end
      -- arithmetic on literals only is kept as written
      local a = i
      while K[a] == "n" or (K[a] == "y" and (V[a] == "+" or V[a] == "-" or V[a] == "*" or V[a] == "/" or V[a] == "(" or (V[a] == ")" and a > i))) do a += 1 end
      if a > i + 1 and a - i <= 9 and K[i] == "n" and (V[a] == "," or V[a] == "}" or V[a] == ";") then
        return {t = "n", x = table.concat(V, "", i, a - 1)}, a
      end
      return {t = "u"}, inTable and skip(i) or i + 1
    end

    parseTable = function(i, depth)
      local node = {t = "t", e = {}, keys = {}, line = L[i]}
      local index = 0
      i += 1
      while i <= n do
        local k, v = K[i], V[i]
        if k == "y" and v == "}" then return node, i + 1 end
        if k == "y" and (v == "," or v == ";") then
          i += 1
        else
          local key, line = nil, L[i]
          if k == "w" and is(i + 1, "=") then
            key, i = v, i + 2
          elseif k == "y" and v == "[" then
            local close = skip(i + 1)
            if is(close, "]") and is(close + 1, "=") then
              key = close == i + 2 and V[i + 1] or "?"
              if close == i + 2 and K[i + 1] == "n" then key = "[" .. key .. "]" end
              i = close + 2
            end
          end
          if not key then index += 1 end
          local val, j = expr(i, depth, true)
          node.e[#node.e + 1] = {k = key, v = val, line = line}
          if key then node.keys[key] = val end
          i = math.max(j, i + 1)
        end
      end
      return node, i
    end

    local function root(node, name)
      if not node.listed then
        node.listed, node.name = true, name
        roots[#roots + 1] = node
      end
    end

    local function scan(from, to)
      local i = from
      while i <= to do
        local k, v = K[i], V[i]
        if i % 2000 == 0 then breathe() end
        if k == "w" and v == "local" and K[i + 1] == "w" and V[i + 1] ~= "function" then
          local name = V[i + 1]
          if is(i + 2, "=") then
            local val, j = expr(i + 3, 0, false)
            if val.t == "t" then
              if not val.name then root(val, name) end
              vars[name] = val
            else
              vars[name] = nil
            end
            i = math.max(j, i + 3)
          else
            vars[name] = nil
            i += 2
          end
        elseif k == "w" and not is(i - 1, ".") and not is(i - 1, ":") and not is(i - 1, ",") and (is(i + 1, "=") or is(i + 1, ".") or is(i + 1, "[")) then
          -- name = ..., name.a.b = ..., name["a"] = ...
          local chain, j = {}, i + 1
          while true do
            if is(j, ".") and K[j + 1] == "w" then
              chain[#chain + 1] = V[j + 1]
              j += 2
            elseif is(j, "[") and (K[j + 1] == "s" or K[j + 1] == "n") and is(j + 2, "]") then
              chain[#chain + 1] = K[j + 1] == "n" and ("[" .. V[j + 1] .. "]") or V[j + 1]
              j += 3
            else
              break
            end
          end
          if is(j, "=") then
            local val, after = expr(j + 1, 0, false)
            local base = vars[v]
            if #chain == 0 then
              if val.t == "t" then
                if not val.name then root(val, v) end
                vars[v] = val
              else
                vars[v] = nil
              end
            else
              local t = base
              for c = 1, #chain - 1 do
                t = t and t.keys[chain[c]]
                if t and t.t ~= "t" then t = nil end
              end
              local key = chain[#chain]
              if t and val ~= t and not t.keys[key] and key ~= "__index" and #t.e < 400 then
                t.keys[key] = val
                t.e[#t.e + 1] = {k = key, v = val, line = L[i]}
                if val.t == "t" then val.used = true end
              elseif val.t == "t" then
                root(val, v .. "." .. table.concat(chain, "."))
              end
            end
            i = math.max(after, j + 1)
          else
            i = math.max(j, i + 1)
          end
        elseif k == "y" and v == "{" then
          local node, j = parseTable(i, 1)
          local p = V[i - 1]
          root(node, p == "return" and "return" or (p == "(" and K[i - 2] == "w" and V[i - 2] .. "(..)") or "(table)")
          i = j
        else
          i += 1
        end
      end
    end

    scan(1, n)
    local q = 1
    while q <= #queue and q <= 200 do
      scan(queue[q][1], queue[q][2])
      q += 1
    end
    return roots
  end

  local function catsOf(word, set)
    local low = string.lower(word)
    for _, c in ipairs(CATS) do
      for _, w in ipairs(c[2]) do
        if string.find(low, w, 1, true) then set[c[1]] = true break end
      end
    end
  end

  local function measure(node, st, depth, seen)
    if seen[node] or depth > MAX_DEPTH or st.visits > 4000 then return end
    seen[node] = true
    for _, e in ipairs(node.e) do
      st.visits += 1
      if e.k then
        catsOf(e.k, st.cats)
        if UI[string.lower(e.k)] then st.ui += 1 end
      end
      if e.v.t == "t" then
        st.nested = true
        measure(e.v, st, depth + 1, seen)
      elseif e.v.t ~= "u" then
        st.leaves += 1
        if e.v.t == "n" then st.nums += 1 end
        if e.v.t == "s" and #e.v.x < 30 then catsOf(e.v.x, st.cats) end
      end
    end
    seen[node] = nil
  end

  local function scalar(v)
    if v.t == "s" then
      local s = string.gsub(v.x, "[%c]", " ")
      if #s > 40 then s = string.sub(s, 1, 37) .. "..." end
      return '"' .. s .. '"'
    end
    return v.x
  end

  -- one-line form, or nil when it would not fit in `room`
  local function inline(node, room, seen, depth)
    if seen[node] then return "<cycle>" end
    if depth > 6 then return "{..}" end
    seen[node] = true
    local parts, used, code, out = {}, 2, 0, nil
    for _, e in ipairs(node.e) do
      local text
      if e.v.t == "t" then text = inline(e.v, room - used, seen, depth + 1)
      elseif e.v.t ~= "u" then text = scalar(e.v)
      else code += 1 end
      if e.v.t ~= "u" then
        if not text then used = room + 1 break end
        if e.k then text = e.k .. "=" .. text end
        parts[#parts + 1] = text
        used += #text + 1
        if used > room then break end
      end
    end
    if code > 0 then
      local t = "+" .. code .. " code"
      parts[#parts + 1] = t
      used += #t + 1
    end
    if used <= room then out = "{" .. table.concat(parts, ",") .. "}" end
    seen[node] = nil
    return out
  end

  local function render(node, indent, label, lines, limit, seen, breathe)
    breathe()
    if #lines >= limit then return false end
    local pad = string.rep("  ", indent)
    local one = inline(node, WIDTH - #label - #pad, {}, 0)
    if one then
      lines[#lines + 1] = pad .. label .. one
      return true
    end
    if seen[node] or indent > 5 then
      lines[#lines + 1] = pad .. label .. "{..} (" .. #node.e .. " entries)"
      return true
    end
    seen[node] = true
    lines[#lines + 1] = pad .. label .. "{  :" .. node.line
    local buf, width, whole = {}, 0, true
    local function flush()
      if #buf > 0 and #lines < limit then lines[#lines + 1] = pad .. "  " .. table.concat(buf, ", ") elseif #buf > 0 then whole = false end
      buf, width = {}, 0
    end
    for _, e in ipairs(node.e) do
      if #lines >= limit then whole = false break end
      local key = e.k and (e.k .. "=") or ""
      if e.v.t == "t" then
        flush()
        if not render(e.v, indent + 1, key, lines, limit, seen, breathe) then whole = false break end
      elseif e.v.t ~= "u" then
        local text = key .. scalar(e.v)
        if width + #text > WIDTH - 20 then flush() end
        buf[#buf + 1] = text
        width += #text + 2
      end
    end
    flush()
    seen[node] = nil
    return whole
  end

  PARTS["config"] = function(ctx)
    local sources = ctx.sources or {}
    local order = {}
    for _, s in ipairs(sources) do
      local p = tostring(s.path)
      if type(s.source) == "string" and not (p:find("Packages", 1, true) or p:find("_Index", 1, true)
        or p:find("CmdrClient", 1, true) or p:find("node_modules", 1, true)) then
        local low, rank = string.lower(p), 0
        for _, w in ipairs({"config", "data", "info", "stats", "setting", "constant", "balance"}) do
          if low:find(w, 1, true) then rank += 3 break end
        end
        local set = {}
        catsOf(low, set)
        for _ in pairs(set) do rank += 1 end
        if s.class == "ModuleScript" then rank += 1 end
        order[#order + 1] = {s = s, p = p, rank = rank}
      end
    end
    table.sort(order, function(a, b)
      if a.rank ~= b.rank then return a.rank > b.rank end
      return a.p < b.p
    end)

    local found, seenSig, started, bytes, done, failed, cut = {}, {}, os.clock(), 0, 0, 0, 0
    for _, o in ipairs(order) do
      if os.clock() - started > BUDGET or bytes > MAX_BYTES then break end
      local src = o.s.source
      if #src > MAX_SRC then src, cut = string.sub(src, 1, MAX_SRC), cut + 1 end
      bytes += #src
      done += 1
      if string.find(src, "{", 1, true) then
        local ok, roots = pcall(parse, src, ctx.breathe)
        if not ok then
          failed += 1
        else
          for _, node in ipairs(roots) do
            if not node.used then
              local st = {cats = {}, leaves = 0, nums = 0, ui = 0, visits = 0, nested = false}
              catsOf(node.name, st.cats)
              measure(node, st, 1, {})
              local cats = {}
              for _, c in ipairs(CATS) do if st.cats[c[1]] then cats[#cats + 1] = c[1] end end
              local wanted = st.leaves >= 3 and st.ui * 4 < st.leaves and (#cats > 0 or (st.nested and st.nums >= 3))
              if wanted then
                local where = o.p .. ":" .. node.line
                local sig = inline(node, 1500, {}, 0)
                if sig and seenSig[sig] then
                  seenSig[sig].dups += 1
                else
                  local f = {node = node, where = where, cats = cats, dups = 0, order = #found,
                    score = #cats * 100 + (st.nested and 150 or 0) + math.min(st.leaves, 99) + o.rank * 10}
                  found[#found + 1] = f
                  if sig then seenSig[sig] = f end
                end
              end
              ctx.breathe()
            end
          end
        end
      end
      ctx.breathe()
    end
    table.sort(found, function(a, b)
      if a.score ~= b.score then return a.score > b.score end
      return a.order < b.order
    end)

    local shown, byCat = 0, {}
    ctx.section("CONFIG TABLES (NESTED, FROM DECOMPILED TEXT)", function(put)
      if #sources == 0 then put("no decompiled sources, so no tables could be read") return end
      put(("parsed %d of %d game scripts (%d not reached, %d truncated, %d parse errors); %d config-like tables"):format(
        done, #order, #order - done, cut, failed, #found))
      put("[..] = category GUESSED from key names. Values are literals as written in the client; the server may use others. '+N code' = entries that are not literals.")
      local total = 0
      for _, f in ipairs(found) do
        if shown >= MAX_TABLES or total >= MAX_LINES then break end
        local lines = {}
        local whole = render(f.node, 1, "", lines, math.min(PER_TABLE, MAX_LINES - total), {}, ctx.breathe)
        put("")
        put(f.where .. "  " .. f.node.name .. (#f.cats > 0 and ("  [" .. table.concat(f.cats, ",") .. "?]") or "")
          .. (f.dups > 0 and ("  +" .. f.dups .. " identical") or ""))
        for _, l in ipairs(lines) do put(l) end
        if not whole then put("    (table cut here, see the script)") end
        total += #lines
        shown += 1
        for _, c in ipairs(f.cats) do
          byCat[c] = byCat[c] or f.where
        end
        ctx.breathe()
      end
      if #found > shown then put("(" .. (#found - shown) .. " more tables not shown)") end
    end)

    if shown > 0 and ctx.finding then
      local top = {}
      for _, c in ipairs(CATS) do
        if byCat[c[1]] then top[#top + 1] = c[1] .. " @ " .. byCat[c[1]] end
      end
      ctx.finding(ctx.short("Config tables: " .. #found .. " found" .. (#top > 0 and ("; guessed by key names: " .. table.concat(top, ", ")) or ""), 400))
    end
  end
end

do
	-- Passive action timeline: asks the player to act in separate time windows and records what changes on self.
	-- Only connects to Changed / AttributeChanged / ChildAdded / AnimationPlayed; removals are found by reading Parent.
	local MAX_LISTEN = 600
	local MAX_WATCHED = 800 -- instances with connections
	local MAX_EVENTS = 2500 -- events kept
	local MAX_PER_SIG = 4 -- lines per identical signature per phase, the rest is counted
	local MAX_PHASE_LINES = 90
	local MAX_DIGEST = 25
	local BURST_GAP = 0.35 -- seconds of silence that starts a new burst
	local TICK = 0.05
	local SKIP_CLASS = {PlayerGui = true, PlayerScripts = true, StarterGear = true}
	local NOISY = {MoveDirection = true, FloorMaterial = true, WalkToPoint = true, WalkToPart = true}
	local ACTIONS = {
		{key = "ATTACK", text = "ATTACK now (a few swings, pause between them)"},
		{key = "BLOCK", text = "BLOCK now (hold, release, repeat)"},
		{key = "DASH", text = "DASH now (a couple of times)"},
		{key = "PICK UP", text = "PICK something UP now (walk to an item and take it)"},
	}

	PARTS["timeline"] = function(ctx)
		local listen = math.clamp(tonumber(ctx.opts and ctx.opts.listen) or 0, 0, MAX_LISTEN)
		if listen <= 0 then return end

		local lp
		pcall(function() lp = game:GetService("Players").LocalPlayer end)
		if not lp then
			ctx.section("ACTION TIMELINE", function(put) put("skipped: no LocalPlayer") end)
			return
		end

		local active = true
		local connections = {}
		local watched, watchedCount, unwatched = {}, 0, 0 -- inst -> {connections made, last values}
		local children = {} -- child -> {parent, name}
		local events, dropped, failedConnects = {}, 0, 0
		local started = os.clock()
		local character, humanoid
		local lastTrack = {}

		local function get(inst, prop)
			local ok, v = pcall(function() return inst[prop] end)
			if ok then return v end
			return nil
		end
		local function isA(inst, class)
			local ok, r = pcall(function() return inst:IsA(class) end)
			return ok and r == true
		end
		local function pathOf(inst)
			local ok, p = pcall(ctx.path, inst)
			return ok and tostring(p) or "?"
		end
		local function show(v)
			if v == nil then return "nil" end
			if typeof(v) == "Instance" then return "<" .. pathOf(v) .. ">" end
			local ok, s = pcall(ctx.short, v, 60)
			return ok and tostring(s) or "?"
		end

		local function record(sig, text, track)
			if not active then return end
			if #events >= MAX_EVENTS then dropped += 1 return end
			events[#events + 1] = {at = os.clock() - started, sig = sig, text = text, track = track}
		end

		local function connect(inst, signalName, fn)
			local ok = pcall(function()
				local c = inst[signalName]:Connect(function(...)
					if active then pcall(fn, ...) end
				end)
				connections[#connections + 1] = c
			end)
			if not ok then failedConnects += 1 end
			return ok
		end

		local function onAnimation(track)
			local now = os.clock()
			-- Humanoid and Animator both report the same play
			if lastTrack[track] and now - lastTrack[track] < 0.02 then return end
			lastTrack[track] = now
			local anim = get(track, "Animation")
			local id = anim and get(anim, "AnimationId") or "?"
			local name = (anim and get(anim, "Name")) or get(track, "Name") or "?"
			local text = "ANIM " .. show(id) .. " name=" .. show(name)
			local prio = get(track, "Priority")
			if prio ~= nil then text ..= " priority=" .. (tostring(prio):gsub("^Enum%.AnimationPriority%.", "")) end
			record("ANIM " .. tostring(id), text, track)
		end

		local function describe(inst)
			local bits = {}
			if isA(inst, "ValueBase") then bits[#bits + 1] = "Value=" .. show(get(inst, "Value")) end
			if isA(inst, "Sound") then bits[#bits + 1] = "SoundId=" .. show(get(inst, "SoundId")) end
			local ok, a = pcall(ctx.attrs, inst)
			if ok and a and a ~= "" then
				local okS, s = pcall(ctx.short, a, 120)
				bits[#bits + 1] = "{" .. (okS and s or "?") .. "}"
			end
			return #bits > 0 and (" " .. table.concat(bits, " ")) or ""
		end

		local watch

		local function onChild(parent, child)
			if SKIP_CLASS[get(child, "ClassName") or ""] then return end
			local name = pathOf(parent) .. " / " .. show(get(child, "Name")) .. " [" .. tostring(get(child, "ClassName")) .. "]"
			children[child] = {parent = parent, name = name}
			record("ADD " .. name, "ADD " .. name .. describe(child))
			watch(child)
		end

		local function onProperty(inst, prop)
			if inst == humanoid then
				if type(prop) ~= "string" or NOISY[prop] then return end
			elseif prop ~= "Anchored" then
				return
			end
			local v = get(inst, prop)
			local key = pathOf(inst) .. "." .. prop
			record("PROP " .. key, "PROP " .. key .. " = " .. show(v))
		end

		watch = function(inst)
			if watched[inst] then return end
			if watchedCount >= MAX_WATCHED then unwatched += 1 return end
			local w = {attrs = {}}
			watched[inst] = w
			watchedCount += 1

			local ok, current = pcall(function() return inst:GetAttributes() end)
			if ok and type(current) == "table" then
				for k, v in pairs(current) do w.attrs[k] = v end
			end
			connect(inst, "AttributeChanged", function(name)
				local okv, v = pcall(function() return inst:GetAttribute(name) end)
				if not okv then return end
				local key = pathOf(inst) .. " @" .. tostring(name)
				record("ATTR " .. key, "ATTR " .. key .. ": " .. show(w.attrs[name]) .. " -> " .. show(v))
				w.attrs[name] = v
			end)
			connect(inst, "ChildAdded", function(child) onChild(inst, child) end)

			if isA(inst, "ValueBase") then
				w.value = get(inst, "Value")
				connect(inst, "Changed", function(v)
					local key = pathOf(inst)
					record("VALUE " .. key, "VALUE " .. key .. ": " .. show(w.value) .. " -> " .. show(v))
					w.value = v
				end)
			elseif isA(inst, "Humanoid") or get(inst, "Name") == "HumanoidRootPart" then
				connect(inst, "Changed", function(prop) onProperty(inst, prop) end)
			end

			local okk, kids = pcall(function() return inst:GetChildren() end)
			if okk then
				for _, child in ipairs(kids) do
					if not SKIP_CLASS[get(child, "ClassName") or ""] then
						if not children[child] then
							children[child] = {parent = inst, name = pathOf(inst) .. " / " .. show(get(child, "Name")) .. " [" .. tostring(get(child, "ClassName")) .. "]"}
						end
						watch(child)
					end
					ctx.breathe()
				end
			end
		end

		local function watchCharacter()
			local c = get(lp, "Character")
			if c == character then return end
			if character then
				record("CHARACTER", "CHARACTER replaced or removed (respawn?)")
				for child, info in pairs(children) do
					local ok, inside = pcall(function() return info.parent == character or info.parent:IsDescendantOf(character) end)
					if ok and inside then children[child] = nil end
				end
			end
			character, humanoid = c, nil
			if not c then return end
			pcall(function() humanoid = c:FindFirstChildOfClass("Humanoid") end)
			watch(c)
		end

		local hookedHumanoid, hookedAnimator = {}, {}
		local function hookAnimations()
			if not character then return end
			if not humanoid then pcall(function() humanoid = character:FindFirstChildOfClass("Humanoid") end) end
			if not humanoid then return end
			if not hookedHumanoid[humanoid] then
				hookedHumanoid[humanoid] = true
				connect(humanoid, "AnimationPlayed", onAnimation)
			end
			local animator
			pcall(function() animator = humanoid:FindFirstChildOfClass("Animator") end)
			if animator and not hookedAnimator[animator] then
				hookedAnimator[animator] = true
				connect(animator, "AnimationPlayed", onAnimation)
			end
		end

		local function sweepRemoved()
			local gone = {}
			for child, info in pairs(children) do
				local ok, parent = pcall(function() return child.Parent end)
				if ok and parent ~= info.parent then gone[#gone + 1] = {child = child, name = info.name} end
			end
			table.sort(gone, function(a, b) return a.name < b.name end)
			for _, g in ipairs(gone) do
				children[g.child] = nil
				record("REMOVE " .. g.name, "REMOVE " .. g.name)
			end
		end

		-- idle baseline first, so that regular noise can be told apart from reactions
		local idle = math.min(listen * 0.2, 5)
		local slice = (listen - idle) / #ACTIONS
		local phases = {{key = "IDLE", text = "stand still, touch nothing (baseline)", from = 0, to = idle}}
		for i, a in ipairs(ACTIONS) do
			phases[i + 1] = {key = a.key, text = a.text, from = idle + slice * (i - 1), to = idle + slice * i}
		end
		phases[#phases].to = listen

		local ok, err = pcall(function()
			watch(lp)
			watchCharacter()
			hookAnimations()
			connect(lp, "Changed", function(prop)
				if prop == "Character" then watchCharacter() hookAnimations() end
			end)
			started = os.clock()
			local current, rounds = 0, 0
			while rounds < 20000 do
				rounds += 1
				local now = os.clock() - started
				if now >= listen then break end
				local nextPhase = phases[current + 1]
				if nextPhase and now >= nextPhase.from then
					current += 1
					ctx.say(string.format("TIMELINE %d/%d (%.0fs): %s", current, #phases, nextPhase.to - nextPhase.from, nextPhase.text))
				end
				task.wait(TICK)
				sweepRemoved()
				watchCharacter()
				hookAnimations()
			end
		end)
		active = false
		for i = #connections, 1, -1 do
			local c = connections[i]
			pcall(function() c:Disconnect() end)
			connections[i] = nil
		end
		ctx.say("TIMELINE done, you can stop.")

		-- ===== report =====
		for _, p in ipairs(phases) do p.events = {} end
		local index = 1
		for _, e in ipairs(events) do
			while index < #phases and e.at >= phases[index + 1].from do index += 1 end
			local list = phases[index].events
			list[#list + 1] = e
			-- length is often 0 until the asset has loaded, so it is read at the end
			if e.track then
				local len = get(e.track, "Length")
				if type(len) == "number" and len > 0 then e.text ..= string.format(" length=%.2fs", len) end
				if get(e.track, "Looped") == true then e.text ..= " looped" end
			end
			ctx.breathe()
		end
		local baseline = {}
		for _, e in ipairs(phases[1].events) do baseline[e.sig] = true end

		ctx.section("ACTION TIMELINE (what changed on self while each action was requested)", function(put)
			put("Windows follow the on-screen prompts; input is not detected, so linking an event to an action is a guess.")
			put("Times are seconds from start. A burst = events less than " .. BURST_GAP .. "s apart (likely one cause). [idle] = also seen while standing still.")
			put("REMOVE times are polled every " .. TICK .. "s.")
			if not ok then put("! window stopped early: " .. tostring(err)) end
			if not character then put("! no character was present") end
			if failedConnects > 0 then put("(" .. failedConnects .. " signals could not be connected)") end
			if unwatched > 0 then put("(" .. unwatched .. " instances past the watch limit)") end
			if dropped > 0 then put("(" .. dropped .. " events past the limit dropped)") end
			for _, p in ipairs(phases) do
				put("")
				put(string.format("-- %s  %.1fs-%.1fs  (%d events) --", p.key, p.from, p.to, #p.events))
				local seen, lines, hidden, burst, last = {}, 0, 0, 0, nil
				for _, e in ipairs(p.events) do
					local gap = not last or e.at - last > BURST_GAP
					last = e.at
					if gap then burst += 1 end
					seen[e.sig] = (seen[e.sig] or 0) + 1
					if seen[e.sig] > MAX_PER_SIG or lines >= MAX_PHASE_LINES then
						hidden += 1
					else
						lines += 1
						put(string.format("%7.2f  #%d  ", e.at, burst) .. e.text .. (p.key ~= "IDLE" and baseline[e.sig] and "  [idle]" or ""))
					end
					ctx.breathe()
				end
				if hidden > 0 then put("  (+" .. hidden .. " repeated or extra events not listed)") end
			end

			put("")
			put("-- only during an action window, never while idle (guess: candidates for that action) --")
			for i = 2, #phases do
				local p = phases[i]
				local counts, order = {}, {}
				for _, e in ipairs(p.events) do
					if not baseline[e.sig] then
						if not counts[e.sig] then counts[e.sig] = 0 order[#order + 1] = e.sig end
						counts[e.sig] += 1
					end
				end
				p.fresh = order
				put(p.key .. ":" .. (#order == 0 and " nothing new observed" or ""))
				for n = 1, math.min(#order, MAX_DIGEST) do put("    " .. order[n] .. "  x" .. counts[order[n]]) end
				if #order > MAX_DIGEST then put("    +" .. (#order - MAX_DIGEST) .. " more") end
			end
		end)

		for i = 2, #phases do
			local p = phases[i]
			local fresh = p.fresh or {}
			if #fresh > 0 then
				-- animations first: they are the most telling
				local pick = {}
				for _, anim in ipairs({true, false}) do
					for _, s in ipairs(fresh) do
						if #pick < 3 and (s:sub(1, 5) == "ANIM ") == anim then
							local okS, v = pcall(ctx.short, s, 90)
							pick[#pick + 1] = okS and v or s
						end
					end
				end
				ctx.finding("Timeline " .. p.key .. " window (guess by timing): " .. table.concat(pick, "; "))
			end
		end
	end
end

do
  local TOPICS = {
    {"Player ESP", {}}, {"Mob ESP", {"mob", "npc", "enemy", "boss", "curse"}}, {"Item ESP", {"item", "drop", "loot", "pickup", "chest", "fruit"}},
    {"Teleport", {"spawn", "village", "zone", "location"}}, {"Auto farm", {"quest", "mob", "gather", "harvest"}},
    {"Auto reset", {"reset", "respawn", "wipe", "newlife"}}, {"Auto roll", {"reroll", "spin", "roll", "gacha"}},
    {"Auto codes", {"redeem", "code"}}, {"Auto quest", {"quest", "mission", "daily"}}, {"Auto block", {"block", "parry", "guard"}},
    {"Stamina", {"stamina", "energy"}}, {"Speed", {"walkspeed", "dash", "sprint"}},
  }
  PARTS["summary"] = function(ctx)
    ctx.section("FEATURE PLAN (keyword evidence, a guess: check each path by hand)", function(put)
      for _, topic in ipairs(TOPICS) do
        local name, words = topic[1], topic[2]
        local remotes, refs = {}, {}
        for _, r in ipairs(ctx.remotes) do
          local p = ctx.path(r)
          for _, w in ipairs(words) do
            if p:lower():find(w, 1, true) then if #remotes < 4 then remotes[#remotes + 1] = p end break end
          end
          ctx.breathe()
        end
        for _, s in ipairs(ctx.sources) do
          local p = s.path:lower()
          for _, w in ipairs(words) do
            if p:find(w, 1, true) then refs[#refs + 1] = s.path break end
          end
          if #refs >= 4 then break end
          ctx.breathe()
        end
        put(name .. ":")
        if #words == 0 then
          put("  other players' characters are replicated to every client; see the PLAYERS and identity sections for readable fields")
        elseif #remotes == 0 and #refs == 0 then
          put("  no evidence by name")
        else
          for _, p in ipairs(remotes) do put("  remote " .. p .. "  (the server decides what it does)") end
          for _, p in ipairs(refs) do put("  client script " .. p) end
        end
      end
      put("Client or server control of a value is unknown until it is tested in game.")
    end)
  end
end

-- ===== core =====
local report, findings, sources = {}, {}, {}
local lastYield = os.clock()

local function say(text)
	print("[NCR SCAN] " .. text)
	pcall(function()
		game:GetService("StarterGui"):SetCore("SendNotification", {Title = "NCR SCAN", Text = text, Duration = 6})
	end)
end
local function add(line) report[#report + 1] = line end
local function breathe()
	-- by time, not by item count: items differ a lot in cost
	if os.clock() - lastYield > 0.03 then
		task.wait()
		lastYield = os.clock()
	end
end
local function section(title, fn)
	add("")
	add("=== " .. title .. " ===")
	local n, cut = 0, 0
	local function put(line)
		if n >= MAX_SECTION then cut += 1 return end
		n += 1
		add(tostring(line))
	end
	local ok, err = pcall(fn, put)
	if not ok then add("(section failed: " .. tostring(err) .. ")") end
	if cut > 0 then add("(" .. cut .. " more lines cut)") end
	if n == 0 and ok then add("(nothing found)") end
end
local function path(inst)
	local ok, full = pcall(function() return inst:GetFullName() end)
	return ok and full or tostring(inst)
end
local function short(v, max)
	max = max or 80
	local s = tostring(v):gsub("%c", " ")
	if #s > max then s = s:sub(1, max) .. "..." end
	return s
end
local function attrs(inst)
	local ok, a = pcall(function() return inst:GetAttributes() end)
	if not ok or type(a) ~= "table" then return "" end
	local keys = {}
	for k in pairs(a) do keys[#keys + 1] = tostring(k) end
	table.sort(keys)
	local out = {}
	for _, k in ipairs(keys) do out[#out + 1] = k .. "=" .. short(a[k]) end
	return table.concat(out, ", ")
end
local function isRemote(d)
	local ok, is = pcall(function()
		return d:IsA("RemoteEvent") or d:IsA("RemoteFunction") or d.ClassName == "UnreliableRemoteEvent"
	end)
	return ok and is
end
local function grouped(list, keyOf, put)
	local seen, order = {}, {}
	for _, item in ipairs(list) do
		local ok, k = pcall(keyOf, item)
		if ok then
			if not seen[k] then seen[k] = 0 order[#order + 1] = k end
			seen[k] += 1
		end
		breathe()
	end
	table.sort(order)
	for _, k in ipairs(order) do put(k .. (seen[k] > 1 and ("   x" .. seen[k]) or "")) end
end

local function allInstances()
	local out, seen = {}, {}
	local function take(d)
		if not seen[d] then seen[d] = true out[#out + 1] = d end
		breathe()
	end
	for _, name in ipairs({"ReplicatedFirst", "ReplicatedStorage", "Workspace", "Players", "StarterGui", "StarterPlayer", "StarterPack", "Lighting", "SoundService", "Teams", "Chat", "TextChatService"}) do
		local ok, list = pcall(function() return game:GetService(name):GetDescendants() end)
		if ok then for _, d in ipairs(list) do take(d) end end
	end
	if getnilinstances then
		local ok, list = pcall(getnilinstances)
		if ok then for _, d in ipairs(list) do take(d) end end
	end
	return out
end

-- Roblox's own default scripts, not the game's
local function isStock(p)
	return p:find("PlayerModule") or p:find("RbxCharacterSounds") or p:find("CoreGui") or p:find("CorePackages")
		or p:find("ChatScript") or p:find("BubbleChat") or p:find("PlayerScriptsLoader")
end

local function readScripts(instances)
	local list, seen = {}, {}
	local function consider(d)
		if seen[d] then return end
		seen[d] = true
		local ok, is = pcall(function()
			return d:IsA("LocalScript") or d:IsA("ModuleScript") or (d:IsA("Script") and d.RunContext == Enum.RunContext.Client)
		end)
		if ok and is and not isStock(path(d)) then list[#list + 1] = d end
	end
	for _, d in ipairs(instances) do consider(d) breathe() end
	if getscripts then
		local ok, more = pcall(getscripts)
		if ok then for _, d in ipairs(more) do consider(d) end end
	end
	-- libraries go last, so the time budget is spent on the game's own code first
	local paths, rank = {}, {}
	for _, d in ipairs(list) do
		local p = path(d)
		paths[d] = p
		rank[d] = (p:find("Packages", 1, true) or p:find("CmdrClient", 1, true)) and 2 or 1
		breathe()
	end
	table.sort(list, function(a, b)
		if rank[a] ~= rank[b] then return rank[a] < rank[b] end
		return paths[a] < paths[b]
	end)

	local failed, skipped = {}, 0
	local started = os.clock()
	if not decompile then return #list, failed, #list end
	for i, s in ipairs(list) do
		if os.clock() - started >= SCRIPT_BUDGET then
			skipped += 1
		else
			local ok, res = pcall(decompile, s)
			if ok and type(res) == "string" and #res > 0 then
				sources[#sources + 1] = {path = path(s), name = s.Name, class = s.ClassName, source = res}
			else
				failed[#failed + 1] = path(s)
			end
		end
		if i % 5 == 0 then task.wait() end
		if i % 100 == 0 then say(("decompiled %d of %d scripts"):format(i, #list)) end
	end
	return #list, failed, skipped
end

local function run()
	say("scanning, give it a few minutes. Stay in game.")
	local stamp = os.time()
	local name = "?"
	pcall(function() name = game:GetService("MarketplaceService"):GetProductInfo(game.PlaceId).Name end)
	local exec = "?"
	pcall(function() exec = table.concat({identifyexecutor()}, " ") end)

	local okAll, instances = pcall(allInstances)
	if not okAll then add("(listing instances failed: " .. tostring(instances) .. ")") instances = {} end
	local remotes = {}
	for _, d in ipairs(instances) do if isRemote(d) then remotes[#remotes + 1] = d end end

	local ctx = {
		section = section, instances = instances, remotes = remotes, sources = sources,
		path = path, short = short, attrs = attrs, isRemote = isRemote, grouped = grouped, breathe = breathe,
		say = say, env = env,
		opts = {listen = math.clamp(tonumber(env.NCR_LISTEN) or 20, 0, 600), spy = math.clamp(tonumber(env.NCR_SPY) or 0, 0, 900)},
		finding = function(text) if #findings < 40 then findings[#findings + 1] = "- " .. tostring(text) end end,
	}
	local function part(key)
		local fn = PARTS[key]
		if not fn then return end
		local ok, err = pcall(fn, ctx)
		if not ok then add("(part " .. key .. " failed: " .. tostring(err) .. ")") say(key .. " part failed: " .. tostring(err)) end
	end

	section("REMOTES", function(put)
		grouped(remotes, function(r) return r.ClassName .. "  " .. path(r) end, put)
	end)
	local reportName = ("NCR_scan_%s_%d.txt"):format(tostring(game.PlaceId), stamp)
	local function compose()
		local head = {
			"NCR SCAN v4  " .. name,
			("place=%s game=%s job=%s executor=%s"):format(tostring(game.PlaceId), tostring(game.GameId), tostring(game.JobId), exec),
			("can: decompile=%s hook=%s nilinstances=%s writefile=%s clipboard=%s"):format(tostring(decompile ~= nil),
				tostring(hookmetamethod ~= nil), tostring(getnilinstances ~= nil), tostring(writefile ~= nil), tostring(setclipboard ~= nil)),
			("options: listen=%ss spy=%ss"):format(tostring(ctx.opts.listen), tostring(ctx.opts.spy)),
			"", "=== SUMMARY ===",
		}
		for _, f in ipairs(findings) do head[#head + 1] = f end
		return table.concat(head, "\n") .. "\n" .. table.concat(report, "\n")
	end

	-- live first, while you are still doing whatever you were doing
	part("live")
	part("timeline")
	say("looking at the game world")
	part("world")
	say("reading client scripts")
	-- save what there is now: some executors crash the client inside decompile
	if writefile then pcall(writefile, reportName, compose() .. "\n\n(partial report: stopped while reading scripts)") end
	local okRead, total, failed, skipped = pcall(readScripts, instances)
	if not okRead then
		add("(reading scripts failed: " .. tostring(total) .. ")")
		total, failed, skipped = 0, {}, 0
	end
	part("scripts")
	part("worldSources")
	for _, key in ipairs({"purpose", "resources", "combat", "movement", "entities", "loot", "identity", "rolls", "codes", "quests", "economy", "inventory", "map", "events", "input", "ui", "lifecycle", "config", "summary"}) do
		say("deep scan: " .. key)
		if writefile then pcall(writefile, reportName, compose() .. "\n\n(partial report: stopped before " .. key .. ")") end
		part(key)
		task.wait()
	end
	section("DECOMPILE STATUS", function(put)
		if not decompile then put(("client scripts=%d, none read: this executor has no decompile"):format(total)) return end
		put(("client scripts=%d decompiled=%d failed=%d skipped for time=%d"):format(total, #sources, #failed, skipped))
		for i = 1, math.min(#failed, 200) do put("  not decompiled: " .. failed[i]) end
	end)

	local text = compose()

	local files = {}
	if writefile then
		if pcall(writefile, reportName, text) then files[#files + 1] = reportName end
		local chunk, size, n = {}, 0, 1
		local function flush()
			if #chunk == 0 then return end
			local fileName = ("NCR_scripts_%s_%d_%d.txt"):format(tostring(game.PlaceId), stamp, n)
			if pcall(writefile, fileName, table.concat(chunk)) then files[#files + 1] = fileName end
			chunk, size, n = {}, 0, n + 1
		end
		for _, s in ipairs(sources) do
			local block = "\n\n---------- " .. s.path .. " (" .. s.class .. ") ----------\n" .. s.source
			if size + #block > MAX_SOURCE_FILE then flush() end
			chunk[#chunk + 1] = block
			size += #block
		end
		flush()
	end
	local copied = setclipboard ~= nil and pcall(setclipboard, text)
	env.NCRScanReport = text
	say("DONE. " .. (#files > 0 and (#files .. " file(s) in the workspace folder. ") or "No files. ") .. (copied and "Report copied." or ""))
	for _, f in ipairs(files) do print("[NCR SCAN] wrote " .. f) end
end

env.NCRScanRunning = true
local ok, err = pcall(run)
env.NCRScanRunning = nil
if not ok then say("failed: " .. tostring(err)) warn(err) end
