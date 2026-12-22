-- NCR SCAN v3: one-shot automatic recon for any Roblox game. Run it, wait, send the files.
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
			"NCR SCAN v3  " .. name,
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
