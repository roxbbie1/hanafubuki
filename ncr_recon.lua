-- NCR Recon v5 : generic game recon for Roblox. Records by itself from the moment it loads.
-- It sends nothing to the game. It hooks calls (needs hookmetamethod) and watches.
--
-- WHAT IT CAPTURES
--   remotes   outgoing FireServer/InvokeServer (tagged [hub] when your executor script sent it, else the game's own call, with the
--             calling script's name the first time), incoming OnClientEvent, the Beat remote as its own statistic.
--   movement  position, speed, humanoid state, ground height, ping and fps once a second; every frame is checked for a sudden jump.
--             A jump becomes an ANOM line saying how far, how fast, and WHO did it: the hub wrote CFrame (HUBSET), a game script
--             wrote it (GAMESET), or nothing local did (server pull, physics). The 14 lines before and the 80 lines after are kept.
--   hub       HUBSET = your executor wrote a property on your character, with writes grouped into streaks.
--             HUB state = which Hanafubuki toggles, AFK phase and reset status were active (when the hub is loaded).
--   kick      Kick() calls on you, Roblox error prompts, GuiService error messages, game errors and warnings, teleports.
--             The short report is autosaved to NCR_autosave.txt the moment any of these fire, so a kick can't lose it.
--   life      Respawn/Funnel/Roll/lifeSummary and the Player attributes ChoosingVillage, BirthReady, NextVillage, VillageId.
--   screens   ScreenGuis and big frames appearing, and every mouse click with the GUI buttons under the cursor.
--   others    other players' Fx effects are only counted (FXSUM every 5 s); effects on your own character are kept in full.
-- BUTTONS   COPY SHORT = what matters (send this one). COPY FULL = everything. SAVE writes both files. F8 = MARK, F7 = REC on/off,
--           RightShift hides the window.

local env = (getgenv and getgenv()) or _G
if env.NCR_Unload then pcall(env.NCR_Unload) end

local Players = game:GetService("Players")
local RS = game:GetService("ReplicatedStorage")
local CS = game:GetService("CollectionService")
local UIS = game:GetService("UserInputService")
local PPS = game:GetService("ProximityPromptService")
local RunService = game:GetService("RunService")
local GuiService = game:GetService("GuiService")
local LogService = game:GetService("LogService")
local Stats = game:GetService("Stats")
local lp = Players.LocalPlayer

local VERSION = "v5"
local N = {
	alive = true, rec = false, t0 = os.clock(), rows = {}, ring = {}, snap = {}, conns = {}, counts = {}, over = {},
	redact = true, ignore = {}, out = 0, inn = 0, marks = 0, hooked = false, busy = false,
	incidents = {}, open = {}, fxOther = {}, fxAt = 0, hubW = {}, lastHubWrite = nil, firstOut = {},
	lastPos = nil, lastChar = nil, lastIncT = -9, poseAt = 0, poseN = 0, saveAt = nil, autoAt = 0, dirty = false,
	maxSpeed = 120, tpBase = 8, velSpike = 300, fps = 60, rootPart = nil, hum = nil, hubState = "", velHigh = false,
	beat = {n = 0, last = 0, gsum = 0, gmin = 1e9, gmax = 0, hub = 0},
}
local CAP_ROWS, CAP_KEY, RING = 40000, 300, 400

local function track(c) N.conns[#N.conns + 1] = c return c end

-- ===== serialization =====
local function ser(v, d)
	d = d or 0
	local t = typeof(v)
	if t == "string" then
		local s = v:gsub("%c", " ")
		if #s > 120 then return '"' .. s:sub(1, 120) .. '"...(' .. #v .. ")" end
		return '"' .. s .. '"'
	elseif t == "number" then
		return tostring(math.floor(v * 1000 + 0.5) / 1000)
	elseif t == "boolean" or t == "nil" then
		return tostring(v)
	elseif t == "Instance" then
		local ok, p = pcall(v.GetFullName, v)
		return "<" .. v.ClassName .. " " .. (ok and p or v.Name) .. ">"
	elseif t == "Vector3" then
		return ("V3(%.1f,%.1f,%.1f)"):format(v.X, v.Y, v.Z)
	elseif t == "Vector2" then
		return ("V2(%.1f,%.1f)"):format(v.X, v.Y)
	elseif t == "CFrame" then
		return ("CF(%.1f,%.1f,%.1f)"):format(v.X, v.Y, v.Z)
	elseif t == "Color3" then
		return ("C3(%d,%d,%d)"):format(v.R * 255, v.G * 255, v.B * 255)
	elseif t == "EnumItem" then
		return tostring(v)
	elseif t == "table" then
		if d >= 3 then return "{...}" end
		local out, n = {}, 0
		for k, x in pairs(v) do
			n += 1
			if n > 16 then out[#out + 1] = "..." break end
			out[#out + 1] = (type(k) == "number" and "" or tostring(k) .. "=") .. ser(x, d + 1)
		end
		return "{" .. table.concat(out, ", ") .. "}"
	end
	return "<" .. t .. ">"
end

local function packArgs(...)
	local n = select("#", ...)
	local out = {}
	for i = 1, math.min(n, 10) do out[i] = ser((select(i, ...))) end
	if n > 10 then out[#out + 1] = "...+" .. (n - 10) end
	return table.concat(out, ", ")
end

-- ===== timeline =====
local function root()
	local ch = lp.Character
	return ch and ch:FindFirstChild("HumanoidRootPart")
end

-- kinds that are never cut by the per-key cap and are kept in the short report
local PRIO = {LIFE = true, FXME = true, ANOM = true, KICK = true, ERR = true, HUB = true, HUBSET = true, GAMESET = true, CLICK = true,
	GUI = true, MARK = true, STATE = true, MOVER = true, BEAT = true, SRC = true, CHAR = true, POSE = true, TP = true, FXSUM = true, OUT = true, INV = true}
local LIFE_REMOTES = {Respawn = true, Funnel = true, JoinVillage = true, LeaveVillage = true, Rejoin = true, SaveChoice = true, ChooseTeam = true,
	Reroll = true, PickReroll = true, DeadHere = true, OtsutsukiPick = true}
local LIFE_IN = {Roll = true}
local LIFE_ATTR = {ChoosingVillage = true, BirthReady = true, NextVillage = true, VillageId = true, HasSave = true, SaveChecked = true, Rerolls = true}

-- cap = max lines for this key (default CAP_KEY); kinds in PRIO ignore it unless a cap is given
local function log(kind, text, key, cap)
	if not N.alive or not N.rec then return end
	local t = os.clock() - N.t0
	local line = ("[%8.2f] %-6s %s"):format(t, kind, text)
	N.ring[#N.ring + 1] = line
	if #N.ring > RING then table.remove(N.ring, 1) end
	for _, inc in N.open do
		if t <= inc.untilT and #inc.after < 80 then inc.after[#inc.after + 1] = line end
	end
	if key and (cap or not PRIO[kind]) then
		local c = (N.counts[key] or 0) + 1
		N.counts[key] = c
		if c > (cap or CAP_KEY) then N.over[key] = (N.over[key] or 0) + 1 return end
	end
	if #N.rows >= CAP_ROWS then N.over.timeline = (N.over.timeline or 0) + 1 return end
	N.rows[#N.rows + 1] = {t = t, kind = kind, line = line}
	N.dirty = true
end

local function dist(pos)
	local r = root()
	return r and (r.Position - pos).Magnitude or -1
end

local function pingMs()
	local ok, v = pcall(function() return Stats.Network.ServerStatsItem["Data Ping"]:GetValue() end)
	return ok and math.floor(tonumber(v) or -1) or -1
end

local function stateName(s)
	return (tostring(s):gsub("Enum%.HumanoidStateType%.", ""))
end

-- ===== incidents (anomalies with the lines around them) =====
local function incident(kind, text)
	local now = os.clock()
	N.lastIncT = now
	local t = now - N.t0
	local ctx = {}
	for i = math.max(1, #N.ring - 13), #N.ring do ctx[#ctx + 1] = N.ring[i] end
	local inc = {t = t, kind = kind, text = text, ctx = ctx, after = {}, untilT = t + 2.5}
	N.incidents[#N.incidents + 1] = inc
	N.open[#N.open + 1] = inc
	log("ANOM", kind .. " " .. text)
	N.saveAt = now + 2.7
end

-- ===== hub awareness =====
local function pollHub()
	local f = env.HanafubukiDebug
	if type(f) ~= "function" then return end
	local ok, d = pcall(f)
	if not (ok and type(d) == "table") then return end
	local s = ("v%s on=[%s] afk=%s/%s reset=%s (%s)"):format(tostring(d.version), table.concat(d.on or {}, ","), tostring(d.afkOn), tostring(d.afkPhase),
		tostring(d.resetRunning), tostring(d.resetStatus))
	if s ~= N.hubState then
		N.hubState = s
		log("HUB", "state " .. s)
	end
end

-- ===== hooks =====
local function caller()
	local ok, sc = pcall(function() return getcallingscript and getcallingscript() end)
	return ok and sc or nil
end

local function onBeat(fromHub, ...)
	local b = N.beat
	local now = os.clock()
	b.n += 1
	local gap = 0
	if b.last > 0 then
		gap = now - b.last
		b.gsum += gap
		b.gmin = math.min(b.gmin, gap)
		b.gmax = math.max(b.gmax, gap)
	end
	b.last = now
	if fromHub then b.hub += 1 end
	if b.n <= 12 or b.n % 40 == 0 then
		log("BEAT", ("#%d from %s gap %.2fs args(%s)"):format(b.n, fromHub and "HUB" or "game", gap, packArgs(...)))
	end
end

local function onRemoteOut(self, method, fromHub, args)
	local cls = self.ClassName
	if cls ~= "RemoteEvent" and cls ~= "RemoteFunction" and cls ~= "UnreliableRemoteEvent" then return end
	local name = self.Name
	N.out += 1
	N.lastT = N.lastT or {}
	N.lastT[name] = os.clock()
	if name == "Beat" then
		if not N.firstOut.Beat then
			N.firstOut.Beat = true
			local sc = caller()
			log("SRC", "Beat first sent by " .. (fromHub and "HUB" or "game") .. (sc and (" script " .. ser(sc)) or ""))
		end
		onBeat(fromHub, table.unpack(args, 1, args.n))
		return
	end
	if N.ignore[name] then return end
	local ck = name .. (fromHub and "#h" or "")
	if not N.firstOut[ck] then
		N.firstOut[ck] = true
		local sc = (not fromHub) and caller() or nil
		log("SRC", name .. " first sent by " .. (fromHub and "HUB" or "game") .. (sc and (" script " .. ser(sc)) or ""))
	end
	local kind = LIFE_REMOTES[name] and "LIFE" or (method == "FireServer" and "OUT" or "INV")
	log(kind, (fromHub and "[hub] " or "") .. (kind == "LIFE" and (method == "FireServer" and "OUT " or "INV ") or "") .. name .. "(" .. packArgs(table.unpack(args, 1, args.n)) .. ")",
		"o:" .. ck, kind == "LIFE" and 400 or CAP_KEY)
end

local function isMine(inst)
	local ch = lp.Character
	if typeof(inst) ~= "Instance" or not ch then return false end
	return inst == ch or inst == lp or inst:IsDescendantOf(ch)
end

local WATCH_PROPS = {CFrame = true, Position = true, AssemblyLinearVelocity = true, Velocity = true, WalkSpeed = true, JumpPower = true,
	JumpHeight = true, PlatformStand = true, Anchored = true, Sit = true}

local function onWrite(self, k, v, fromHub)
	local now = os.clock()
	local tag = fromHub and "HUBSET" or "GAMESET"
	local sk = tag .. k
	local w = N.hubW[sk]
	if not w or now - w.lastT > 0.5 then
		if w and w.n > 1 and not w.closed then
			log(tag, ("%s stopped: %d writes over %.1fs, last %s"):format(k, w.n, w.lastT - w.first, ser(w.last)))
		end
		w = {first = now, lastT = now, n = 1, last = v, tag = tag, key = k}
		N.hubW[sk] = w
		log(tag, ("%s.%s = %s (start of a write streak)"):format(self.Name, k, ser(v)), sk, 150)
	else
		w.n += 1
		w.lastT = now
		w.last = v
	end
	N.lastHubWrite = {t = now, tag = fromHub and "HUB" or "GAME", k = k}
end

local function installHooks()
	if N.hooked or not (hookmetamethod and getnamecallmethod) then return end
	local oldNC, oldNI
	local ncHandler = function(self, ...)
		local m = getnamecallmethod()
		if N.rec and N.alive and not N.busy then
			if m == "FireServer" or m == "InvokeServer" then
				if typeof(self) == "Instance" then
					N.busy = true
					local fromHub = checkcaller and checkcaller() or false
					local args = table.pack(...)
					pcall(onRemoteOut, self, m, fromHub, args)
					N.busy = false
				end
			elseif m == "Kick" and self == lp then
				N.busy = true
				local fromHub = checkcaller and checkcaller() or false
				local msg = ...
				local ok, tb = pcall(debug.traceback)
				log("KICK", ("Kick() called on you by %s: %s | %s"):format(fromHub and "HUB" or "a game script", ser(msg), ok and ser(tb) or "?"))
				N.forceSave = true
				N.busy = false
			elseif (m == "PivotTo" or m == "SetPrimaryPartCFrame" or m == "MoveTo" or m == "TranslateBy") and typeof(self) == "Instance" and isMine(self) then
				N.busy = true
				local fromHub = checkcaller and checkcaller() or false
				local a = ...
				onWrite(self, m, a, fromHub)
				N.busy = false
			elseif (m == "Teleport" or m == "TeleportToPlaceInstance" or m == "TeleportAsync" or m == "TeleportPartyAsync") then
				N.busy = true
				local fromHub = checkcaller and checkcaller() or false
				log("TP", ("%s called by %s (%s)"):format(m, fromHub and "HUB" or "a game script", packArgs(...)))
				N.busy = false
			end
		end
		return oldNC(self, ...)
	end
	local ok = pcall(function()
		oldNC = hookmetamethod(game, "__namecall", newcclosure and newcclosure(ncHandler) or ncHandler)
	end)
	N.hooked = ok and oldNC ~= nil

	-- calls made as Remote.InvokeServer(Remote, ...) or through a saved function skip __namecall; this catches those too
	if hookfunction and N.hooked then
		for _, cls in {"RemoteFunction", "RemoteEvent"} do
			pcall(function()
				local inst = Instance.new(cls)
				local mname = cls == "RemoteFunction" and "InvokeServer" or "FireServer"
				local old
				old = hookfunction(inst[mname], newcclosure and newcclosure(function(self, ...)
					if N.rec and N.alive and not N.busy and typeof(self) == "Instance" then
						local last = N.lastT and N.lastT[self.Name]
						if not (last and os.clock() - last < 0.02) then
							N.busy = true
							local fromHub = checkcaller and checkcaller() or false
							local args = table.pack(...)
							pcall(onRemoteOut, self, mname, fromHub, args)
							N.busy = false
						end
					end
					return old(self, ...)
				end) or function(self, ...) return old(self, ...) end)
				inst:Destroy()
			end)
		end
	end
	if N.hooked and checkcaller then
		local niHandler = function(self, k, v)
			if N.rec and N.alive and WATCH_PROPS[k] and (self == N.rootPart or self == N.hum) then
				local fromHub = checkcaller()
				pcall(onWrite, self, k, v, fromHub)
			end
			return oldNI(self, k, v)
		end
		pcall(function()
			oldNI = hookmetamethod(game, "__newindex", newcclosure and newcclosure(niHandler) or niHandler)
		end)
	end
end

-- ===== incoming remote events =====
local watched = setmetatable({}, {__mode = "k"})
local function onFx(...)
	local a1 = (...)
	local n = select("#", ...)
	local mine = false
	for i = 1, math.min(n, 5) do
		local v = select(i, ...)
		if typeof(v) == "Instance" and isMine(v) then mine = true break end
	end
	if a1 == "lifeSummary" then
		log("LIFE", "IN Fx(" .. packArgs(...) .. ")")
	elseif mine then
		log("FXME", "Fx(" .. packArgs(...) .. ")", "fxm:" .. tostring(a1), 120)
	else
		local k = tostring(a1)
		N.fxOther[k] = (N.fxOther[k] or 0) + 1
		log("IN", "Fx(" .. packArgs(...) .. ")", "fxo:" .. k, 2)
	end
end
local function watchRemote(r)
	if watched[r] or not (r:IsA("RemoteEvent") or r.ClassName == "UnreliableRemoteEvent") then return end
	watched[r] = true
	track(r.OnClientEvent:Connect(function(...)
		local name = r.Name
		if N.ignore[name] then return end
		if name == "Fx" then onFx(...) return end
		N.inn += 1
		log(LIFE_IN[name] and "LIFE" or "IN", name .. "(" .. packArgs(...) .. ")", "i:" .. name, LIFE_IN[name] and 400 or 40)
	end))
end

-- ===== value / attribute / item / animation / drop watchers =====
local function watchAttrs(inst, label)
	track(inst.AttributeChanged:Connect(function(name)
		local life = (label == "Player" and LIFE_ATTR[name]) or (label == "Character" and name == "Age")
		log(life and "LIFE" or "ATTR", label .. "." .. name .. " = " .. ser(inst:GetAttribute(name)), "a:" .. label .. name, life and 400 or CAP_KEY)
	end))
end

local function watchValues(inst, label)
	for _, d in inst:GetDescendants() do
		if d:IsA("ValueBase") then
			track(d.Changed:Connect(function(v) log("VAL", label .. "/" .. d.Name .. " = " .. ser(v), "v:" .. d.Name) end))
		end
	end
end

local function watchItems(container, label)
	track(container.ChildAdded:Connect(function(c) log("ITEM+", label .. " " .. c.ClassName .. " " .. c.Name, "t+" .. c.Name) end))
	track(container.ChildRemoved:Connect(function(c) log("ITEM-", label .. " " .. c.ClassName .. " " .. c.Name, "t-" .. c.Name) end))
end

local MOVERS = {BodyVelocity = true, BodyPosition = true, BodyGyro = true, BodyForce = true, BodyThrust = true, BodyAngularVelocity = true,
	LinearVelocity = true, AngularVelocity = true, AlignPosition = true, AlignOrientation = true, VectorForce = true, RocketPropulsion = true,
	LineForce = true, Torque = true, PlaneConstraint = true, RigidConstraint = true}

local function watchCharacter(ch)
	log("CHAR", "character set " .. ch.Name)
	N.lastPos = nil
	watchAttrs(ch, "Character")
	watchItems(ch, "Char")
	local hum = ch:WaitForChild("Humanoid", 5)
	local rp = ch:WaitForChild("HumanoidRootPart", 5)
	N.hum, N.rootPart = hum, rp
	if hum then
		track(hum.StateChanged:Connect(function(old, new) log("STATE", stateName(old) .. " -> " .. stateName(new), "st", 300) end))
		track(hum.Died:Connect(function() log("LIFE", "Humanoid died") end))
		for _, p in {"WalkSpeed", "JumpPower", "JumpHeight", "PlatformStand", "Sit", "AutoRotate"} do
			track(hum:GetPropertyChangedSignal(p):Connect(function()
				local hw = N.lastHubWrite
				local by = (hw and hw.k == p and os.clock() - hw.t < 0.3) and (" (written by " .. hw.tag .. ")") or " (server or replication)"
				log("STATE", "Humanoid." .. p .. " = " .. ser(hum[p]) .. by, "hp:" .. p, 150)
			end))
		end
		local animator = hum:FindFirstChildOfClass("Animator") or hum:WaitForChild("Animator", 3)
		if animator then
			track(animator.AnimationPlayed:Connect(function(tr)
				local a = tr.Animation
				log("ANIM", (a and a.Name or "?") .. " " .. (a and a.AnimationId or "?"), "an:" .. (a and a.AnimationId or "?"))
			end))
		end
	end
	if rp then
		track(rp:GetPropertyChangedSignal("Anchored"):Connect(function() log("STATE", "RootPart.Anchored = " .. tostring(rp.Anchored), "anch", 100) end))
	end
	track(ch.DescendantAdded:Connect(function(d)
		if MOVERS[d.ClassName] then log("MOVER", "+ " .. d.ClassName .. " " .. d.Name .. " under " .. (d.Parent and d.Parent.Name or "?"), "mv+", 200) end
	end))
	track(ch.DescendantRemoving:Connect(function(d)
		if MOVERS[d.ClassName] then log("MOVER", "- " .. d.ClassName .. " " .. d.Name, "mv-", 200) end
	end))
end

local DROP_PAT = {"drop", "loot", "pickup", "item", "resource"}
local function dropFolders()
	local found = {}
	local function check(f)
		local ln = f.Name:lower()
		for _, p in DROP_PAT do
			if ln:find(p, 1, true) then found[#found + 1] = f break end
		end
	end
	for _, c in workspace:GetChildren() do
		if c:IsA("Folder") or c:IsA("Model") then
			check(c)
			for _, c2 in c:GetChildren() do
				if c2:IsA("Folder") then check(c2) end
			end
		end
	end
	return found
end

local function watchDrops()
	for _, f in dropFolders() do
		if f.Name:lower():find("resource", 1, true) then continue end
		local n = f:GetFullName()
		track(f.ChildAdded:Connect(function(c)
			local p = c:IsA("BasePart") and c.Position or (c:IsA("Model") and c:GetPivot().Position)
			log("DROP+", c.Name .. " in " .. n .. (p and (" at " .. ser(p) .. " dist " .. math.floor(dist(p))) or ""), "d+" .. c.Name, 25)
		end))
		track(f.ChildRemoved:Connect(function(c)
			local p = c:IsA("BasePart") and c.Position or (c:IsA("Model") and c:GetPivot().Position)
			log("DROP-", c.Name .. " in " .. n .. (p and (" at " .. ser(p) .. " dist " .. math.floor(dist(p))) or ""), "d-" .. c.Name, 25)
		end))
	end
end

-- ===== kick / error watchers =====
local function watchKicks()
	track(LogService.MessageOut:Connect(function(msg, mtype)
		if mtype == Enum.MessageType.MessageError then
			log("ERR", ser(msg), "err", 150)
		elseif mtype == Enum.MessageType.MessageWarning then
			local low = tostring(msg):lower()
			if low:find("kick") or low:find("cheat") or low:find("exploit") or low:find("detect") or low:find("ban") or low:find("security") then
				log("ERR", "warn " .. ser(msg), "warn", 60)
			end
		end
	end))
	track(GuiService.ErrorMessageChanged:Connect(function()
		local ok, m = pcall(function() return GuiService:GetErrorMessage() end)
		log("KICK", "GuiService error message: " .. ser(ok and m or "?"))
		N.forceSave = true
	end))
	pcall(function()
		local cg = game:GetService("CoreGui")
		local pg = cg:FindFirstChild("RobloxPromptGui")
		local ov = pg and pg:FindFirstChild("promptOverlay")
		if ov then
			track(ov.ChildAdded:Connect(function(c)
				task.wait(0.3)
				local texts = {}
				for _, d in c:GetDescendants() do
					if d:IsA("TextLabel") and d.Text ~= "" then texts[#texts + 1] = d.Text end
				end
				log("KICK", "Roblox prompt " .. c.Name .. ": " .. ser(table.concat(texts, " | ")))
				N.forceSave = true
			end))
		end
	end)
	track(lp.OnTeleport:Connect(function(state, placeId) log("TP", "OnTeleport " .. tostring(state) .. " place " .. tostring(placeId)) end))
	track(Players.PlayerRemoving:Connect(function(p)
		if p == lp then log("KICK", "local player is being removed (leaving or kicked)") N.forceSave = true end
	end))
end

-- ===== gui watchers: screens appearing and mouse clicks =====
local function guiTail(o)
	local s = o:GetFullName()
	return (s:gsub("^Players%.[^.]+%.PlayerGui%.", ""))
end

local function guiLabel(o)
	if o:IsA("TextButton") or o:IsA("TextLabel") then return ' "' .. o.Text:gsub("%c", " "):sub(1, 40) .. '"' end
	for _, d in o:GetDescendants() do
		if (d:IsA("TextLabel") or d:IsA("TextButton")) and d.Text ~= "" then return ' "' .. d.Text:gsub("%c", " "):sub(1, 40) .. '"' end
	end
	return ""
end

local function watchGui()
	local pg = lp:FindFirstChild("PlayerGui")
	if not pg then return end
	local function bigFrame(o)
		if not (o:IsA("Frame") or o:IsA("ScrollingFrame") or o:IsA("ImageLabel")) then return false end
		local cam = workspace.CurrentCamera
		local vp = cam and cam.ViewportSize or Vector2.new(1920, 1080)
		if o.Size.X.Scale >= 0.3 and o.Size.Y.Scale >= 0.3 then return true end
		return o.AbsoluteSize.X >= vp.X * 0.35 and o.AbsoluteSize.Y >= vp.Y * 0.35
	end
	local function hookObj(o)
		if o:IsA("ScreenGui") then
			track(o:GetPropertyChangedSignal("Enabled"):Connect(function() log("GUI", "ScreenGui " .. o.Name .. " Enabled = " .. tostring(o.Enabled), "ge:" .. o.Name, 40) end))
		elseif bigFrame(o) then
			track(o:GetPropertyChangedSignal("Visible"):Connect(function()
				log("GUI", "screen " .. guiTail(o) .. " Visible = " .. tostring(o.Visible) .. guiLabel(o), "gv:" .. o.Name, 30)
			end))
		end
	end
	for _, d in pg:GetDescendants() do pcall(hookObj, d) end
	track(pg.DescendantAdded:Connect(function(d)
		if d:IsA("ScreenGui") then log("GUI", "+ScreenGui " .. d.Name .. " enabled=" .. tostring(d.Enabled), "g+:" .. d.Name, 20) end
		pcall(hookObj, d)
	end))
	track(pg.DescendantRemoving:Connect(function(d)
		if d:IsA("ScreenGui") then log("GUI", "-ScreenGui " .. d.Name, "g-:" .. d.Name, 20) end
	end))
	track(UIS.InputBegan:Connect(function(i)
		if i.UserInputType ~= Enum.UserInputType.MouseButton1 and i.UserInputType ~= Enum.UserInputType.Touch then return end
		local p = i.Position
		local objs = {}
		pcall(function() objs = pg:GetGuiObjectsAtPosition(p.X, p.Y) end)
		if #objs == 0 then
			pcall(function() objs = pg:GetGuiObjectsAtPosition(p.X, p.Y - GuiService:GetGuiInset().Y) end)
		end
		local parts = {}
		for _, o in objs do
			if o:IsA("GuiButton") then parts[#parts + 1] = "[" .. guiTail(o) .. guiLabel(o) .. "]" end
			if #parts >= 3 then break end
		end
		if #parts == 0 then
			for k, o in objs do
				if k > 2 then break end
				parts[#parts + 1] = "(" .. o.ClassName .. " " .. guiTail(o) .. guiLabel(o) .. ")"
			end
		end
		log("CLICK", ("at %d,%d: %s"):format(math.floor(p.X), math.floor(p.Y), #parts > 0 and table.concat(parts, " ") or "no gui"), "click", 600)
	end))
end

-- ===== snapshot =====
local function sec(title) N.snap[#N.snap + 1] = "== " .. title .. " ==" end
local function add(s) N.snap[#N.snap + 1] = s end

local function dumpAttrs(inst)
	local keys = {}
	for k in inst:GetAttributes() do keys[#keys + 1] = k end
	table.sort(keys)
	for _, k in keys do add(k .. " = " .. ser(inst:GetAttribute(k))) end
end

local function have(name)
	local ok, v = pcall(function() return env[name] ~= nil or _G[name] ~= nil or (getfenv and getfenv()[name] ~= nil) end)
	return ok and v
end

local function snapshot()
	N.snap = {}
	sec("IDENTITY")
	local name = "?"
	pcall(function() name = game:GetService("MarketplaceService"):GetProductInfo(game.PlaceId).Name end)
	add(("place=%s game=%s job=%s"):format(game.PlaceId, game.GameId, game.JobId))
	add("name=" .. name)
	add(("players=%d | user=%s id=%s | ping=%dms fps=%d"):format(#Players:GetPlayers(), lp.Name, lp.UserId, pingMs(), math.floor(N.fps)))
	sec("CLIENT")
	local exec = "?"
	pcall(function() exec = (identifyexecutor and table.concat({identifyexecutor()}, " ")) or (getexecutorname and getexecutorname()) or "?" end)
	add("executor = " .. exec)
	pcall(function() add("roblox = " .. version()) end)
	local feats = {}
	for _, f in {"hookmetamethod", "getnamecallmethod", "checkcaller", "getcallingscript", "getconnections", "firesignal", "writefile", "setclipboard", "getscripts", "getgc", "isnetworkowner", "newcclosure"} do
		feats[#feats + 1] = f .. "=" .. tostring(have(f))
	end
	add(table.concat(feats, " "))
	pollHub()
	if N.hubState ~= "" then sec("HUB STATE") add(N.hubState) end
	sec("PLAYER ATTRIBUTES")
	dumpAttrs(lp)
	local ch = lp.Character
	sec("CHARACTER ATTRIBUTES")
	if ch then dumpAttrs(ch) end
	sec("HUMANOID")
	local hum = ch and ch:FindFirstChildOfClass("Humanoid")
	if hum then
		for _, p in {"Health", "MaxHealth", "WalkSpeed", "JumpPower", "JumpHeight", "UseJumpPower", "HipHeight", "RigType", "AutoRotate", "PlatformStand", "Sit"} do
			local ok, v = pcall(function() return hum[p] end)
			if ok then add(p .. " = " .. ser(v)) end
		end
		add("State = " .. stateName(hum:GetState()))
	end
	sec("CHARACTER MOVERS, SCRIPTS AND ROOT PART")
	if ch then
		local r = root()
		if r then
			add(("root pos=%s vel=%s anchored=%s massless=%s"):format(ser(r.Position), ser(r.AssemblyLinearVelocity), tostring(r.Anchored), tostring(r.Massless)))
			pcall(function() if isnetworkowner then add("network owner of root = " .. tostring(isnetworkowner(r))) end end)
		end
		for _, d in ch:GetDescendants() do
			if MOVERS[d.ClassName] or d:IsA("LocalScript") or d:IsA("Script") then add(d.ClassName .. " " .. d:GetFullName()) end
		end
	end
	sec("TOOLS")
	for _, c in (lp:FindFirstChild("Backpack") and lp.Backpack:GetChildren() or {}) do add("Backpack: " .. c.Name) end
	if ch then for _, c in ch:GetChildren() do if c:IsA("Tool") then add("Equipped: " .. c.Name) end end end
	sec("REMOTES")
	local n = 0
	for _, scope in {RS, game:GetService("ReplicatedFirst"), workspace, lp} do
		for _, d in scope:GetDescendants() do
			if d:IsA("RemoteEvent") or d:IsA("RemoteFunction") or d:IsA("UnreliableRemoteEvent") then
				n += 1
				if n <= 600 then add(d.ClassName .. " " .. d:GetFullName()) end
			end
		end
	end
	if n > 600 then add("...(" .. n .. " total)") end
	sec("SCRIPTS THAT MAY BE ANTI-CHEAT (name or path contains anti, cheat, detect, guard, secur, check, kick, ban, flag, beat, valid, verify)")
	pcall(function()
		if not getscripts then add("getscripts unavailable") return end
		local KEY = {"anti", "cheat", "detect", "guard", "secur", "check", "kick", "ban", "flag", "beat", "valid", "verify", "exploit"}
		local shown = 0
		for _, s in getscripts() do
			if shown >= 80 then break end
			local okp, path = pcall(s.GetFullName, s)
			path = okp and path or s.Name
			local low = path:lower()
			for _, k in KEY do
				if low:find(k, 1, true) then shown += 1 add(s.ClassName .. " " .. path) break end
			end
		end
		add("(" .. #getscripts() .. " scripts total)")
	end)
	sec("COLLECTIONSERVICE TAGS")
	local tags = CS:GetAllTags()
	table.sort(tags)
	for _, t in tags do add(t .. " x" .. #CS:GetTagged(t)) end
	sec("SCREENGUIS (PlayerGui)")
	local pg = lp:FindFirstChild("PlayerGui")
	if pg then
		for _, g in pg:GetChildren() do
			if g:IsA("ScreenGui") then add(("%s enabled=%s children=%d"):format(g.Name, tostring(g.Enabled), #g:GetDescendants())) end
		end
	end
	sec("GUI BUTTONS (visible)")
	local gb = 0
	if pg then
		for _, b in pg:GetDescendants() do
			if (b:IsA("TextButton") or b:IsA("ImageButton")) and b.Visible then
				gb += 1
				if gb <= 150 then add(b:GetFullName() .. guiLabel(b)) end
			end
		end
	end
	sec("PLAYERS NEARBY (150 studs)")
	local r0 = root()
	if r0 then
		for _, p in Players:GetPlayers() do
			local c = p.Character
			local pr = c and c:FindFirstChild("HumanoidRootPart")
			if p ~= lp and pr and (pr.Position - r0.Position).Magnitude <= 150 then add(("[%.0f] %s"):format((pr.Position - r0.Position).Magnitude, p.Name)) end
		end
	end
	sec("PROMPTS WITHIN 40 STUDS")
	if r0 then
		for _, d in workspace:GetDescendants() do
			if d:IsA("ProximityPrompt") then
				local par = d.Parent
				local pos = par and (par:IsA("BasePart") and par.Position or (par:IsA("Attachment") and par.WorldPosition))
				if pos and (pos - r0.Position).Magnitude <= 40 then
					add(("[%.0f] action=%s object=%s hold=%s path=%s"):format((pos - r0.Position).Magnitude, d.ActionText, d.ObjectText, d.HoldDuration, d:GetFullName()))
				end
			end
		end
	end
	sec("WORKSPACE OVERVIEW (top-level: class, descendants)")
	for _, c in workspace:GetChildren() do
		if not c:IsA("Terrain") and not Players:GetPlayerFromCharacter(c) then
			add(("%s %s  children=%d descendants=%d"):format(c.ClassName, c.Name, #c:GetChildren(), #c:GetDescendants()))
		end
	end
	sec("DROP-LIKE FOLDERS (contents sample)")
	for _, f in dropFolders() do
		local names = {}
		for i, c in f:GetChildren() do
			if i > 8 then names[#names + 1] = "..." break end
			names[#names + 1] = c.Name
		end
		add(f:GetFullName() .. " (" .. #f:GetChildren() .. "): " .. table.concat(names, ", "))
	end
end

-- ===== frame sampler: pose line, jump detection, summaries, autosave =====
local rayParams = RaycastParams.new()
rayParams.FilterType = Enum.RaycastFilterType.Exclude

local function groundHeight(pos)
	local ch = lp.Character
	if not ch then return nil end
	rayParams.FilterDescendantsInstances = {ch}
	local ok, res = pcall(function() return workspace:Raycast(pos, Vector3.new(0, -600, 0), rayParams) end)
	if ok and res then return pos.Y - res.Position.Y end
	return nil
end

local function causeOfMove(now)
	local hw = N.lastHubWrite
	if hw and now - hw.t < 0.35 and (hw.k == "CFrame" or hw.k == "Position" or hw.k == "PivotTo" or hw.k == "SetPrimaryPartCFrame" or hw.k == "MoveTo" or hw.k == "TranslateBy") then
		return ("%s wrote %s %.3fs before"):format(hw.tag, hw.k, now - hw.t)
	end
	return "no local write seen: server pull, physics or another script"
end

local saveShort -- defined with the report

local function onFrame(dt)
	if not (N.alive and N.rec) then N.lastPos = nil return end
	local now = os.clock()
	N.fps = N.fps * 0.9 + (1 / math.max(dt, 0.001)) * 0.1
	local r = N.rootPart
	if not (r and r.Parent) then r = root() N.rootPart = r end
	-- close finished hub write streaks and incident windows
	for k, w in N.hubW do
		if now - w.lastT > 0.5 and w.n > 1 and not w.closed then
			w.closed = true
			log(w.tag, ("%s stopped: %d writes over %.1fs, last %s"):format(w.key, w.n, w.lastT - w.first, ser(w.last)))
		end
	end
	if #N.open > 0 then
		local t = now - N.t0
		for i = #N.open, 1, -1 do
			if t > N.open[i].untilT then table.remove(N.open, i) end
		end
	end
	if now - N.fxAt >= 5 then
		N.fxAt = now
		local parts = {}
		for k, c in N.fxOther do parts[#parts + 1] = k .. " " .. c end
		if #parts > 0 then
			table.sort(parts)
			log("FXSUM", "other players' effects since start: " .. table.concat(parts, ", "), "fxsum", 2000)
		end
		pollHub()
	end
	if r then
		local pos, vel = r.Position, r.AssemblyLinearVelocity
		local speed = vel.Magnitude
		if pos.X ~= pos.X or pos.Y ~= pos.Y or speed ~= speed then
			incident("NAN", "position or velocity is NaN")
		elseif N.lastPos and N.lastChar == lp.Character then
			local d = (pos - N.lastPos).Magnitude
			local allow = N.tpBase + (N.maxSpeed + math.min(speed, 400)) * dt
			if d > allow and now - N.lastIncT > 0.25 then
				local agl = groundHeight(pos)
				local owner = "?"
				pcall(function() if isnetworkowner then owner = tostring(isnetworkowner(r)) end end)
				local hum = N.hum
				incident("TELEPORT", ("%.1f studs in one frame of %.0f ms (allowed %.1f) %s -> %s dy=%+.1f speed=%.0f above ground=%s state=%s netowner=%s | cause: %s"):format(
					d, dt * 1000, allow, ser(N.lastPos), ser(pos), pos.Y - N.lastPos.Y, speed, agl and ("%.1f"):format(agl) or "?",
					hum and stateName(hum:GetState()) or "?", owner, causeOfMove(now)))
			end
		end
		if speed == speed then
			if speed > N.velSpike and not N.velHigh then
				N.velHigh = true
				incident("VELSPIKE", ("speed %.0f studs/s vel=%s | cause: %s"):format(speed, ser(vel), causeOfMove(now)))
			elseif speed < N.velSpike * 0.5 then
				N.velHigh = false
			end
		end
		N.lastPos, N.lastChar = pos, lp.Character
		if now - N.poseAt >= 1 then
			N.poseAt = now
			N.poseN += 1
			local hum = N.hum
			local agl = groundHeight(pos)
			log("POSE", ("pos=%s speed=%.0f vy=%+.0f ws=%s state=%s hp=%s agl=%s ping=%d fps=%d"):format(ser(pos), speed, vel.Y,
				hum and ser(hum.WalkSpeed) or "?", hum and stateName(hum:GetState()) or "?", hum and tostring(math.floor(hum.Health)) or "?",
				agl and ("%.1f"):format(agl) or "?", pingMs(), math.floor(N.fps)), "pose", 4000)
		end
	else
		N.lastPos = nil
	end
	-- autosave: after an incident (once its window is closed), on any kick signal, and every 20 s while data changed
	if N.forceSave then
		N.forceSave = false
		saveShort("kick signal")
	elseif N.saveAt and now >= N.saveAt then
		N.saveAt = nil
		saveShort("incident")
	elseif N.dirty and now - N.autoAt > 20 then
		saveShort("timer")
	end
end

-- ===== report =====
local SHORT_KINDS = PRIO
local function nearIncident(t)
	for _, inc in N.incidents do
		if math.abs(t - inc.t) <= 8 then return true end
	end
	return false
end

local function redactText(text)
	if not N.redact then return text end
	local function esc(s) return (tostring(s):gsub("%p", "%%%0")) end
	text = text:gsub(esc(lp.Name), "<me>"):gsub(esc(lp.UserId), "<myid>")
	if lp.DisplayName ~= lp.Name then text = text:gsub(esc(lp.DisplayName), "<me>") end
	return text
end

local function buildReport(short)
	local parts = {("NCR Recon %s (%s) | %s | hooked=%s | recorded %.0fs | rows %d | OUT %d IN %d | ping %dms"):format(VERSION, short and "SHORT" or "FULL",
		os.date("%Y-%m-%d %H:%M:%S"), tostring(N.hooked), os.clock() - N.t0, #N.rows, N.out, N.inn, pingMs())}
	if #N.snap > 0 then parts[#parts + 1] = table.concat(N.snap, "\n") end
	parts[#parts + 1] = ("== INCIDENTS (%d) : a jump bigger than %.0f studs + %.0f studs/s * frame time is an incident =="):format(#N.incidents, N.tpBase, N.maxSpeed)
	for i, inc in N.incidents do
		local blk = {("-- #%d at %.2fs %s %s"):format(i, inc.t, inc.kind, inc.text), "   before:"}
		for _, l in inc.ctx do blk[#blk + 1] = "   " .. l end
		blk[#blk + 1] = "   after:"
		for _, l in inc.after do blk[#blk + 1] = "   " .. l end
		parts[#parts + 1] = table.concat(blk, "\n")
	end
	local b = N.beat
	parts[#parts + 1] = ("== BEAT remote == sent %d times (%d by the hub) | gap avg %.2fs min %.2fs max %.2fs"):format(b.n, b.hub, b.n > 1 and b.gsum / (b.n - 1) or 0, b.gmin < 1e8 and b.gmin or 0, b.gmax)
	local rows = {}
	local poseSeen = 0
	for _, row in N.rows do
		if not short then
			rows[#rows + 1] = row.line
		elseif SHORT_KINDS[row.kind] then
			if row.kind == "POSE" then
				poseSeen += 1
				if poseSeen % 10 == 1 or nearIncident(row.t) then rows[#rows + 1] = row.line end
			else
				rows[#rows + 1] = row.line
			end
		end
	end
	if short and #rows > 2500 then
		local cut = {"... (" .. (#rows - 2500) .. " older lines left out of the short report, use FULL) ..."}
		for i = #rows - 2499, #rows do cut[#cut + 1] = rows[i] end
		rows = cut
	end
	parts[#parts + 1] = "== TIMELINE (OUT/INV=your calls, [hub]=sent by the executor script, IN=server events, LIFE, FXME=effects on you, POSE, ANOM, HUBSET/GAMESET, STATE, MOVER, CLICK, GUI, KICK, ERR, MARK) =="
	parts[#parts + 1] = table.concat(rows, "\n")
	local sup = {}
	for k, v in pairs(N.over) do sup[#sup + 1] = k .. " +" .. v end
	if #sup > 0 then table.sort(sup) parts[#parts + 1] = "== SUPPRESSED (per-key cap) ==\n" .. table.concat(sup, "\n") end
	return redactText(table.concat(parts, "\n"))
end

saveShort = function(reason)
	N.autoAt = os.clock()
	N.dirty = false
	if writefile then
		local ok = pcall(writefile, "NCR_autosave.txt", buildReport(true))
		if ok and reason ~= "timer" then log("MARK", "autosaved NCR_autosave.txt (" .. reason .. ")") end
	end
end

-- ===== UI =====
local function parentGui()
	local ok, h = pcall(function() return gethui and gethui() end)
	if ok and h then return h end
	local ok2, cg = pcall(function() return game:GetService("CoreGui") end)
	if ok2 and cg then return cg end
	return lp:WaitForChild("PlayerGui")
end

local gui = Instance.new("ScreenGui")
gui.Name = "NCRRecon"
gui.ResetOnSpawn = false
gui.DisplayOrder = 999
gui.Parent = parentGui()

local PINK, ACC, BG, CARD = Color3.fromRGB(255, 183, 197), Color3.fromRGB(240, 128, 168), Color3.fromRGB(17, 13, 24), Color3.fromRGB(30, 23, 42)
local function mk(class, props, par)
	local o = Instance.new(class)
	for k, v in pairs(props) do o[k] = v end
	o.Parent = par
	return o
end
local function round(o, r) mk("UICorner", {CornerRadius = UDim.new(0, r)}, o) end

local win = mk("Frame", {Size = UDim2.fromOffset(372, 470), Position = UDim2.new(0, 40, 0.5, -235), BackgroundColor3 = BG, BorderSizePixel = 0, Active = true}, gui)
round(win, 12)
mk("UIStroke", {Color = ACC, Transparency = 0.55, Thickness = 1.4}, win)
local title = mk("Frame", {Size = UDim2.new(1, 0, 0, 38), BackgroundTransparency = 1, Active = true}, win)
mk("TextLabel", {Size = UDim2.new(1, -90, 1, 0), Position = UDim2.fromOffset(14, 0), BackgroundTransparency = 1, Text = "NCR Recon  " .. VERSION, Font = Enum.Font.GothamBold, TextSize = 16, TextColor3 = PINK, TextXAlignment = Enum.TextXAlignment.Left}, title)

local function button(text, x, y, w, color, cb)
	local b = mk("TextButton", {Size = UDim2.fromOffset(w, 34), Position = UDim2.fromOffset(x, y), BackgroundColor3 = color or CARD, Text = text, Font = Enum.Font.GothamBold, TextSize = 13, TextColor3 = Color3.new(1, 1, 1), AutoButtonColor = true, BorderSizePixel = 0}, win)
	round(b, 8)
	b.MouseButton1Click:Connect(function() local ok, e = pcall(cb, b) if not ok then warn("[NCR] " .. tostring(e)) end end)
	return b
end

local status = mk("TextLabel", {Size = UDim2.new(1, -28, 0, 92), Position = UDim2.fromOffset(14, 44), BackgroundColor3 = CARD, Text = "", Font = Enum.Font.Code, TextSize = 12, TextColor3 = PINK, TextXAlignment = Enum.TextXAlignment.Left, TextYAlignment = Enum.TextYAlignment.Top, TextWrapped = true, BorderSizePixel = 0}, win)
round(status, 8)
mk("UIPadding", {PaddingLeft = UDim.new(0, 8), PaddingTop = UDim.new(0, 6)}, status)

local msg = "Starting"
local function say(s) msg = s end

local recBtn
local function setRec(on)
	N.rec = on
	if on then installHooks() end
	if recBtn then recBtn.Text = on and "STOP" or "REC" end
	say(on and (N.hooked and "Recording (calls, movement, kicks, GUI)" or "Recording without hooks: hookmetamethod unavailable") or "Stopped")
end

button("SNAPSHOT", 14, 146, 166, CARD, function() snapshot() say("Snapshot taken (" .. #N.snap .. " lines)") end)
recBtn = button("STOP", 186, 146, 172, Color3.fromRGB(150, 40, 80), function() setRec(not N.rec) end)

local markBox = mk("TextBox", {Size = UDim2.fromOffset(250, 34), Position = UDim2.fromOffset(14, 190), BackgroundColor3 = CARD, Text = "", PlaceholderText = "what you just did (e.g. hub AFK on)", Font = Enum.Font.Gotham, TextSize = 12, TextColor3 = Color3.new(1, 1, 1), PlaceholderColor3 = Color3.fromRGB(140, 120, 150), ClearTextOnFocus = false, BorderSizePixel = 0}, win)
round(markBox, 8)
local function mark()
	local r = root()
	N.marks += 1
	local wasRec = N.rec
	N.rec = true
	log("MARK", (markBox.Text ~= "" and markBox.Text or "mark " .. N.marks) .. (r and (" @ " .. ser(r.Position)) or ""))
	N.rec = wasRec
	say("Mark #" .. N.marks .. " added")
end
button("MARK", 270, 190, 88, ACC, mark)

local function numBox(label, x, w, init, apply)
	local box = mk("TextBox", {Size = UDim2.fromOffset(w, 30), Position = UDim2.fromOffset(x, 234), BackgroundColor3 = CARD, Text = tostring(init), PlaceholderText = label, Font = Enum.Font.Gotham, TextSize = 12, TextColor3 = Color3.new(1, 1, 1), ClearTextOnFocus = false, BorderSizePixel = 0}, win)
	round(box, 8)
	box.FocusLost:Connect(function()
		local v = tonumber(box.Text)
		if v then apply(v) say(label .. " = " .. v) end
	end)
end
mk("TextLabel", {Size = UDim2.fromOffset(344, 14), Position = UDim2.fromOffset(14, 268), BackgroundTransparency = 1, Text = "jump base (studs)  |  normal speed (studs/s)  |  ignore remotes", Font = Enum.Font.Gotham, TextSize = 10, TextColor3 = Color3.fromRGB(150, 130, 160), TextXAlignment = Enum.TextXAlignment.Left}, win)
numBox("jump base", 14, 70, N.tpBase, function(v) N.tpBase = v end)
numBox("normal speed", 90, 90, N.maxSpeed, function(v) N.maxSpeed = v end)
local ignoreBox = mk("TextBox", {Size = UDim2.fromOffset(162, 30), Position = UDim2.fromOffset(196, 234), BackgroundColor3 = CARD, Text = "", PlaceholderText = "e.g. MapFog, FarTrees", Font = Enum.Font.Gotham, TextSize = 12, TextColor3 = Color3.new(1, 1, 1), ClearTextOnFocus = false, BorderSizePixel = 0}, win)
round(ignoreBox, 8)
ignoreBox.FocusLost:Connect(function()
	N.ignore = {}
	for n in ignoreBox.Text:gmatch("[^,%s]+") do N.ignore[n] = true end
	say("Ignoring: " .. ignoreBox.Text)
end)

local function copy(text)
	if setclipboard then setclipboard(text) say("Copied " .. #text .. " chars") else say("No setclipboard: use SAVE") end
end
button("COPY SHORT", 14, 292, 166, Color3.fromRGB(150, 40, 80), function() copy(buildReport(true)) end)
button("COPY FULL", 186, 292, 172, CARD, function() copy(buildReport(false)) end)
button("SAVE FILES", 14, 336, 166, CARD, function()
	if not writefile then say("No writefile") return end
	local stamp = os.time()
	writefile(("NCR_short_%s_%d.txt"):format(game.PlaceId, stamp), buildReport(true))
	writefile(("NCR_full_%s_%d.txt"):format(game.PlaceId, stamp), buildReport(false))
	say("Saved NCR_short_/NCR_full_ " .. stamp)
end)
button("CLEAR LOG", 186, 336, 172, CARD, function()
	N.rows, N.ring, N.counts, N.over, N.incidents, N.open, N.fxOther = {}, {}, {}, {}, {}, {}, {}
	N.out, N.inn, N.marks, N.poseN = 0, 0, 0, 0
	N.beat = {n = 0, last = 0, gsum = 0, gmin = 1e9, gmax = 0, hub = 0}
	N.t0 = os.clock()
	say("Timeline cleared")
end)
button("Hide my name: ON", 14, 380, 166, CARD, function(b)
	N.redact = not N.redact
	b.Text = "Hide my name: " .. (N.redact and "ON" or "OFF")
end)
button("UNLOAD", 186, 380, 172, Color3.fromRGB(90, 30, 50), function() if env.NCR_Unload then env.NCR_Unload() end end)
mk("TextLabel", {Size = UDim2.fromOffset(344, 40), Position = UDim2.fromOffset(14, 422), BackgroundTransparency = 1, Text = "Send COPY SHORT after a kick or a pull. It is also autosaved to NCR_autosave.txt. F8 mark, F7 rec on/off, RightShift hides.", Font = Enum.Font.Gotham, TextSize = 11, TextColor3 = Color3.fromRGB(150, 130, 160), TextWrapped = true, TextXAlignment = Enum.TextXAlignment.Left, TextYAlignment = Enum.TextYAlignment.Top}, win)

-- drag
local dragging, dStart, wStart
track(title.InputBegan:Connect(function(i)
	if i.UserInputType == Enum.UserInputType.MouseButton1 or i.UserInputType == Enum.UserInputType.Touch then
		dragging, dStart, wStart = true, i.Position, win.Position
		i.Changed:Connect(function() if i.UserInputState == Enum.UserInputState.End then dragging = false end end)
	end
end))
track(UIS.InputChanged:Connect(function(i)
	if dragging and (i.UserInputType == Enum.UserInputType.MouseMovement or i.UserInputType == Enum.UserInputType.Touch) then
		local d = i.Position - dStart
		win.Position = UDim2.new(wStart.X.Scale, wStart.X.Offset + d.X, wStart.Y.Scale, wStart.Y.Offset + d.Y)
	end
end))
track(UIS.InputBegan:Connect(function(i, gp)
	if i.KeyCode == Enum.KeyCode.RightShift then win.Visible = not win.Visible
	elseif i.KeyCode == Enum.KeyCode.F8 and not gp then mark()
	elseif i.KeyCode == Enum.KeyCode.F7 and not gp then setRec(not N.rec) end
end))

-- ===== start =====
for _, d in RS:GetDescendants() do watchRemote(d) end
track(RS.DescendantAdded:Connect(watchRemote))
watchAttrs(lp, "Player")
watchValues(lp, "Player")
local bp = lp:FindFirstChild("Backpack")
if bp then watchItems(bp, "Backpack") end
if lp.Character then task.spawn(watchCharacter, lp.Character) end
track(lp.CharacterAdded:Connect(function(ch) task.spawn(watchCharacter, ch) end))
watchDrops()
pcall(watchKicks)
pcall(watchGui)
track(PPS.PromptTriggered:Connect(function(prompt, plr)
	if plr == lp then
		log("PROMPT", ("triggered action=%s object=%s path=%s"):format(prompt.ActionText, prompt.ObjectText, prompt:GetFullName()), "p:" .. prompt.ActionText)
	end
end))
track(RunService.Heartbeat:Connect(function(dt) local ok, e = pcall(onFrame, dt) if not ok then N.frameErr = tostring(e) end end))
installHooks()
setRec(true)
task.delay(1.5, function() if N.alive then pcall(snapshot) end end)

task.spawn(function()
	while N.alive do
		local r = root()
		local hum = N.hum
		status.Text = ("%s\nhook=%s rec=%s | OUT %d IN %d | lines %d | incidents %d\nbeat %d | ping %dms fps %d\n%s%s"):format(msg, N.hooked and "ok" or "NO", N.rec and "ON" or "off",
			N.out, N.inn, #N.rows, #N.incidents, N.beat.n, pingMs(), math.floor(N.fps),
			r and ("pos %s state %s"):format(ser(r.Position), hum and stateName(hum:GetState()) or "?") or "no character",
			N.frameErr and ("\nframe error: " .. N.frameErr:sub(1, 60)) or "")
		task.wait(0.25)
	end
end)

env.NCR_Unload = function()
	pcall(saveShort, "unload")
	N.alive, N.rec = false, false
	for _, c in N.conns do pcall(function() c:Disconnect() end) end
	if gui then gui:Destroy() end
	env.NCR_Unload = nil
end
env.NCR_Report = function(short) return buildReport(short ~= false) end

say("Recording. Do your test, then COPY SHORT.")
