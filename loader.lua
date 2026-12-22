-- HANAFUBUKI loader (key system)  | Ninja Civilization [UPDATE 1.2] | place 136461034864876
-- Loads small modules one by one so no single chunk gets too big, and shows any error on screen.
local env = (getgenv and getgenv()) or _G
if env.HanafubukiUnload then pcall(env.HanafubukiUnload) end
if env.SakuraUnload then pcall(env.SakuraUnload) end

local BASE = "__BASE__"
local HUB = {st = {alive = true, introActive = true}, conns = {}, refresh = {}}

local function showError(where, err)
	local text = "HANAFUBUKI failed in module '" .. tostring(where) .. "':\n" .. tostring(err)
	warn(text)
	pcall(function()
		if setclipboard then setclipboard(text) end
		local g = Instance.new("ScreenGui")
		g.Name = "HanafubukiError"
		g.ResetOnSpawn = false
		g.DisplayOrder = 10000
		g.Parent = (gethui and gethui()) or game:GetService("CoreGui")
		local f = Instance.new("Frame")
		f.Size, f.Position = UDim2.fromOffset(620, 150), UDim2.new(0.5, -310, 0, 40)
		f.BackgroundColor3 = Color3.fromRGB(40, 12, 20)
		f.BorderSizePixel = 0
		f.Parent = g
		local l = Instance.new("TextLabel")
		l.Size = UDim2.new(1, -16, 1, -16)
		l.Position = UDim2.fromOffset(8, 8)
		l.BackgroundTransparency = 1
		l.TextWrapped = true
		l.TextXAlignment, l.TextYAlignment = Enum.TextXAlignment.Left, Enum.TextYAlignment.Top
		l.TextColor3 = Color3.fromRGB(255, 190, 200)
		l.Font, l.TextSize = Enum.Font.Code, 13
		l.Text = text .. "\n(copied to your clipboard)"
		l.Parent = f
		task.delay(60, function() g:Destroy() end)
	end)
end

local function unload()
	local st = HUB.st
	if not st.alive then return end
	st.alive = false
	if HUB.S then HUB.S.gather, HUB.S.autoReset = false, false end
	pcall(function() HUB.reset.state.running = false end)
	pcall(function() HUB.afk.stop("unloaded") end)
	pcall(function() HUB.setBlock(false) end)
	pcall(function() if HUB.saveConfig then HUB.saveConfig() end end)
	for _, c in HUB.conns do pcall(function() c:Disconnect() end) end
	if st.introCleanup then pcall(st.introCleanup) end
	if HUB.ui then
		pcall(function() HUB.ui.espHolder:Destroy() end)
		pcall(function() HUB.ui.gui:Destroy() end)
	end
	env.HanafubukiUnload = nil
end
HUB.unload = unload
env.HanafubukiUnload = unload

if BASE:sub(1, 2) == "__" then
	showError("loader", "Use the loadstring from the Discord server, not this file.")
	unload()
	return
end
local key = tostring(env.Key or env.script_key or ""):gsub("%s", "")
if key == "" then
	showError("key", 'No key. Put getgenv().Key = "YOUR-KEY" above the loadstring. Get a key with /getkey in the Discord.')
	unload()
	return
end
local okId, hwid = pcall(function() return (gethwid and gethwid()) or game:GetService("RbxAnalyticsService"):GetClientId() end)
if not okId or type(hwid) ~= "string" or hwid == "" then
	showError("key", "Could not read a device id from this executor.")
	unload()
	return
end
local HttpService = game:GetService("HttpService")
local okNet, raw = pcall(function()
	return game:HttpGet(BASE .. "/bundle?key=" .. HttpService:UrlEncode(key) .. "&hwid=" .. HttpService:UrlEncode(hwid) .. "&t=" .. tostring(os.time()))
end)
if not okNet then
	showError("key server", "could not reach the key server: " .. tostring(raw))
	unload()
	return
end
local okJson, bundle = pcall(function() return HttpService:JSONDecode(raw) end)
if not okJson or type(bundle) ~= "table" then
	showError("key server", "bad reply from the key server")
	unload()
	return
end
if not bundle.ok then
	showError("key", tostring(bundle.msg))
	unload()
	return
end
HUB.key, HUB.loaderUrl = key, BASE .. "/l"
-- the key server says which kind of key this is; a reply without a tier counts as premium so paid users are never locked out
HUB.premium = bundle.tier ~= "free"

-- A module that yields or requires game code can leave this thread without the Plugin capability,
-- and the next module then cannot touch the menu under CoreGui. Put the identity back between steps.
local setIdentity = setthreadidentity or setidentity or set_thread_identity
local getIdentity = getthreadidentity or getidentity or get_thread_identity
if setIdentity then pcall(setIdentity, 8) end
local expected = getIdentity and getIdentity()
local function restoreIdentity(after)
	if getIdentity and getIdentity() ~= expected then
		warn("[Hanafubuki] thread identity changed from " .. tostring(expected) .. " to " .. tostring(getIdentity()) .. " after " .. after)
	end
	if setIdentity then pcall(setIdentity, 8) end
end
local previous = "download"

for _, name in bundle.order do
	local src = bundle.mods[name]
	if type(src) ~= "string" or #src < 20 then
		showError(name, "module missing from the bundle")
		unload()
		return
	end
	local fn, cerr = loadstring(src, "=" .. name)
	if not fn then
		showError(name, "compile error: " .. tostring(cerr))
		unload()
		return
	end
	restoreIdentity(previous)
	previous = name
	local okRun, res = pcall(fn, HUB)
	if not okRun then
		showError(name, res)
		unload()
		return
	end
	if res == false then
		unload()
		return
	end
end

-- label refresh loop and start
restoreIdentity(previous)
local notify = HUB.notify
task.spawn(function()
	while HUB.st.alive do
		for _, fn in HUB.refresh do pcall(fn) end
		task.wait(0.25)
	end
end)
pcall(HUB.reset.resume)
restoreIdentity("resume")
notify(HUB.HUB_NAME .. " v" .. HUB.HUB_VERSION .. " loaded. " .. tostring(HUB.S.menuKey) .. " hides the window.")
if env.HanafubukiNoIntro then
	HUB.st.introActive = false
	HUB.revealWindow(false)
else
	HUB.playIntro(function()
		HUB.st.introActive = false
		HUB.revealWindow(true)
	end)
end
