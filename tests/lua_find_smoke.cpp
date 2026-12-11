// The fast file.Find on "LUA", no game running:
//   lua_find_smoke [GarrysMod folder] [file to write the generated stubs to]
// 1. Next() against a fake string table: walking the candidates gives exactly
//    the entries the game's own loop could match, every one the game's
//    wildcard matcher accepts among them, in the game's order.
// 2. The loop is found once in the installed client.dll of this build's
//    bitness, and both stubs can be built for it (written out for the offline
//    disassembly check).
// 3. The same against the real bytes of each known compile (fixtures copied
//    from the DLLs, no game needed): GMod 2026.11 and 2026.12 (27128702), and
//    refused when both are present, found twice, or a checked byte differs.
// Exit code 0 when every check passes.

#include "../src/lua_find.h"
#include "../src/pe_image.h"

#include <cstdio>
#include <cstring>
#include <fstream>
#include <iterator>
#include <random>
#include <string>
#include <vector>

static int g_failures = 0, g_count = 0;

static void Check(const char* name, bool ok)
{
	++g_count;
	if (!ok)
	{
		++g_failures;
		std::printf("FAIL %s\n", name);
	}
}

// Same virtual layout as the public Source SDK INetworkStringTable (slots
// 0..9), and the same class name as the engine's, so its RTTI matches.
class CNetworkStringTable
{
public:
	std::vector<std::string> entries;
	virtual ~CNetworkStringTable() {}
	virtual const char* GetTableName() const { return "client_lua_files"; }
	virtual int GetTableId() const { return 7; }
	virtual int GetNumStrings() const { return static_cast<int>(entries.size()); }
	virtual int GetMaxStrings() const { return 65536; }
	virtual int GetEntryBits() const { return 16; }
	virtual void SetTick(int) {}
	virtual bool ChangedSinceTick(int) const { return false; }
	virtual int AddString(bool, const char* value, int, const void*) { entries.push_back(value); return static_cast<int>(entries.size()) - 1; }
	virtual const char* GetString(int i) { return i >= 0 && i < static_cast<int>(entries.size()) ? entries[i].c_str() : nullptr; }
};

class CSomethingElse : public CNetworkStringTable
{
public:
	const char* GetTableName() const override { return "other"; }
};

// The game's matcher (client.dll, both bitnesses), byte for byte in behaviour:
// '*' any run, '?' any one byte, everything else equal; case-sensitive.
static bool GameMatch(const char* pattern, const char* s)
{
	const char* star = nullptr;
	const char* resume = nullptr;
	while (*s)
	{
		if (*pattern == '*')
		{
			star = ++pattern;
			if (!*star)
				return true;
			resume = s;
			continue;
		}
		if (*pattern == *s || *pattern == '?')
		{
			++pattern;
			++s;
			continue;
		}
		if (!star)
			return false;
		pattern = star;
		s = ++resume;
	}
	while (*pattern == '*')
		++pattern;
	return *pattern == 0;
}

static int Index(int64_t r) { return static_cast<int32_t>(static_cast<uint32_t>(r)); }
static int Count(int64_t r) { return static_cast<int32_t>(static_cast<uint64_t>(r) >> 32); }

// Every index the patched loop visits, starting as the game does.
static std::vector<int> Walk(CNetworkStringTable& t, const char* pattern)
{
	using namespace lua_find::detail;
	std::vector<int> out;
	int64_t r = Next(&t, pattern, -1);
	while (r != kLeaveToGame && Index(r) >= 0)
	{
		out.push_back(Index(r));
		r = Next(&t, pattern, Index(r));
	}
	return out;
}

static void Logic()
{
	using namespace lua_find::detail;
	uintptr_t base = 0;
	size_t size = 0;
	pe_image::ImageRange(GetModuleHandleW(nullptr), base, size);
	SetEngineRangeForTest(base, size);
	ResetForTest();

	Check("literal: up to '*'", LiteralPart("lua/autorun/*.lua") == "lua/autorun/");
	Check("literal: up to '?'", LiteralPart("lua/a?c.lua") == "lua/a");
	Check("literal: none", LiteralPart("*") == "");
	Check("literal: all", LiteralPart("lua/x.lua") == "lua/x.lua");
	Check("literal: null", LiteralPart(nullptr) == "");

	CNetworkStringTable t;
	t.entries = { "paths", "lua/autorun/b.lua", "addons/x/lua/autorun/a.lua", "lua/autorun/a.lua",
		"lua/autorun/client/c.lua", "lua/Autorun/upper.lua", "lua/autorunner.lua", "gamemodes/darkrp/gamemode/cl_init.lua",
		"lua/autorun/a.lua.bak", "lua/weapons/m9k_ak47.lua", "lua/autorun", "lua/autoru" };
	t.entries.reserve(64);   // entries keep their addresses as the table grows, as the engine's do

	std::vector<int> w = Walk(t, "lua/autorun/*");
	Check("walk: only entries with the literal part", w == std::vector<int>({ 1, 3, 4, 8 }));
	Check("walk: in the game's order (by index)", std::is_sorted(w.begin(), w.end()));
	Check("walk: case-sensitive, like the matcher", std::find(w.begin(), w.end(), 5) == w.end());
	Check("walk: an entry shorter than the literal part is skipped", std::find(w.begin(), w.end(), 11) == w.end());
	Check("count in the high bits", Count(Next(&t, "lua/autorun/*", -1)) == 12);
	Check("none left: -1 with the count", Index(Next(&t, "lua/autorun/*", 8)) == -1 && Count(Next(&t, "lua/autorun/*", 8)) == 12);
	Check("a pattern starting with '*' walks everything", Walk(t, "*").size() == t.entries.size());
	Check("a '?' ends the literal part", Walk(t, "lua/auto?un/*") == std::vector<int>({ 1, 3, 4, 6, 8, 10, 11 }));
	Check("no match at all", Walk(t, "lua/nothing/*").empty());
	Check("an exact name", Walk(t, "lua/autorun/a.lua") == std::vector<int>({ 3, 8 }));

	// Against the game's matcher: every entry it accepts is visited, and every
	// skipped entry is one it rejects.
	const char* patterns[] = { "lua/autorun/*", "lua/autorun/*.lua", "lua/autorun/client/*", "*", "lua/*/a.lua",
		"lua/autorun/?.lua", "addons/*/lua/autorun/*", "lua/autorun", "lua/autoru*", "", "lua/weapons/*", "paths" };
	bool superset = true, skippedRejected = true;
	for (const char* p : patterns)
	{
		std::vector<int> visit = Walk(t, p);
		for (int i = 0; i < static_cast<int>(t.entries.size()); ++i)
		{
			const bool visited = std::find(visit.begin(), visit.end(), i) != visit.end();
			const bool match = GameMatch(p, t.entries[i].c_str());
			if (match && !visited)
				superset = false;
			if (!visited && match)
				skippedRejected = false;
		}
	}
	Check("every match is visited", superset);
	Check("every skipped entry is rejected by the matcher", skippedRejected);

	// Random paths and patterns: the same two properties.
	std::mt19937 rng(7);
	const char alphabet[] = "abAB/._*?";
	CNetworkStringTable r;
	for (int i = 0; i < 400; ++i)
	{
		std::string s;
		const int len = 1 + static_cast<int>(rng() % 12);
		for (int k = 0; k < len; ++k)
			s.push_back("abAB/._"[rng() % 7]);
		r.entries.push_back(s);
	}
	bool randomOk = true;
	for (int n = 0; n < 300 && randomOk; ++n)
	{
		std::string p;
		const int len = static_cast<int>(rng() % 8);
		for (int k = 0; k < len; ++k)
			p.push_back(alphabet[rng() % 9]);
		std::vector<int> visit = Walk(r, p.c_str());
		if (!std::is_sorted(visit.begin(), visit.end()))
			randomOk = false;
		for (int i = 0; i < static_cast<int>(r.entries.size()); ++i)
		{
			const bool visited = std::find(visit.begin(), visit.end(), i) != visit.end();
			if (GameMatch(p.c_str(), r.entries[i].c_str()) && !visited)
				randomOk = false;
		}
	}
	Check("random: every match visited, in order", randomOk);

	// Searches on an unchanged table read no entry again: it's known by its
	// address, its first entry's pointer and its count.
	Walk(t, "lua/autorun/*");   // the copy is of r until now
	long long at = CheckedForTest();
	for (int k = 0; k < 5; ++k)
		Walk(t, "lua/autorun/*");
	Walk(t, "lua/weapons/*");
	Check("unchanged: no entry read again", CheckedForTest() == at);

	// The table grows (entries arrive while joining): only the new entries are
	// read, and merged into the copy in order.
	t.entries.push_back("lua/autorun/z.lua");   // 12
	t.entries.push_back("lua/autorun/0.lua");   // 13, sorts before every other
	w = Walk(t, "lua/autorun/*");
	Check("growth: only the new entries read", CheckedForTest() - at == 2);
	Check("growth: the new entries are visited, in order", w == std::vector<int>({ 1, 3, 4, 8, 12, 13 }));
	Check("growth: merged in sorted order", Walk(t, "lua/autorun/0*") == std::vector<int>({ 13 }) &&
		Walk(t, "lua/autorun/a.lua") == std::vector<int>({ 3, 8 }));
	Check("growth: count in the high bits", Count(Next(&t, "lua/autorun/*", -1)) == 14);

	// A new join, nothing changed: every entry checked once, then nothing again.
	const long long entries = static_cast<long long>(t.entries.size());
	at = CheckedForTest();
	lua_find::NewJoin();
	w = Walk(t, "lua/autorun/*");
	Check("new join, same entries: each checked once", CheckedForTest() - at == entries && w == std::vector<int>({ 1, 3, 4, 8, 12, 13 }));
	Walk(t, "lua/autorun/*");
	Check("new join, same entries: then not again", CheckedForTest() - at == entries);
	// A new join with a table at the same address and the same count: indexed again.
	t.entries[1] = "lua/other/b.lua";
	lua_find::NewJoin();
	w = Walk(t, "lua/autorun/*");
	Check("new join: indexed again", std::find(w.begin(), w.end(), 1) == w.end());
	// A map change: a new table at the same address, the same count and first
	// entry, other files. The menu calls NewJoin at every loading start, a
	// changelevel's included.
	t.entries[1] = "lua/autorun/map_only.lua";
	t.entries[9] = "lua/autorun/swapped.lua";
	lua_find::NewJoin();
	w = Walk(t, "lua/autorun/*");
	Check("map change: the new entries are visited", std::find(w.begin(), w.end(), 1) != w.end() && std::find(w.begin(), w.end(), 9) != w.end());
	t.entries[9] = "lua/weapons/m9k_ak47.lua";
	lua_find::NewJoin();
	w = Walk(t, "lua/autorun/*");
	Check("map change: an entry gone is no longer visited", std::find(w.begin(), w.end(), 9) == w.end());

	// A new table at the same address with no join in between: its first
	// entry is its own string (same text, another pointer), so every entry is
	// compared again.
	CNetworkStringTable m;
	m.entries.reserve(8);
	m.entries = { "a/first/entry/long/enough/to/live/on/the/heap.lua", "lua/autorun/a.lua", "lua/autorun/b.lua" };
	Check("own first entry: before", Walk(m, "lua/autorun/*") == std::vector<int>({ 1, 2 }));
	std::string fresh = m.entries[0];
	m.entries[2] = "lua/weapons/x.lua";
	m.entries[0].swap(fresh);
	Check("own first entry: the new table's entries", Walk(m, "lua/autorun/*") == std::vector<int>({ 1 }));

	Check("null table left to the game", Next(nullptr, "x", -1) == kLeaveToGame);
	Check("null pattern left to the game", Next(&t, nullptr, -1) == kLeaveToGame);
	CSomethingElse other;
	other.entries = { "lua/autorun/a.lua" };
	ResetForTest();
	SetEngineRangeForTest(base, size);
	Check("another class left to the game", Next(&other, "lua/*", -1) == kLeaveToGame);
	CNetworkStringTable empty;
	Check("an empty table left to the game", Next(&empty, "lua/*", -1) == kLeaveToGame);
	Check("status line", lua_find::Describe().find("table walks") != std::string::npos &&
		lua_find::Describe().find("entries checked") != std::string::npos);
}

// The .text section of a DLL file, as raw bytes, and its RVA.
static bool FileText(const std::vector<uint8_t>& file, size_t& off, size_t& size, uint32_t& rva)
{
	if (file.size() < 0x200)
		return false;
	auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(file.data());
	auto* nt = reinterpret_cast<const IMAGE_NT_HEADERS*>(file.data() + dos->e_lfanew);
	const IMAGE_SECTION_HEADER* sec = IMAGE_FIRST_SECTION(nt);
	for (WORD i = 0; i < nt->FileHeader.NumberOfSections; ++i, ++sec)
	{
		if (std::memcmp(sec->Name, ".text", 6) == 0)
		{
			off = sec->PointerToRawData;
			size = sec->SizeOfRawData;
			rva = sec->VirtualAddress;
			return off + size <= file.size();
		}
	}
	return false;
}

static void Real(const char* gmod, const char* stubOut)
{
#ifdef _WIN64
	const std::string dll = std::string(gmod) + "\\bin\\win64\\client.dll";
#else
	const std::string dll = std::string(gmod) + "\\bin\\client.dll";
#endif
	std::ifstream f(dll, std::ios::binary);
	if (!f)
	{
		std::printf("skip: %s not found\n", dll.c_str());
		return;
	}
	std::vector<uint8_t> file((std::istreambuf_iterator<char>(f)), std::istreambuf_iterator<char>());
	size_t off = 0, size = 0;
	uint32_t rva = 0;
	Check("client.dll .text", FileText(file, off, size, rva));
	const uint8_t* text = file.data() + off;
	const uintptr_t va = rva;
	size_t step = 0;
	std::string why;
	const long long start = lua_find::detail::FindSites(text, size, step, why);
	if (start < 0)
		std::printf("  why: %s\n", why.c_str());
	Check("the loop found once, and it agrees", start >= 0);
	if (start < 0)
		return;
	std::printf("  start at .text+%llX (RVA %llX), step at RVA %llX\n", start, start + va, static_cast<unsigned long long>(step + va));
	const uintptr_t imageBase = 0x10000000;
	const std::string stubs = lua_find::detail::BuildStubsForTest(text, size, imageBase + va, static_cast<size_t>(start), step,
		0x7FF000000000ull & static_cast<uintptr_t>(-1), 0x7FF000100000ull & static_cast<uintptr_t>(-1));
	Check("stubs built", !stubs.empty());
	if (stubOut && !stubs.empty())
	{
		std::ofstream o(stubOut, std::ios::binary);
		o.write(stubs.data(), static_cast<std::streamsize>(stubs.size()));
		std::printf("  stubs: %zu bytes -> %s\n", stubs.size(), stubOut);
	}
	// A near miss is refused: one byte changed in the start, then in the step.
	std::vector<uint8_t> copy(text, text + size);
	copy[static_cast<size_t>(start) + 1] ^= 0xFF;
	size_t unused = 0;
	Check("a changed byte in the start is refused", lua_find::detail::FindSites(copy.data(), copy.size(), unused, why) < 0);
	copy[static_cast<size_t>(start) + 1] ^= 0xFF;
	copy[step + 9] ^= 0xFF;
	Check("a changed byte in the step is refused", lua_find::detail::FindSites(copy.data(), copy.size(), unused, why) < 0);
}

// --- Fixtures: the loop's bytes from each known compile ----------------------------
// Every piece the matcher reads, copied from the DLL at its offset from the
// loop's start: the start (through "top" and a little after), the first
// wildcard test after "top", the step with its exits, the wrapper the test
// calls, and the matcher the wrapper jumps to. Everything else is zero.
// 2026.11: Hammer++'s copy of GMod's client (GModHammerPP\bin), the same
// compile of the loop as the GMod build the hook was made for.
// 2026.12: Garry's Mod build 27128702 (public, 2026-12-11).
struct Piece
{
	size_t at;
	std::vector<uint8_t> bytes;
};
struct Fixture
{
	const Piece* pieces;
	size_t count;
	size_t size;     // the section's size: past the last piece
	size_t start;    // where the loop's start and step are
	size_t step;
};

#ifdef _WIN64
// GModHammerPP\bin\win64\client.dll; the section starts at RVA 7EE01.
static const Piece kGm64_202611[] = {
	{ 0x0, {
		0x4C, 0x8B, 0x75, 0xF0, 0x41, 0x8B, 0xDF, 0x89, 0x5C, 0x24, 0x44, 0x49, 0x8B, 0x4E, 0x08, 0x48,
		0x8B, 0x01, 0xFF, 0x50, 0x18, 0x85, 0xC0, 0x0F, 0x8E, 0xD1, 0x02, 0x00, 0x00, 0x66, 0x90, 0x49,
		0x8B, 0x4E, 0x08, 0x8B, 0xD3, 0x48, 0x8B, 0x01, 0xFF, 0x50, 0x48, 0x49, 0xC7, 0xC0, 0xFF,
	} },
	{ 0xA6, {
		0x48, 0x8D, 0x55, 0x88, 0x48, 0x8D, 0x4D, 0x30, 0xE8, 0x0C, 0x42, 0x34, 0x00, 0x84, 0xC0,
	} },
	{ 0x2C2, {
		0x48, 0x8B, 0x45, 0xF0, 0xFF, 0x44, 0x24, 0x44, 0x48, 0x8B, 0x48, 0x08, 0x48, 0x8B, 0x01, 0xFF,
		0x50, 0x18, 0x8B, 0x5C, 0x24, 0x44, 0x4C, 0x8B, 0x75, 0xF0, 0x3B, 0xD8, 0x0F, 0x8C, 0x3B, 0xFD,
		0xFF, 0xFF, 0x49, 0xBC, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x7F, 0x48, 0x8D, 0x4D, 0x30,
		0xE8, 0x28, 0x81, 0xFD,
	} },
	{ 0x3442BF, {
		0x48, 0x83, 0x7A, 0x18, 0x10, 0x72, 0x03, 0x48, 0x8B, 0x12, 0x48, 0x83, 0x79, 0x18, 0x10, 0x72,
		0x03, 0x48, 0x8B, 0x09, 0xE9, 0xA7, 0xA0, 0x00, 0x00,
	} },
	{ 0x34E37F, {
		0x33, 0xC0, 0x44, 0x8B, 0xD0, 0x44, 0x0F, 0xB6, 0x0A, 0x45, 0x84, 0xC9, 0x74, 0x62, 0x44, 0x0F,
		0xB6, 0x01, 0x41, 0x80, 0xF8, 0x2A, 0x74, 0x13, 0x45, 0x3A, 0xC1, 0x74, 0x06, 0x41, 0x80, 0xF8,
		0x3F, 0x75, 0x6E, 0x48, 0xFF, 0xC1, 0x48, 0xFF, 0xC2,
	} },
};
static const Fixture kOld = { kGm64_202611, sizeof(kGm64_202611) / sizeof(kGm64_202611[0]), 0x34E3A8, 0x0, 0x2C2 };

// GarrysMod\garrysmod\bin\win64\client.dll (27128702); the section starts at RVA 83DA3.
static const Piece kGm64_202612[] = {
	{ 0x0, {
		0x4C, 0x8B, 0xB5, 0x10, 0x01, 0x00, 0x00, 0x33, 0xDB, 0x89, 0x5C, 0x24, 0x40, 0x49, 0x8B, 0x4E,
		0x08, 0x48, 0x8B, 0x01, 0xFF, 0x50, 0x18, 0x85, 0xC0, 0x0F, 0x8E, 0x50, 0x05, 0x00, 0x00, 0x49,
		0x8B, 0x4E, 0x08, 0x8B, 0xD3, 0x48, 0x8B, 0x01, 0xFF, 0x50, 0x48, 0x49, 0xC7, 0xC0, 0xFF,
	} },
	{ 0xB3, {
		0x48, 0x8D, 0x54, 0x24, 0x70, 0x48, 0x8D, 0x4D, 0x20, 0xE8, 0x4C, 0x98, 0x34, 0x00, 0x84, 0xC0,
	} },
	{ 0x53D, {
		0x48, 0x8B, 0x85, 0x10, 0x01, 0x00, 0x00, 0xFF, 0x44, 0x24, 0x40, 0x48, 0x8B, 0x48, 0x08, 0x48,
		0x8B, 0x01, 0xFF, 0x50, 0x18, 0x8B, 0x5C, 0x24, 0x40, 0x4C, 0x8B, 0xB5, 0x10, 0x01, 0x00, 0x00,
		0x3B, 0xD8, 0x0F, 0x8C, 0xBA, 0xFA, 0xFF, 0xFF, 0x49, 0xBF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
		0xFF, 0x7F, 0x48, 0x8D, 0x4D, 0x20, 0xE8, 0x65, 0x8B, 0xFD,
	} },
	{ 0x34990D, {
		0x48, 0x83, 0x7A, 0x18, 0x10, 0x72, 0x03, 0x48, 0x8B, 0x12, 0x48, 0x83, 0x79, 0x18, 0x10, 0x72,
		0x03, 0x48, 0x8B, 0x09, 0xE9, 0x17, 0xA5, 0x00, 0x00,
	} },
	{ 0x353E3D, {
		0x33, 0xC0, 0x44, 0x8B, 0xD0, 0x44, 0x0F, 0xB6, 0x0A, 0x45, 0x84, 0xC9, 0x74, 0x62, 0x44, 0x0F,
		0xB6, 0x01, 0x41, 0x80, 0xF8, 0x2A, 0x74, 0x13, 0x45, 0x3A, 0xC1, 0x74, 0x06, 0x41, 0x80, 0xF8,
		0x3F, 0x75, 0x6E, 0x48, 0xFF, 0xC1, 0x48, 0xFF, 0xC2,
	} },
};
static const Fixture kNew = { kGm64_202612, sizeof(kGm64_202612) / sizeof(kGm64_202612[0]), 0x353E66, 0x0, 0x53D };
constexpr size_t kStepHolder = 3;   // the step's data-pack displacement (low byte)
#else
// GModHammerPP\bin\client.dll; the section starts at RVA 641C9.
static const Piece kGm32_202611[] = {
	{ 0x0, {
		0x8B, 0x4B, 0x04, 0x33, 0xF6, 0x89, 0x75, 0x08, 0x8B, 0x01, 0xFF, 0x50, 0x0C, 0x85, 0xC0, 0x0F,
		0x8E, 0xDC, 0x03, 0x00, 0x00, 0x66, 0x90, 0x8B, 0x4B, 0x04, 0x56, 0x8B, 0x01, 0xFF, 0x50, 0x24,
		0x8B, 0xD0, 0xC7, 0x45, 0xC8, 0x00, 0x00,
	} },
	{ 0x5E, {
		0x8D, 0x45, 0xC8, 0x50, 0x8D, 0x85, 0x38, 0xFF, 0xFF, 0xFF, 0x50, 0xE8, 0xE9, 0xEB, 0x2B, 0x00,
		0x83, 0xC4, 0x08, 0x84, 0xC0,
	} },
	{ 0x3CF, {
		0x8B, 0x45, 0xE0, 0x8B, 0x75, 0x08, 0x46, 0x89, 0x75, 0x08, 0x8B, 0x48, 0x04, 0x8B, 0x01, 0xFF,
		0x50, 0x0C, 0x8B, 0x5D, 0xE0, 0x3B, 0xF0, 0x0F, 0x8C, 0x2B, 0xFC, 0xFF, 0xFF, 0xBF, 0xFF, 0xFF,
		0xFF, 0x7F, 0x8D, 0x8D, 0x38, 0xFF, 0xFF, 0xFF, 0xE8, 0x5B,
	} },
	{ 0x2BEC57, {
		0x55, 0x8B, 0xEC, 0x8B, 0x45, 0x0C, 0x83, 0x78, 0x14, 0x10, 0x72, 0x02, 0x8B, 0x00, 0x8B, 0x4D,
		0x08, 0x83, 0x79, 0x14, 0x10, 0x72, 0x02, 0x8B, 0x09, 0x89, 0x45, 0x0C, 0x89, 0x4D, 0x08, 0x5D,
		0xE9, 0x9B, 0xA3, 0x00, 0x00,
	} },
	{ 0x2C9017, {
		0x55, 0x8B, 0xEC, 0x8B, 0x4D, 0x0C, 0x8B, 0x45, 0x08, 0x53, 0x56, 0x8A, 0x19, 0x33, 0xF6, 0x57,
		0x33, 0xFF, 0x84, 0xDB, 0x74, 0x19, 0x8A, 0x10, 0x80, 0xFA, 0x2A, 0x74, 0x35, 0x3A, 0xD3, 0x74,
		0x05, 0x80, 0xFA, 0x3F, 0x75, 0x25,
	} },
};
static const Fixture kOld = { kGm32_202611, sizeof(kGm32_202611) / sizeof(kGm32_202611[0]), 0x2C903D, 0x0, 0x3CF };

// GarrysMod\garrysmod\bin\client.dll (27128702); the section starts at RVA 94AD9.
static const Piece kGm32_202612[] = {
	{ 0x0, {
		0x8B, 0x5D, 0xC8, 0x33, 0xF6, 0x89, 0x75, 0x08, 0x8B, 0x4B, 0x04, 0x8B, 0x01, 0xFF, 0x50, 0x0C,
		0x85, 0xC0, 0x0F, 0x8E, 0xEB, 0x03, 0x00, 0x00, 0x8B, 0x4B, 0x04, 0x56, 0x8B, 0x01, 0xFF, 0x50,
		0x24, 0x8B, 0xD0, 0xC7, 0x45, 0xCC, 0x00, 0x00,
	} },
	{ 0x5F, {
		0x8D, 0x45, 0xCC, 0x50, 0x8D, 0x85, 0x20, 0xFF, 0xFF, 0xFF, 0x50, 0xE8, 0x28, 0x2D, 0x2C, 0x00,
		0x83, 0xC4, 0x08, 0x84, 0xC0,
	} },
	{ 0x3E6, {
		0x8B, 0x45, 0xC8, 0x8B, 0x75, 0x08, 0x46, 0x89, 0x75, 0x08, 0x8B, 0x48, 0x04, 0x8B, 0x01, 0xFF,
		0x50, 0x0C, 0x8B, 0x5D, 0xC8, 0x3B, 0xF0, 0x0F, 0x8C, 0x15, 0xFC, 0xFF, 0xFF, 0x8D, 0x8D, 0x20,
		0xFF, 0xFF, 0xFF, 0xE8, 0x69,
	} },
	{ 0x2C2D97, {
		0x55, 0x8B, 0xEC, 0x8B, 0x45, 0x0C, 0x83, 0x78, 0x14, 0x10, 0x72, 0x02, 0x8B, 0x00, 0x8B, 0x4D,
		0x08, 0x83, 0x79, 0x14, 0x10, 0x72, 0x02, 0x8B, 0x09, 0x89, 0x45, 0x0C, 0x89, 0x4D, 0x08, 0x5D,
		0xE9, 0x8B, 0xA9, 0x00, 0x00,
	} },
	{ 0x2CD747, {
		0x55, 0x8B, 0xEC, 0x8B, 0x4D, 0x0C, 0x8B, 0x45, 0x08, 0x53, 0x56, 0x8A, 0x19, 0x33, 0xF6, 0x57,
		0x33, 0xFF, 0x84, 0xDB, 0x74, 0x19, 0x8A, 0x10, 0x80, 0xFA, 0x2A, 0x74, 0x35, 0x3A, 0xD3, 0x74,
		0x05, 0x80, 0xFA, 0x3F, 0x75, 0x25,
	} },
};
static const Fixture kNew = { kGm32_202612, sizeof(kGm32_202612) / sizeof(kGm32_202612[0]), 0x2CD76D, 0x0, 0x3E6 };
constexpr size_t kStepHolder = 2;   // the step's table-holder displacement
#endif

// The fixture laid out as a code section, at `at` in `text` (zero elsewhere).
static void Lay(std::vector<uint8_t>& text, const Fixture& f, size_t at)
{
	if (text.size() < at + f.size)
		text.resize(at + f.size, 0);
	for (size_t i = 0; i < f.count; ++i)
		std::memcpy(text.data() + at + f.pieces[i].at, f.pieces[i].bytes.data(), f.pieces[i].bytes.size());
}

static void OneFixture(const char* name, const Fixture& f, const char* stubOut)
{
	using lua_find::detail::FindSites;
	std::vector<uint8_t> text;
	Lay(text, f, 0);
	size_t step = 0;
	std::string why;
	const long long start = FindSites(text.data(), text.size(), step, why);
	if (start < 0)
		std::printf("  %s why: %s\n", name, why.c_str());
	const std::string n = name;
	Check((n + ": found at its start and step").c_str(), start == static_cast<long long>(f.start) && step == f.step);
	if (start < 0)
		return;
	const std::string stubs = lua_find::detail::BuildStubsForTest(text.data(), text.size(), 0x10001000,
		f.start, f.step, 0x7FF000000000ull & static_cast<uintptr_t>(-1), 0x7FF000100000ull & static_cast<uintptr_t>(-1));
	Check((n + ": stubs built").c_str(), !stubs.empty());
	if (stubOut && !stubs.empty())
	{
		std::ofstream o(std::string(stubOut) + "." + name, std::ios::binary);
		o.write(stubs.data(), static_cast<std::streamsize>(stubs.size()));
	}
	// A near miss is refused: a byte of the start, of the step, of an operand
	// only the decoder checks (the step's holder), of the wrapper, of the matcher.
	struct Flip { const char* what; size_t at; };
	const Flip flips[] = {
		{ "start", f.start + 1 }, { "step", f.step + 9 }, { "step's holder", f.step + kStepHolder },
		{ "wrapper", f.pieces[3].at + 1 }, { "matcher", f.pieces[4].at + 2 },
	};
	for (const Flip& x : flips)
	{
		std::vector<uint8_t> copy = text;
		copy[x.at] ^= 0x40;
		size_t unused = 0;
		Check((n + ": a changed byte in the " + x.what + " is refused").c_str(),
			FindSites(copy.data(), copy.size(), unused, why) < 0);
	}
	// The loop found twice (another copy further on): refused.
	std::vector<uint8_t> twice = text;
	Lay(twice, f, twice.size() + 0x100);
	size_t unused = 0;
	Check((n + ": found twice is refused").c_str(), FindSites(twice.data(), twice.size(), unused, why) < 0);
}

static void Fixtures(const char* stubOut)
{
	OneFixture("2026.11", kOld, stubOut);
	OneFixture("2026.12", kNew, stubOut);
	// Both compiles in one section: which one is the game's is unknown, refused.
	std::vector<uint8_t> both;
	Lay(both, kOld, 0);
	Lay(both, kNew, both.size() + 0x100);
	size_t step = 0;
	std::string why;
	Check("both compiles at once are refused", lua_find::detail::FindSites(both.data(), both.size(), step, why) < 0);
}

int main(int argc, char** argv)
{
	Logic();
	Fixtures(argc > 2 ? argv[2] : nullptr);
	if (argc > 1)
		Real(argv[1], argc > 2 ? argv[2] : nullptr);
	std::printf("%d/%d checks passed\n", g_count - g_failures, g_count);
	return g_failures == 0 ? 0 : 1;
}
