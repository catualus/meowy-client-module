#include "lua_lookup.h"

#include <atomic>
#include <cstring>
#include <initializer_list>
#include <mutex>
#include <vector>

#ifdef _WIN32
#include "pe_image.h"
#endif

namespace
{
	using lua_lookup::detail::kLeaveToGame;

	// --- The scan in client.dll (GModDataPack, GMod 2026.11.04 builds) --------
	//
	// For one candidate name (an MSVC std::string on the stack) the game asks
	// the table for its size, then compares every entry with strcmp:
	//
	//   x86-64                                x86
	//   mov  rcx,[r15+8]     ; the table      mov  ecx,[ebx+4]
	//   mov  esi,r14d        ; i = 0          xor  esi,esi
	//   mov  rax,[rcx]                        mov  eax,[ecx]
	//   call [rax+18h]       ; GetNumStrings  call [eax+0Ch]
	//   test eax,eax                          test eax,eax
	//   jle  none                             jle  none
	// loop:
	//   ... call [rax+48h]   ; GetString(i)   ... call [eax+24h]
	//   ... call strcmp(entry, name)          ... call strcmp
	//   je   found           ; esi = i, r14 / edi = the entry
	//   ... inc esi; GetNumStrings; jl loop
	// miss:
	//   xor  r14d,r14d                        mov  edi,5C2Fh
	//
	// The patch jumps from the first instructions to a stub that asks Resolve()
	// and then continues at "found" or "miss" with the registers the scan would
	// have left, or runs the replaced instructions and the game's own loop.
	//
	// --- The same scan in the 2026-12 builds (public 27128702) ---------------------
	//
	// Recompiled: the compare is inlined, the name is addressed from the frame
	// pointer, and different registers hold the state:
	//
	//   x86-64                                x86
	//   xor  r14d,r14d                        mov  ebx,[ebp+holder]  ; the holder
	//   mov  edi,r14d        ; i = 0          xor  esi,esi           ; i = 0
	//   mov  rcx,[r13+8]     ; the table      mov  ecx,[ebx+4]       ; the table
	//   mov  rax,[rcx]                        mov  eax,[ecx]
	//   call [rax+18h]       ; GetNumStrings  call [eax+0Ch]
	//   mov  r15,[rbp+cap]   ; name capacity  mov  edi,[ebp+buf]     ; name buffer
	//   mov  rsi,[rbp+buf]   ; name buffer    test eax,eax
	//   test eax,eax; jle  miss               jle  miss
	// loop:
	//   ... call [rax+48h]; r14 = the entry   ... call [eax+24h]; ebx = the entry
	//   ... inlined strcmp(entry, name)       ... inlined strcmp
	//   je   found           ; edi = i        je   found          ; esi = i
	//   ... inc edi; GetNumStrings; jl loop   ... reload ebx; inc esi; ...; jl loop
	// miss:
	//   xor  r14d,r14d                        (ebx = the holder, esi = the count)
	//
	// "found" and "miss" read the name's capacity and buffer from the registers
	// (r15 and rsi / edi) to free it, so the stub loads them as the scan would.
	// Every pattern is one variant below; exactly one site of any variant may
	// match, or nothing is patched.
	constexpr int WILD = -1;
	enum class Kind
	{
		Nov2026,   // GMod 2026.11.04: strcmp called, name off rsp / ebp
		Dec2026,   // public 27128702: strcmp inlined, name off rbp / ebp
	};
	constexpr size_t kMaxReplaced = 16;
#if defined(_WIN64)
	const int kPattern[] = {
		0x49, 0x8B, 0x4F, 0x08, 0x41, 0x8B, 0xF6, 0x48, 0x8B, 0x01, 0xFF, 0x50, 0x18, 0x85, 0xC0, 0x7E, WILD,
		0x49, 0x8B, 0x4F, 0x08, 0x8B, 0xD6, 0x48, 0x8B, 0x01, 0xFF, 0x50, 0x48,
		0x48, 0x83, 0x7C, 0x24, WILD, 0x10,           // cmp qword [rsp+cap],10h  (SSO capacity)
		0x48, 0x8D, 0x54, 0x24, WILD,                 // lea rdx,[rsp+buf]
		0x48, 0x8B, 0xC8, 0x4C, 0x8B, 0xF0,
		0x48, 0x0F, 0x43, 0x54, 0x24, WILD,           // cmovae rdx,[rsp+buf]
		0xE8, WILD, WILD, WILD, WILD,                 // call strcmp
		0x85, 0xC0, 0x0F, 0x84, WILD, WILD, WILD, WILD, // je found
		0x49, 0x8B, 0x4F, 0x08, 0xFF, 0xC6, 0x48, 0x8B, 0x01, 0xFF, 0x50, 0x18, 0x3B, 0xF0, 0x7C, WILD,
		0x45, 0x33, 0xF6,                             // miss: xor r14d,r14d
	};
	// Replaced: 15 bytes, whole instructions through "test eax,eax". cap 33,
	// buf 39 and 51, the strcmp call 52, je found 59, the miss 81.
	// The compare it calls: a plain byte-for-byte strcmp.
	const uint8_t kStrcmp[] = {
		0x48, 0x2B, 0xD1, 0x0F, 0xB6, 0x01, 0x3A, 0x04, 0x11, 0x75, 0x0A, 0x48, 0xFF, 0xC1,
		0x84, 0xC0, 0x75, 0xF1, 0x33, 0xC0, 0xC3,
	};
	// public 27128702, client.dll+0x82C0D: the whole scan, through the miss.
	const int kPatternDec[] = {
		0x45, 0x33, 0xF6,                             // xor  r14d,r14d
		0x41, 0x8B, 0xFE,                             // mov  edi,r14d
		0x49, 0x8B, 0x4D, 0x08,                       // mov  rcx,[r13+8]
		0x48, 0x8B, 0x01, 0xFF, 0x50, 0x18,           // mov  rax,[rcx]; call [rax+18h]
		0x4C, 0x8B, 0x7D, WILD,                       // mov  r15,[rbp+cap]
		0x48, 0x8B, 0x75, WILD,                       // mov  rsi,[rbp+buf]
		0x85, 0xC0, 0x7E, 0x56,                       // test eax,eax; jle miss (+0x72)
		0x0F, 0x1F, 0x80, 0x00, 0x00, 0x00, 0x00,     // nop
		0x49, 0x8B, 0x4D, 0x08, 0x8B, 0xD7, 0x48, 0x8B, 0x01, 0xFF, 0x50, 0x48, // GetString(i)
		0x49, 0x83, 0xFF, 0x10,                       // cmp  r15,10h
		0x4C, 0x8D, 0x45, WILD,                       // lea  r8,[rbp+buf]
		0x4C, 0x8B, 0xF0, 0x48, 0x8B, 0xC8,           // mov  r14,rax; mov rcx,rax
		0x4C, 0x0F, 0x43, 0xC6,                       // cmovae r8,rsi
		0x4C, 0x2B, 0xC0,                             // inlined strcmp:
		0x0F, 0xB6, 0x11, 0x42, 0x0F, 0xB6, 0x04, 0x01, 0x2B, 0xD0, 0x75, 0x07,
		0x48, 0xFF, 0xC1, 0x85, 0xC0, 0x75, 0xED, 0x85, 0xD2,
		0x0F, 0x84, WILD, WILD, WILD, WILD,           // je   found
		0x49, 0x8B, 0x4D, 0x08, 0xFF, 0xC7, 0x48, 0x8B, 0x01, 0xFF, 0x50, 0x18, 0x3B, 0xF8, 0x7C, 0xB4,
		0x45, 0x33, 0xF6,                             // miss: xor r14d,r14d
	};
#elif defined(_WIN32)
	const int kPattern[] = {
		0x8B, 0x4B, 0x04, 0x33, 0xF6, 0x8B, 0x01, 0xFF, 0x50, 0x0C, 0x85, 0xC0, 0x7E, WILD,
		0x8B, 0x4B, 0x04, 0x56, 0x8B, 0x01, 0xFF, 0x50, 0x24,
		0x83, 0x7D, WILD, 0x10,                       // cmp dword [ebp+cap],10h
		0x8D, 0x4D, WILD,                             // lea ecx,[ebp+buf]
		0x8B, 0xF8,
		0x0F, 0x43, 0x4D, WILD,                       // cmovae ecx,[ebp+buf]
		0x51, 0x57, 0xE8, WILD, WILD, WILD, WILD,     // call strcmp
		0x83, 0xC4, 0x08, 0x85, 0xC0, 0x0F, 0x84, WILD, WILD, WILD, WILD, // je found
		0x8B, 0x4B, 0x04, 0x46, 0x8B, 0x01, 0xFF, 0x50, 0x0C, 0x3B, 0xF0, 0x7C, WILD,
		0xBF, 0x2F, 0x5C, 0x00, 0x00,                 // miss: mov edi,5C2Fh
	};
	// Replaced: 5 bytes, "mov ecx,[ebx+4]" and "xor esi,esi". cap 25, buf 29
	// and 35, the strcmp call 38, je found 48, the miss 67.
	const uint8_t kStrcmp[] = {
		0x55, 0x8B, 0xEC, 0x8B, 0x4D, 0x0C, 0x8B, 0x45, 0x08, 0x0F, 0x1F, 0x80, 0x00, 0x00, 0x00, 0x00,
		0x8A, 0x10, 0x3A, 0x11, 0x75, 0x1A, 0x84, 0xD2, 0x74, 0x12,
	};
	// public 27128702, client.dll+0x93D94: the whole scan, through the loop's end.
	const int kPatternDec[] = {
		0x8B, 0x5D, WILD,                             // mov  ebx,[ebp+holder]
		0x33, 0xF6,                                   // xor  esi,esi
		0x8B, 0x4B, 0x04, 0x8B, 0x01, 0xFF, 0x50, 0x0C, // GetNumStrings
		0x8B, 0x7D, WILD,                             // mov  edi,[ebp+buf]
		0x85, 0xC0, 0x7E, 0x55,                       // test eax,eax; jle miss (+0x69)
		0x8B, 0x4B, 0x04, 0x56, 0x8B, 0x01, 0xFF, 0x50, 0x24, // GetString(i)
		0x83, 0x7D, WILD, 0x10,                       // cmp  dword [ebp+cap],10h
		0x8D, 0x4D, WILD,                             // lea  ecx,[ebp+buf]
		0x8B, 0xD8, 0x0F, 0x43, 0xCF, 0x8B, 0xD3, 0x90, // mov ebx,eax; cmovae ecx,edi; mov edx,ebx
		0x8A, 0x02, 0x3A, 0x01, 0x75, 0x1A, 0x84, 0xC0, 0x74, 0x12, // inlined strcmp
		0x8A, 0x42, 0x01, 0x3A, 0x41, 0x01, 0x75, 0x0E, 0x83, 0xC2, 0x02, 0x83, 0xC1, 0x02,
		0x84, 0xC0, 0x75, 0xE4, 0x33, 0xC0, 0xEB, 0x05, 0x1B, 0xC0, 0x83, 0xC8, 0x01,
		0x85, 0xC0, 0x0F, 0x84, WILD, WILD, WILD, WILD, // je  found
		0x8B, 0x5D, WILD,                             // mov  ebx,[ebp+holder]
		0x46, 0x8B, 0x4B, 0x04, 0x8B, 0x01, 0xFF, 0x50, 0x0C, 0x3B, 0xF0, 0x7C, 0xAB,
	};
#endif

#ifdef _WIN32
	// One compile of the scan: its pattern and where its parts are.
	struct Variant
	{
		const int* pattern;
		size_t len;
		Kind kind;
		size_t replaced;          // whole instructions the patch overwrites
		size_t capAt, bufAt, buf2At; // disp8 of the name's capacity and buffer (bufAt and buf2At agree)
		int holderAt, holder2At;  // x86 Dec2026: disp8 of [ebp+holder], twice (-1: none)
		int callAt;               // the strcmp call (-1: the compare is inlined, in the pattern)
		size_t foundAt;           // je found (0F 84 rel32)
		size_t missAt;            // where the scan goes on when nothing matched
	};
#if defined(_WIN64)
	const Variant kVariants[] = {
		{ kPattern, sizeof(kPattern) / sizeof(kPattern[0]), Kind::Nov2026, 15, 33, 39, 51, -1, -1, 52, 59, 81 },
		{ kPatternDec, sizeof(kPatternDec) / sizeof(kPatternDec[0]), Kind::Dec2026, 16, 19, 23, 54, -1, -1, -1, 89, 111 },
	};
#else
	const Variant kVariants[] = {
		{ kPattern, sizeof(kPattern) / sizeof(kPattern[0]), Kind::Nov2026, 5, 25, 29, 35, -1, -1, 38, 48, 67 },
		{ kPatternDec, sizeof(kPatternDec) / sizeof(kPatternDec[0]), Kind::Dec2026, 5, 31, 15, 35, 2, 91, -1, 83, 105 },
	};
#endif
#endif

#ifdef _WIN32
	int32_t Rel32(const uint8_t* p)
	{
		int32_t v;
		std::memcpy(&v, p, sizeof(v));
		return v;
	}

	// `avail`: bytes readable at p.
	bool Matches(const Variant& v, const uint8_t* p, size_t avail)
	{
		if (avail < v.len)
			return false;
		for (size_t i = 0; i < v.len; ++i)
			if (v.pattern[i] != WILD && p[i] != static_cast<uint8_t>(v.pattern[i]))
				return false;
		return true;
	}

	// The variant whose pattern matches at p, or null.
	const Variant* VariantAt(const uint8_t* p, size_t avail)
	{
		for (const Variant& v : kVariants)
			if (Matches(v, p, avail))
				return &v;
		return nullptr;
	}

	// The patch site, decoded from its bytes.
	struct Site
	{
		const Variant* v = nullptr;
		size_t found = 0, miss = 0, resume = 0;   // offsets from the site
		int8_t cap = 0, buf = 0, holder = 0;       // frame displacements of the name (and the holder)
	};

	Site Decode(const Variant& v, const uint8_t* p)
	{
		Site s;
		s.v = &v;
		s.found = v.foundAt + 6 + Rel32(p + v.foundAt + 2);
		s.miss = v.missAt;
		s.resume = v.replaced;
		s.cap = static_cast<int8_t>(p[v.capAt]);
		s.buf = static_cast<int8_t>(p[v.bufAt]);
		s.holder = v.holderAt >= 0 ? static_cast<int8_t>(p[v.holderAt]) : 0;
		return s;
	}

	// --- The table: public Source SDK INetworkStringTable slots ----------------
	// 3 GetNumStrings, 9 GetString, 12 FindStringIndex (the scan itself calls 3
	// and 9 through these offsets).
#ifdef _WIN64
	using GetNumStringsFn = int (*)(void*);
	using GetStringFn = const char* (*)(void*, int);
	using FindStringIndexFn = int (*)(void*, const char*);
#else
	using GetNumStringsFn = int(__thiscall*)(void*);
	using GetStringFn = const char*(__thiscall*)(void*, int);
	using FindStringIndexFn = int(__thiscall*)(void*, const char*);
#endif
	template <class Fn>
	Fn Slot(void* table, int slot)
	{
		return reinterpret_cast<Fn>((*reinterpret_cast<void***>(table))[slot]);
	}
	int GetNumStrings(void* t) { return Slot<GetNumStringsFn>(t, 3)(t); }
	const char* GetString(void* t, int i) { return Slot<GetStringFn>(t, 9)(t, i); }
	int FindStringIndex(void* t, const char* s) { return Slot<FindStringIndexFn>(t, 12)(t, s); }

	// --- State --------------------------------------------------------------------
	std::mutex g_mutex;                 // the checks below; lookups read the atomics
	uintptr_t g_engineBase = 0;
	size_t g_engineSize = 0;
	void* g_goodVtable = nullptr;       // a vtable that passed the RTTI check
	void* g_checkedTable = nullptr;     // the table whose entries were checked...
	const char* g_checkedFirst = nullptr; // ...whose first entry was stored here (a new
	                                    // table can be allocated at an old one's address)...
	int g_checkedCount = 0;             // ...up to here
	std::atomic<bool> g_refused{ false };
	const char* g_refusal = nullptr;    // why, once refused: a literal, so refusing never allocates (under g_mutex)

	std::atomic<long long> g_found{ 0 }, g_none{ 0 }, g_toGame{ 0 };

	uint8_t* g_site = nullptr;          // patched, or null
	uint8_t g_original[kMaxReplaced];
	size_t g_replaced = 0;              // how many of them the patch overwrote
	uint8_t* g_stub = nullptr;

	bool InEngine(const void* p, size_t len)
	{
		auto a = reinterpret_cast<uintptr_t>(p);
		return g_engineSize && a >= g_engineBase && a + len <= g_engineBase + g_engineSize && a + len >= a;
	}

	void Refuse(const char* why)
	{
		if (!g_refused.exchange(true))
			g_refusal = why;   // under g_mutex
	}

	// The table pointer is whatever the patched code had in a register: the
	// first read through it is the one that can fault if a game update moved
	// things in a way the byte pattern didn't show. Everything read after it is
	// range-checked against engine.dll first.
	bool ReadVtable(void* table, void**& vtable) noexcept
	{
		__try
		{
			vtable = *reinterpret_cast<void***>(table);
			return true;
		}
		__except (GetExceptionCode() == EXCEPTION_ACCESS_VIOLATION ? EXCEPTION_EXECUTE_HANDLER : EXCEPTION_CONTINUE_SEARCH)
		{
			return false;
		}
	}

	// The table's class, from MSVC RTTI: the complete-object locator just before
	// the vtable names the most derived class.
	bool IsStringTable(void* table)
	{
		void** vtable = nullptr;
		if (!ReadVtable(table, vtable))
		{
			Refuse("the lookup's table couldn't be read");
			return false;
		}
		if (vtable == g_goodVtable)
			return true;
		if (!InEngine(vtable - 1, sizeof(void*)))
			return false;
		auto* col = static_cast<const uint32_t*>(vtable[-1]);
		if (!InEngine(col, 6 * sizeof(uint32_t)))
			return false;
#ifdef _WIN64
		// signature 1; pTypeDescriptor and pSelf are image-relative
		if (col[0] != 1)
			return false;
		const uintptr_t image = reinterpret_cast<uintptr_t>(col) - col[5];
		auto* name = reinterpret_cast<const char*>(image + col[3] + 16);
#else
		if (col[0] != 0)
			return false;
		auto* name = reinterpret_cast<const char*>(static_cast<uintptr_t>(col[3]) + 8);
#endif
		static const char kName[] = ".?AVCNetworkStringTable@@";
		if (!InEngine(name, sizeof(kName)) || std::memcmp(name, kName, sizeof(kName)) != 0)
			return false;
		g_goodVtable = vtable;
		return true;
	}

	// FindStringIndex must find every entry at its own index; checked once per
	// table (and again for entries added since).
	bool EntriesIndexed(void* table, int count)
	{
		const char* first = GetString(table, 0);
		if (table != g_checkedTable || first != g_checkedFirst || count < g_checkedCount)
		{
			g_checkedTable = table;
			g_checkedFirst = first;
			g_checkedCount = 0;
		}
		for (int i = g_checkedCount; i < count; ++i)
		{
			const char* s = GetString(table, i);
			if (!s || FindStringIndex(table, s) != i)
			{
				Refuse("FindStringIndex didn't find a table entry at its own index");
				return false;
			}
		}
		g_checkedCount = count;
		return true;
	}

	// --- The stub -------------------------------------------------------------------
	struct Code
	{
		std::vector<uint8_t> b;
		uintptr_t at = 0;   // where it will run

		void Put(std::initializer_list<uint8_t> bytes) { b.insert(b.end(), bytes); }
		void PutBytes(const uint8_t* p, size_t n) { b.insert(b.end(), p, p + n); }
		template <class T> void Imm(T v)
		{
			uint8_t raw[sizeof(T)];
			std::memcpy(raw, &v, sizeof(T));
			b.insert(b.end(), raw, raw + sizeof(T));
		}
		size_t Fixup() { size_t p = b.size(); Imm<int32_t>(0); return p; }
		void Bind(size_t fixup) { int32_t rel = static_cast<int32_t>(b.size() - (fixup + 4)); std::memcpy(&b[fixup], &rel, 4); }
		void JmpTo(uintptr_t target)
		{
#ifdef _WIN64
			Put({ 0xFF, 0x25, 0x00, 0x00, 0x00, 0x00 });   // jmp [rip+0]
			Imm<uint64_t>(target);
#else
			Put({ 0xE9 });
			Imm<int32_t>(static_cast<int32_t>(target - (at + b.size() + 4)));
#endif
		}
	};

	std::vector<uint8_t> BuildStub(const Variant& v, const uint8_t* site, uintptr_t siteAt, uintptr_t stubAt, uintptr_t resolveAt)
	{
		const Site s = Decode(v, site);
		const uint8_t cap = static_cast<uint8_t>(s.cap), buf = static_cast<uint8_t>(s.buf);
		Code c;
		c.at = stubAt;
		if (v.kind == Kind::Dec2026)
		{
#ifdef _WIN64
			c.Put({ 0x49, 0x8B, 0x4D, 0x08 });                  // mov  rcx,[r13+8]        table
			c.Put({ 0x48, 0x8D, 0x55, buf });                   // lea  rdx,[rbp+buf]      name, inline
			c.Put({ 0x48, 0x83, 0x7D, cap, 0x10 });             // cmp  qword [rbp+cap],10h
			c.Put({ 0x48, 0x0F, 0x43, 0x55, buf });             // cmovae rdx,[rbp+buf]    name, on the heap
			c.Put({ 0x48, 0xB8 }); c.Imm<uint64_t>(resolveAt);  // mov  rax,Resolve
			c.Put({ 0xFF, 0xD0 });                              // call rax
			c.Put({ 0x83, 0xF8, 0xFE });                        // cmp  eax,-2
			c.Put({ 0x0F, 0x84 }); size_t toGame = c.Fixup();   // je   game
			c.Put({ 0x83, 0xF8, 0xFF });                        // cmp  eax,-1
			c.Put({ 0x0F, 0x84 }); size_t toMiss = c.Fixup();   // je   miss
			c.Put({ 0x8B, 0xF8 });                              // mov  edi,eax            i
			c.Put({ 0x49, 0x8B, 0x4D, 0x08 });                  // mov  rcx,[r13+8]
			c.Put({ 0x8B, 0xD7 });                              // mov  edx,edi
			c.Put({ 0x48, 0x8B, 0x01 });                        // mov  rax,[rcx]
			c.Put({ 0xFF, 0x50, 0x48 });                        // call [rax+48h]          GetString(i)
			c.Put({ 0x4C, 0x8B, 0xF0 });                        // mov  r14,rax            the entry
			c.Put({ 0x4C, 0x8B, 0x7D, cap });                   // mov  r15,[rbp+cap]      as the scan holds them
			c.Put({ 0x48, 0x8B, 0x75, buf });                   // mov  rsi,[rbp+buf]
			c.JmpTo(siteAt + s.found);
			c.Bind(toMiss);                                     // miss:
			c.Put({ 0x48, 0xC1, 0xE8, 0x20 });                  // shr  rax,32
			c.Put({ 0x8B, 0xF8 });                              // mov  edi,eax            i = count, as the loop leaves it
			c.Put({ 0x4C, 0x8B, 0x7D, cap });                   // mov  r15,[rbp+cap]
			c.Put({ 0x48, 0x8B, 0x75, buf });                   // mov  rsi,[rbp+buf]
			c.JmpTo(siteAt + s.miss);                           // (its xor r14d,r14d: no entry)
			c.Bind(toGame);                                     // game:
			c.PutBytes(site, v.replaced);                       // the replaced instructions
			c.JmpTo(siteAt + s.resume);
#else
			const uint8_t holder = static_cast<uint8_t>(s.holder);
			c.Put({ 0x8B, 0x5D, holder });                      // mov  ebx,[ebp+holder]   (the first replaced instruction)
			c.Put({ 0x8B, 0x4B, 0x04 });                        // mov  ecx,[ebx+4]        table
			c.Put({ 0x8D, 0x45, buf });                         // lea  eax,[ebp+buf]      name, inline
			c.Put({ 0x83, 0x7D, cap, 0x10 });                   // cmp  dword [ebp+cap],10h
			c.Put({ 0x0F, 0x43, 0x45, buf });                   // cmovae eax,[ebp+buf]    name, on the heap
			c.Put({ 0x50 });                                    // push eax
			c.Put({ 0x51 });                                    // push ecx
			c.Put({ 0xB8 }); c.Imm<uint32_t>(static_cast<uint32_t>(resolveAt)); // mov eax,Resolve
			c.Put({ 0xFF, 0xD0 });                              // call eax                (cdecl; ebx kept)
			c.Put({ 0x83, 0xC4, 0x08 });                        // add  esp,8
			c.Put({ 0x83, 0xF8, 0xFE });                        // cmp  eax,-2
			c.Put({ 0x0F, 0x84 }); size_t toGame = c.Fixup();   // je   game
			c.Put({ 0x83, 0xF8, 0xFF });                        // cmp  eax,-1
			c.Put({ 0x0F, 0x84 }); size_t toMiss = c.Fixup();   // je   miss
			c.Put({ 0x8B, 0xF0 });                              // mov  esi,eax            i
			c.Put({ 0x8B, 0x4B, 0x04 });                        // mov  ecx,[ebx+4]
			c.Put({ 0x56 });                                    // push esi
			c.Put({ 0x8B, 0x01 });                              // mov  eax,[ecx]
			c.Put({ 0xFF, 0x50, 0x24 });                        // call [eax+24h]          GetString(i) (thiscall)
			c.Put({ 0x8B, 0xD8 });                              // mov  ebx,eax            the entry
			c.Put({ 0x8B, 0x7D, buf });                         // mov  edi,[ebp+buf]      as the scan holds it
			c.JmpTo(siteAt + s.found);
			c.Bind(toMiss);                                     // miss:
			c.Put({ 0x8B, 0xF2 });                              // mov  esi,edx            i = count, as the loop leaves it
			c.Put({ 0x8B, 0x7D, buf });                         // mov  edi,[ebp+buf]      (ebx: the holder, as the loop leaves it)
			c.JmpTo(siteAt + s.miss);
			c.Bind(toGame);                                     // game:
			c.PutBytes(site, v.replaced);                       // the replaced instructions
			c.JmpTo(siteAt + s.resume);
#endif
			return c.b;
		}
#ifdef _WIN64
		c.Put({ 0x45, 0x85, 0xF6 });                        // test r14d,r14d   (the scan starts at r14d)
		c.Put({ 0x0F, 0x85 }); size_t notZero = c.Fixup(); // jnz  game
		c.Put({ 0x49, 0x8B, 0x4F, 0x08 });                  // mov  rcx,[r15+8]        table
		c.Put({ 0x48, 0x8D, 0x54, 0x24, buf });             // lea  rdx,[rsp+buf]      name, inline
		c.Put({ 0x48, 0x83, 0x7C, 0x24, cap, 0x10 });       // cmp  qword [rsp+cap],10h
		c.Put({ 0x48, 0x0F, 0x43, 0x54, 0x24, buf });       // cmovae rdx,[rsp+buf]    name, on the heap
		c.Put({ 0x48, 0xB8 }); c.Imm<uint64_t>(resolveAt);  // mov  rax,Resolve
		c.Put({ 0xFF, 0xD0 });                              // call rax
		c.Put({ 0x83, 0xF8, 0xFE });                        // cmp  eax,-2
		c.Put({ 0x0F, 0x84 }); size_t toGame = c.Fixup();   // je   game
		c.Put({ 0x83, 0xF8, 0xFF });                        // cmp  eax,-1
		c.Put({ 0x0F, 0x84 }); size_t toMiss = c.Fixup();   // je   miss
		c.Put({ 0x8B, 0xF0 });                              // mov  esi,eax            i
		c.Put({ 0x49, 0x8B, 0x4F, 0x08 });                  // mov  rcx,[r15+8]
		c.Put({ 0x8B, 0xD6 });                              // mov  edx,esi
		c.Put({ 0x48, 0x8B, 0x01 });                        // mov  rax,[rcx]
		c.Put({ 0xFF, 0x50, 0x48 });                        // call [rax+48h]          GetString(i)
		c.Put({ 0x4C, 0x8B, 0xF0 });                        // mov  r14,rax
		c.JmpTo(siteAt + s.found);
		c.Bind(toMiss);                                     // miss:
		c.Put({ 0x48, 0xC1, 0xE8, 0x20 });                  // shr  rax,32
		c.Put({ 0x8B, 0xF0 });                              // mov  esi,eax            i = count, as the loop leaves it
		c.JmpTo(siteAt + s.miss);
		c.Bind(notZero);                                    // game:
		c.Bind(toGame);
		c.PutBytes(site, v.replaced);                       // the replaced instructions
		c.JmpTo(siteAt + s.resume);
#else
		c.Put({ 0x8B, 0x4B, 0x04 });                        // mov  ecx,[ebx+4]        table
		c.Put({ 0x8D, 0x45, buf });                         // lea  eax,[ebp+buf]      name, inline
		c.Put({ 0x83, 0x7D, cap, 0x10 });                   // cmp  dword [ebp+cap],10h
		c.Put({ 0x0F, 0x43, 0x45, buf });                   // cmovae eax,[ebp+buf]    name, on the heap
		c.Put({ 0x50 });                                    // push eax
		c.Put({ 0x51 });                                    // push ecx
		c.Put({ 0xB8 }); c.Imm<uint32_t>(static_cast<uint32_t>(resolveAt)); // mov eax,Resolve
		c.Put({ 0xFF, 0xD0 });                              // call eax                (cdecl)
		c.Put({ 0x83, 0xC4, 0x08 });                        // add  esp,8
		c.Put({ 0x83, 0xF8, 0xFE });                        // cmp  eax,-2
		c.Put({ 0x0F, 0x84 }); size_t toGame = c.Fixup();   // je   game
		c.Put({ 0x83, 0xF8, 0xFF });                        // cmp  eax,-1
		c.Put({ 0x0F, 0x84 }); size_t toMiss = c.Fixup();   // je   miss
		c.Put({ 0x8B, 0xF0 });                              // mov  esi,eax            i
		c.Put({ 0x8B, 0x4B, 0x04 });                        // mov  ecx,[ebx+4]
		c.Put({ 0x56 });                                    // push esi
		c.Put({ 0x8B, 0x01 });                              // mov  eax,[ecx]
		c.Put({ 0xFF, 0x50, 0x24 });                        // call [eax+24h]          GetString(i) (thiscall)
		c.Put({ 0x8B, 0xF8 });                              // mov  edi,eax
		c.JmpTo(siteAt + s.found);
		c.Bind(toMiss);                                     // miss:
		c.Put({ 0x8B, 0xF2 });                              // mov  esi,edx            i = count, as the loop leaves it
		c.Put({ 0x8B, 0xC2 });                              // mov  eax,edx
		c.JmpTo(siteAt + s.miss);
		c.Bind(toGame);                                     // game:
		c.PutBytes(site, v.replaced);                       // the replaced instructions
		c.JmpTo(siteAt + s.resume);
#endif
		return c.b;
	}

	bool WriteCode(uint8_t* at, const uint8_t* bytes, size_t len)
	{
		DWORD old;
		if (!VirtualProtect(at, len, PAGE_EXECUTE_READWRITE, &old))
			return false;
		std::memcpy(at, bytes, len);
		DWORD unused;
		VirtualProtect(at, len, old, &unused);
		FlushInstructionCache(GetCurrentProcess(), at, len);
		return true;
	}
#endif
}

// Called by the stub, from the middle of the game's scan.
#ifdef _WIN32
extern "C" int64_t __cdecl MeowyLuaLookupResolve(void* table, const char* name) noexcept
{
	return lua_lookup::detail::Resolve(table, name);
}
#endif

namespace lua_lookup
{
	namespace detail
	{
		int64_t Resolve(void* table, const char* name) noexcept
		{
#ifdef _WIN32
			if (!table || !name || g_refused.load(std::memory_order_relaxed))
			{
				++g_toGame;
				return kLeaveToGame;
			}
			int count = 0;
			// noexcept, in the middle of the game's own scan: a lock that can't
			// be taken leaves this lookup to the game instead of ending it.
			try
			{
				std::lock_guard<std::mutex> lock(g_mutex);
				if (!IsStringTable(table))
				{
					++g_toGame;
					return kLeaveToGame;
				}
				count = GetNumStrings(table);
				if (count <= 0 || !EntriesIndexed(table, count))
				{
					++g_toGame;
					return kLeaveToGame;
				}
			}
			catch (...)
			{
				++g_toGame;
				return kLeaveToGame;
			}
			int index = FindStringIndex(table, name);
			if (index >= 0 && index < count)
			{
				const char* entry = GetString(table, index);
				if (!entry || std::strcmp(entry, name) != 0)
					index = -1;
			}
			else
			{
				index = -1;
			}
			++(index >= 0 ? g_found : g_none);
			return (static_cast<int64_t>(static_cast<uint32_t>(count)) << 32) | static_cast<uint32_t>(index);
#else
			(void)table;
			(void)name;
			return kLeaveToGame;
#endif
		}

		void SetEngineRangeForTest(uintptr_t base, size_t size)
		{
#ifdef _WIN32
			std::lock_guard<std::mutex> lock(g_mutex);
			g_engineBase = base;
			g_engineSize = size;
#else
			(void)base;
			(void)size;
#endif
		}

		void ResetForTest()
		{
#ifdef _WIN32
			std::lock_guard<std::mutex> lock(g_mutex);
			g_goodVtable = nullptr;
			g_checkedTable = nullptr;
			g_checkedFirst = nullptr;
			g_checkedCount = 0;
			g_refused = false;
			g_refusal = nullptr;
			g_found = g_none = g_toGame = 0;
#endif
		}

		std::string BuildStubForTest(const uint8_t* site, uintptr_t siteAt, uintptr_t stubAt, uintptr_t resolveAt)
		{
#ifdef _WIN32
			// `site` is a site FindSite returned: its pattern's bytes are all there.
			const Variant* v = VariantAt(site, static_cast<size_t>(-1));
			if (!v)
				return {};
			std::vector<uint8_t> b = BuildStub(*v, site, siteAt, stubAt, resolveAt);
			return std::string(b.begin(), b.end());
#else
			(void)site; (void)siteAt; (void)stubAt; (void)resolveAt;
			return {};
#endif
		}

		long long FindSite(const uint8_t* text, size_t size, std::string& why)
		{
#ifdef _WIN32
			// Every variant, everywhere: exactly one site of any of them.
			long long found = -1;
			const Variant* v = nullptr;
			int count = 0;
			for (const Variant& each : kVariants)
			{
				for (size_t i = 0; i + each.len <= size; ++i)
				{
					if (Matches(each, text + i, size - i))
					{
						found = static_cast<long long>(i);
						v = &each;
						++count;
					}
				}
			}
			if (count != 1)
			{
				why = count == 0 ? "the client Lua lookup wasn't found (different GMod build)"
				                 : "the client Lua lookup was found more than once";
				return -1;
			}
			const uint8_t* site = text + found;
			if (site[v->bufAt] != site[v->buf2At])
			{
				why = "the lookup reads the name from two places";
				return -1;
			}
			if (v->holderAt >= 0 && site[v->holderAt] != site[v->holder2At])
			{
				why = "the lookup reads its table from two places";
				return -1;
			}
			if (v->callAt >= 0)
			{
				const long long callee = found + static_cast<long long>(v->callAt) + 5 + Rel32(site + v->callAt + 1);
				if (callee < 0 || static_cast<size_t>(callee) + sizeof(kStrcmp) > size ||
					std::memcmp(text + callee, kStrcmp, sizeof(kStrcmp)) != 0)
				{
					why = "the lookup's compare isn't a plain strcmp";
					return -1;
				}
			}
			const Site s = Decode(*v, site);
			if (static_cast<long long>(s.found) + found < 0 || found + static_cast<long long>(s.found) >= static_cast<long long>(size))
			{
				why = "the lookup's found branch leaves the code section";
				return -1;
			}
			return found;
#else
			(void)text; (void)size;
			why = "Windows only";
			return -1;
#endif
		}
	}

	bool Install(std::string& why)
	{
#ifdef _WIN32
		std::lock_guard<std::mutex> lock(g_mutex);
		if (g_site)
			return true;

		HMODULE client = GetModuleHandleW(L"client.dll");
		HMODULE engine = GetModuleHandleW(L"engine.dll");
		uint8_t* text = nullptr;
		size_t size = 0;
		if (!client || !pe_image::TextSection(client, text, size))
		{
			why = "client.dll not found";
			return false;
		}
		if (!g_engineSize && (!engine || !pe_image::ImageRange(engine, g_engineBase, g_engineSize)))
		{
			why = "engine.dll not found";
			return false;
		}
		const long long at = detail::FindSite(text, size, why);
		if (at < 0)
			return false;
		uint8_t* site = text + at;
		const Variant* v = VariantAt(site, size - static_cast<size_t>(at));
		if (!v || v->replaced > kMaxReplaced)
		{
			why = "the client Lua lookup didn't decode";
			return false;
		}

		if (!g_stub)
		{
			g_stub = static_cast<uint8_t*>(VirtualAlloc(nullptr, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE));
			if (!g_stub)
			{
				why = "couldn't allocate the stub";
				return false;
			}
		}
		const std::vector<uint8_t> stub = BuildStub(*v, site, reinterpret_cast<uintptr_t>(site),
			reinterpret_cast<uintptr_t>(g_stub), reinterpret_cast<uintptr_t>(&MeowyLuaLookupResolve));
		DWORD old;
		if (!VirtualProtect(g_stub, 4096, PAGE_READWRITE, &old))
		{
			why = "couldn't write the stub";
			return false;
		}
		std::memcpy(g_stub, stub.data(), stub.size());
		if (!VirtualProtect(g_stub, 4096, PAGE_EXECUTE_READ, &old))
		{
			why = "couldn't make the stub executable";
			return false;
		}
		FlushInstructionCache(GetCurrentProcess(), g_stub, stub.size());

		// The jump, then nops over the rest of the replaced instructions.
		uint8_t jump[kMaxReplaced];
		std::memset(jump, 0x90, sizeof(jump));
#ifdef _WIN64
		static_assert(kMaxReplaced >= 14, "jmp [rip+0] and its target");
		if (v->replaced < 14)
		{
			why = "the client Lua lookup has no room for the jump";
			return false;
		}
		jump[0] = 0xFF; jump[1] = 0x25;                      // jmp [rip+0]
		std::memset(jump + 2, 0, 4);
		const uint64_t target = reinterpret_cast<uint64_t>(g_stub);
		std::memcpy(jump + 6, &target, 8);
#else
		if (v->replaced < 5)
		{
			why = "the client Lua lookup has no room for the jump";
			return false;
		}
		jump[0] = 0xE9;                                      // jmp rel32
		const int32_t rel = static_cast<int32_t>(reinterpret_cast<uintptr_t>(g_stub) - (reinterpret_cast<uintptr_t>(site) + 5));
		std::memcpy(jump + 1, &rel, 4);
#endif
		std::memcpy(g_original, site, v->replaced);
		if (!WriteCode(site, jump, v->replaced))
		{
			why = "couldn't write the patch";
			return false;
		}
		g_replaced = v->replaced;
		g_site = site;
		return true;
#else
		why = "Windows only";
		return false;
#endif
	}

	bool Uninstall()
	{
#ifdef _WIN32
		std::lock_guard<std::mutex> lock(g_mutex);
		if (!g_site || !WriteCode(g_site, g_original, g_replaced))
			return false;
		// The stub stays allocated: tiny, and nothing can be running in it here
		// (the main thread is the only one that runs the scan, and it's here).
		g_site = nullptr;
		return true;
#else
		return false;
#endif
	}

	void NewJoin()
	{
#ifdef _WIN32
		std::lock_guard<std::mutex> lock(g_mutex);
		g_checkedTable = nullptr;
		g_checkedFirst = nullptr;
		g_checkedCount = 0;
#endif
	}

	bool Installed()
	{
#ifdef _WIN32
		std::lock_guard<std::mutex> lock(g_mutex);
		return g_site != nullptr;
#else
		return false;
#endif
	}

	std::string Describe()
	{
#ifdef _WIN32
		std::lock_guard<std::mutex> lock(g_mutex);
		std::string out = g_site ? "on" : "off";
		if (g_refused)
			out += std::string(" (left to the game: ") + (g_refusal ? g_refusal : "") + ")";
		out += ": " + std::to_string(g_found.load()) + " found, " + std::to_string(g_none.load()) + " not found, " +
			std::to_string(g_toGame.load()) + " left to the game's own scan";
		return out;
#else
		return "unsupported";
#endif
	}
}
