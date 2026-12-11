// The LZMA pak cache's rules (pak_cache.h) with a stand-in decoder, no game:
//   pak_cache_smoke
#include "../src/pak_cache.h"

#include <atomic>
#include <chrono>
#include <cstdio>
#include <cstring>
#include <fstream>
#include <string>
#include <thread>
#include <vector>

#define WIN32_LEAN_AND_MEAN
#include <windows.h>

static int g_count = 0, g_failures = 0;
static void Check(const char* name, bool ok)
{
	++g_count;
	if (!ok)
	{
		++g_failures;
		std::printf("FAIL %s\n", name);
	}
}

// Stands in for LzmaUncompress: the "decompressed" data is the compressed bytes
// repeated to fill dest; it reports how many source bytes it used.
static std::atomic<int> g_calls{ 0 };
static int g_fail = 0;
static std::atomic<int> g_sleepMs{ 0 };
static int MEOWY_LZMA_CALL Fake(uint8_t* dest, size_t* destLen, const uint8_t* src, size_t* srcLen, const uint8_t*, size_t)
{
	++g_calls;
	if (g_sleepMs)
		std::this_thread::sleep_for(std::chrono::milliseconds(g_sleepMs.load()));
	if (g_fail)
		return g_fail;
	const size_t n = *srcLen - 9;
	for (size_t i = 0; i < *destLen; ++i)
		dest[i] = static_cast<uint8_t>(src[i % n] + 1);
	*srcLen = n;   // used
	return 0;
}

static int Run(std::vector<uint8_t>& src, std::vector<uint8_t>& out, size_t want, size_t* gotLen = nullptr, size_t* used = nullptr)
{
	static const uint8_t props[5] = { 0x5D, 0, 0, 1, 0 };
	out.assign(want, 0);
	size_t destLen = want, srcLen = src.size() + 9;
	const int r = pak_cache::detail::Decode(&Fake, out.data(), &destLen, src.data(), &srcLen, props, 5, src.size());
	if (gotLen)
		*gotLen = destLen;
	if (used)
		*used = srcLen;
	return r;
}

int main()
{
	using pak_cache::detail::Get;
	pak_cache::detail::SetCap(1 << 20, 1 << 18);

	std::vector<uint8_t> a(1000), b(1000), out1, out2;
	for (size_t i = 0; i < a.size(); ++i)
	{
		a[i] = static_cast<uint8_t>(i * 7);
		b[i] = static_cast<uint8_t>(i * 7 + (i == 999));
	}
	size_t len1 = 0, len2 = 0, used1 = 0, used2 = 0;
	Check("first: decoded", Run(a, out1, 4000, &len1, &used1) == 0 && g_calls == 1);
	Check("again: from the cache, not decoded", Run(a, out2, 4000, &len2, &used2) == 0 && g_calls == 1);
	Check("again: the same bytes", out1 == out2);
	Check("again: the same lengths back", len2 == len1 && used2 == used1 && used2 == 1000);
	Check("counted", Get().hits == 1 && Get().misses == 1 && Get().savedBytes == 4000);
	Run(b, out2, 4000);
	Check("one byte different: decoded", g_calls == 2);
	Run(a, out2, 3000);
	Check("a different size asked: decoded", g_calls == 3);

	g_fail = 1;
	std::vector<uint8_t> c(500, 9);
	Check("a failure passes through", Run(c, out2, 1000) == 1 && g_calls == 4);
	g_fail = 0;
	Run(c, out2, 1000);
	Check("a failure isn't kept", g_calls == 5);

	// The cap: the least recently used go first; one too big isn't kept.
	pak_cache::detail::SetCap(10000, 6000);
	std::vector<uint8_t> d(100, 1), e(100, 2), f(100, 3), out;
	Run(d, out, 4000);
	Run(e, out, 4000);
	Run(d, out, 4000);                 // d used last
	const int before = g_calls.load();
	Run(f, out, 4000);                 // 12000 > 10000: e (least recent) goes
	Run(d, out, 4000);
	Check("cap: the recent one kept", g_calls == before + 1);
	Run(e, out, 4000);
	Check("cap: the least recent one went", g_calls == before + 2);
	Check("cap: held within it", Get().heldBytes <= 10000);
	std::vector<uint8_t> big(100, 7);
	Run(big, out, 7000);
	Run(big, out, 7000);
	Check("too big for one entry: not kept", g_calls == before + 4);

	pak_cache::detail::Clear();
	Check("cleared", Get().entries == 0 && Get().heldBytes == 0);

	Check("hash: different data, different hash", pak_cache::detail::Hash(a.data(), a.size()) != pak_cache::detail::Hash(b.data(), b.size()));
	Check("hash: the seed counts", pak_cache::detail::Hash(a.data(), 10, 1) != pak_cache::detail::Hash(a.data(), 10, 2));
	// The four lanes: a change in any one of them, and the same words in other
	// lanes, give another hash.
	{
		using pak_cache::detail::Hash;
		std::vector<uint8_t> h(256);
		for (size_t i = 0; i < h.size(); ++i)
			h[i] = static_cast<uint8_t>(i * 13 + 1);
		const uint64_t base = Hash(h.data(), h.size());
		bool each = true;
		for (size_t at : { size_t(0), size_t(8), size_t(16), size_t(24), size_t(200), size_t(255) })
		{
			std::vector<uint8_t> x = h;
			x[at] ^= 0x40;
			each = each && Hash(x.data(), x.size()) != base;
		}
		Check("hash: a byte changed in any lane counts", each);
		std::vector<uint8_t> swapped = h;
		std::memcpy(&swapped[0], &h[8], 8);
		std::memcpy(&swapped[8], &h[0], 8);
		Check("hash: words swapped between lanes count", Hash(swapped.data(), swapped.size()) != base);
		std::vector<uint8_t> same1(64, 0xAB), same2(64, 0xCD);
		Check("hash: the same word in every lane doesn't cancel out", Hash(same1.data(), 64) != Hash(same2.data(), 64));
		Check("hash: the same for the same bytes", Hash(h.data(), h.size()) == base);
		Check("hash: the length counts", Hash(h.data(), 64) != Hash(h.data(), 65));
	}

	// A main-thread read of an entry another thread is decompressing waits for it.
	pak_cache::detail::SetCap(1 << 20, 1 << 18);
	std::vector<uint8_t> slow(300, 5), outA, outB;
	g_sleepMs = 300;
	const int callsBefore = g_calls.load();
	const uint64_t waitedBefore = Get().waited;
	std::thread first([&]() { Run(slow, outA, 2000); });
	std::this_thread::sleep_for(std::chrono::milliseconds(80));
	Run(slow, outB, 2000);
	first.join();
	g_sleepMs = 0;
	Check("in flight: decompressed once", g_calls.load() == callsBefore + 1);
	Check("in flight: the second waited and got it", Get().waited == waitedBefore + 1 && outA == outB);

	// Ahead: a BSP whose pakfile lump is a zip with LZMA entries (as Garry's Mod
	// packs maps), decompressed by workers; the game's reads then hit.
	struct Z { std::string name; uint16_t method; std::vector<uint8_t> data; uint32_t usize; };
	std::vector<Z> zs;
	const auto lzma = [](uint8_t fill, size_t n, uint8_t version2 = 5) {
		std::vector<uint8_t> d = { 0x09, 0x26, version2, 0x00, 0x5D, 0, 0, 1, 0 };
		for (size_t i = 0; i < n; ++i)
			d.push_back(static_cast<uint8_t>(fill + i));
		return d;
	};
	zs.push_back({ "materials/a.vtf", 14, lzma(10, 200), 800 });
	zs.push_back({ "materials/b.vmt", 14, lzma(90, 50), 120 });
	zs.push_back({ "readme.txt", 0, { 'h', 'i' }, 2 });
	zs.push_back({ "materials/bad.vtf", 14, lzma(3, 40, 6), 100 });   // props size 6: not what ReadFromPack takes
	std::vector<uint8_t> zip, cd;
	const auto put16 = [](std::vector<uint8_t>& v, uint16_t x) { v.push_back(x & 255); v.push_back(x >> 8); };
	const auto put32 = [&](std::vector<uint8_t>& v, uint32_t x) { put16(v, x & 0xFFFF); put16(v, x >> 16); };
	for (const Z& z : zs)
	{
		const uint32_t local = static_cast<uint32_t>(zip.size());
		put32(zip, 0x04034B50); put16(zip, 20); put16(zip, 0); put16(zip, z.method); put32(zip, 0); put32(zip, 0);
		put32(zip, static_cast<uint32_t>(z.data.size())); put32(zip, z.usize);
		put16(zip, static_cast<uint16_t>(z.name.size())); put16(zip, 0);
		zip.insert(zip.end(), z.name.begin(), z.name.end());
		zip.insert(zip.end(), z.data.begin(), z.data.end());
		put32(cd, 0x02014B50); put16(cd, 20); put16(cd, 20); put16(cd, 0); put16(cd, z.method); put32(cd, 0); put32(cd, 0);
		put32(cd, static_cast<uint32_t>(z.data.size())); put32(cd, z.usize);
		put16(cd, static_cast<uint16_t>(z.name.size())); put16(cd, 0); put16(cd, 0); put16(cd, 0); put16(cd, 0); put32(cd, 0);
		put32(cd, local);
		cd.insert(cd.end(), z.name.begin(), z.name.end());
	}
	const uint32_t cdOffset = static_cast<uint32_t>(zip.size());
	zip.insert(zip.end(), cd.begin(), cd.end());
	put32(zip, 0x06054B50); put16(zip, 0); put16(zip, 0); put16(zip, static_cast<uint16_t>(zs.size())); put16(zip, static_cast<uint16_t>(zs.size()));
	put32(zip, static_cast<uint32_t>(cd.size())); put32(zip, cdOffset); put16(zip, 0);
	std::vector<uint8_t> bsp(8 + 64 * 16, 0);
	std::memcpy(bsp.data(), "VBSP", 4);
	const uint32_t lumpAt = static_cast<uint32_t>(bsp.size()) + 64, lumpLen = static_cast<uint32_t>(zip.size());
	std::memcpy(&bsp[8 + 40 * 16], &lumpAt, 4);
	std::memcpy(&bsp[8 + 40 * 16 + 4], &lumpLen, 4);
	bsp.resize(lumpAt, 0xEE);
	bsp.insert(bsp.end(), zip.begin(), zip.end());
	wchar_t tmp[MAX_PATH];
	GetTempPathW(MAX_PATH, tmp);
	const std::wstring path = std::wstring(tmp) + L"meowy_pak_cache_smoke.bsp";
	{
		std::ofstream file(path, std::ios::binary);
		file.write(reinterpret_cast<const char*>(bsp.data()), static_cast<std::streamsize>(bsp.size()));
	}
	std::vector<pak_cache::detail::PakEntry> entries;
	std::string why;
	Check("pak: its LZMA entries read from the BSP's pakfile", pak_cache::detail::PakEntries(path, entries, why) && entries.size() == 3);
	pak_cache::detail::Clear();
	pak_cache::detail::SetActiveForTest(true);
	const unsigned gen = pak_cache::detail::GenerationForTest();
	const int callsAhead = g_calls.load();
	const size_t ahead = pak_cache::detail::PrefillFile(path, &Fake, 2, gen, why);
	Check("ahead: the two good entries decompressed by the workers", ahead == 2 && g_calls.load() == callsAhead + 2 && Get().prefetched >= 2);
	// The game's own read of entry a: its buffer is the entry's bytes, src = +9, srcLen = the whole size.
	std::vector<uint8_t> entryA = zs[0].data, outGame(800);
	size_t destLen = 800, srcLen = entryA.size();
	const int callsGame = g_calls.load();
	const int r = pak_cache::detail::Decode(&Fake, outGame.data(), &destLen, entryA.data() + 9, &srcLen, entryA.data() + 4, 5, entryA.size() - 9);
	Check("ahead: the game's read is a hit", r == 0 && g_calls.load() == callsGame && destLen == 800 && outGame[0] == static_cast<uint8_t>(10 + 1));
	pak_cache::detail::SetActiveForTest(false);
	pak_cache::detail::Clear();
	const int callsOff = g_calls.load();
	Check("ahead: nothing once the join is over", pak_cache::detail::PrefillFile(path, &Fake, 2, gen, why) == 0 && g_calls.load() == callsOff);
	Check("pak: not a pak", !pak_cache::detail::PakEntries(std::wstring(tmp) + L"meowy_no_such_pak.bsp", entries, why));

	// Under load: the game's reads (hits copied out after g_mutex is let go)
	// while workers move their entries in and the cache is emptied (freed off
	// the thread that empties it), over and over. Every read must get the right
	// bytes, and nothing may crash.
	{
		pak_cache::detail::SetCap(8u << 20, 2u << 20);
		pak_cache::detail::SetActiveForTest(true);
		const unsigned stressGen = pak_cache::detail::GenerationForTest();
		std::atomic<bool> stop{ false };
		std::atomic<int> wrong{ 0 }, reads{ 0 }, clears{ 0 }, fills{ 0 };
		// The game: entry a as the map reads it (prefilled by the workers), and
		// big entries of its own (1.5 MB each, so a clear frees on a thread).
		const auto game = [&](int seed) {
			std::vector<uint8_t> entry = zs[0].data, outRead(800);
			std::vector<uint8_t> bigSrc(64, static_cast<uint8_t>(seed)), bigOut;
			while (!stop.load())
			{
				size_t dl = 800, sl = entry.size();
				if (pak_cache::detail::Decode(&Fake, outRead.data(), &dl, entry.data() + 9, &sl, entry.data() + 4, 5, entry.size() - 9) != 0 || dl != 800)
					++wrong;
				for (size_t i = 0; i < 800; ++i)
					if (outRead[i] != static_cast<uint8_t>(10 + (i % 200) + 1))
					{
						++wrong;
						break;
					}
				bigSrc[0] = static_cast<uint8_t>(reads.load() % 6);   // a handful of keys, so some hit
				size_t got = 0;
				if (Run(bigSrc, bigOut, 1536u << 10, &got) != 0 || got != (1536u << 10) ||
					bigOut[0] != static_cast<uint8_t>(bigSrc[0] + 1) || bigOut[63] != static_cast<uint8_t>(bigSrc[63] + 1) ||
					bigOut[64] != static_cast<uint8_t>(bigSrc[0] + 1) || bigOut.back() != static_cast<uint8_t>(bigSrc[(bigOut.size() - 1) % 64] + 1))
					++wrong;
				++reads;
			}
		};
		std::thread g1(game, 1), g2(game, 2);
		std::thread workers([&]() {
			std::string w;
			while (!stop.load())
			{
				pak_cache::detail::PrefillFile(path, &Fake, 2, stressGen, w);
				++fills;
			}
		});
		std::thread clearer([&]() {
			while (!stop.load())
			{
				pak_cache::detail::Clear();
				++clears;
				std::this_thread::sleep_for(std::chrono::milliseconds(5));
			}
		});
		std::this_thread::sleep_for(std::chrono::milliseconds(1500));
		stop = true;
		g1.join();
		g2.join();
		workers.join();
		clearer.join();
		std::printf("  stress: %d reads, %d prefills, %d clears\n", reads.load(), fills.load(), clears.load());
		Check("stress: every read got the right bytes", wrong.load() == 0 && reads.load() > 0 && fills.load() > 0 && clears.load() > 0);
		Check("stress: held within the cap", Get().heldBytes <= (8u << 20));
		pak_cache::detail::Clear();
		Check("stress: empty once cleared", Get().entries == 0 && Get().heldBytes == 0);
		pak_cache::detail::SetActiveForTest(false);
	}
	DeleteFileW(path.c_str());

	// Sizes a directory entry can't mean are never allocated for (a crafted map
	// could otherwise have every worker take the whole lump at once).
	using pak_cache::detail::PlausibleSizes;
	Check("sizes: a normal entry", PlausibleSizes(9 + 400, 800));
	Check("sizes: incompressible, a little bigger", PlausibleSizes(9 + 800 + 40, 800));
	Check("sizes: compressed far bigger than the file", !PlausibleSizes(9 + 50u * 1048576, 1048576));
	Check("sizes: no LZMA header", !PlausibleSizes(9, 800) && !PlausibleSizes(0, 800));
	Check("sizes: nothing to unpack", !PlausibleSizes(400, 0));

	// Finding the LzmaUncompress call in filesystem_stdio's code. Each fixture
	// sits in a buffer big enough for its call's target, from the header check
	// ("mov eax, 2609h") through the call.
	{
		using pak_cache::detail::FindCall;
		const auto place = [](const std::vector<uint8_t>& site, size_t at, size_t copies = 1) {
			std::vector<uint8_t> text(0x60000, 0xCC);
			for (size_t c = 0; c < copies; ++c)
				std::memcpy(&text[at + c * 0x400], site.data(), site.size());
			return text;
		};
		const auto callOf = [](const std::vector<uint8_t>& site) { return static_cast<long long>(site.size() - 5); };
		std::string w;
#ifdef _WIN64
		// The public build of 2026-12-11 (27128702), copied from its filesystem_stdio.dll:
		// the buffer in r12 (each lea with a SIB byte), the locals at rsp+38h/40h/30h.
		const std::vector<uint8_t> now = {
			0xB8, 0x09, 0x26, 0x00, 0x00, 0x66, 0x41, 0x39, 0x04, 0x24, 0x75, 0x09, 0x66, 0x41, 0x83, 0x7C,
			0x24, 0x02, 0x05, 0x74, 0x0D, 0x48, 0x8D, 0x0D, 0x63, 0x0C, 0x09, 0x00, 0xFF, 0x15, 0x1D, 0xE2,
			0x08, 0x00, 0x49, 0x8D, 0x4C, 0x24, 0x04, 0x48, 0xC7, 0x44, 0x24, 0x28, 0x05, 0x00, 0x00, 0x00,
			0x48, 0x89, 0x4C, 0x24, 0x20, 0x4D, 0x8D, 0x44, 0x24, 0x09, 0x48, 0x8B, 0x4C, 0x24, 0x38, 0x4C,
			0x8D, 0x4C, 0x24, 0x40, 0x48, 0x8D, 0x54, 0x24, 0x30, 0xE8, 0x01, 0xEF, 0x02, 0x00,
		};
		// 12.03's shape (the pattern it was made for): the buffer in r15, the locals at rsp+40h/48h/38h.
		const std::vector<uint8_t> older = {
			0xB8, 0x09, 0x26, 0x00, 0x00, 0x66, 0x41, 0x39, 0x07, 0x75, 0x08, 0x66, 0x41, 0x83, 0x7F, 0x02,
			0x05, 0x74, 0x00,
			0x49, 0x8D, 0x4F, 0x04, 0x48, 0xC7, 0x44, 0x24, 0x28, 0x05, 0x00, 0x00, 0x00,
			0x48, 0x89, 0x4C, 0x24, 0x20, 0x4D, 0x8D, 0x47, 0x09, 0x48, 0x8B, 0x4C, 0x24, 0x40,
			0x4C, 0x8D, 0x4C, 0x24, 0x48, 0x48, 0x8D, 0x54, 0x24, 0x38, 0xE8, 0x00, 0x10, 0x00, 0x00,
		};
		const size_t leaAt = 34;   // in `now`: lea rcx, [r12+4]
#else
		// The public build of 2026-12-11 (27128702), copied from its filesystem_stdio.dll: locals at ebp-8/-4.
		const std::vector<uint8_t> now = {
			0xB8, 0x09, 0x26, 0x00, 0x00, 0x66, 0x39, 0x01, 0x75, 0x07, 0x66, 0x83, 0x79, 0x02, 0x05, 0x74,
			0x11, 0x68, 0x08, 0x25, 0x09, 0x10, 0xFF, 0x15, 0xC0, 0x02, 0x09, 0x10, 0x8B, 0x4D, 0x1C, 0x83,
			0xC4, 0x04, 0x6A, 0x05, 0x8D, 0x41, 0x04, 0x50, 0x8D, 0x45, 0xF8, 0x50, 0x8D, 0x41, 0x09, 0x50,
			0x8D, 0x45, 0xFC, 0x50, 0xFF, 0x75, 0x14, 0xE8, 0x73, 0x3A, 0x02, 0x00,
		};
		// 12.03's shape: locals at ebp-0Ch/-8.
		std::vector<uint8_t> older = now;
		older[42] = 0xF4;
		older[50] = 0xF8;
		const size_t leaAt = 36;   // in `now`: lea eax, [ecx+4]
#endif
		const size_t at = 0x1000;
		Check("lzma call: today's build found, at its call", FindCall(place(now, at).data(), 0x60000, w) == static_cast<long long>(at) + callOf(now));
		Check("lzma call: the build it was made for still found", FindCall(place(older, at).data(), 0x60000, w) == static_cast<long long>(at) + callOf(older));
		Check("lzma call: twice is refused", FindCall(place(now, at, 2).data(), 0x60000, w) == -1 && w.find("more than once") != std::string::npos);
		Check("lzma call: none is refused", FindCall(place({ 0x90 }, at).data(), 0x60000, w) == -1 && w.find("wasn't found") != std::string::npos);
		std::vector<uint8_t> noHeader = now;
		noHeader[0] = 0x90;
		Check("lzma call: no header check before it, refused", FindCall(place(noHeader, at).data(), 0x60000, w) == -1 && w.find("header") != std::string::npos);
		Check("lzma call: a target outside the code, refused", FindCall(place(now, 0x5F000).data(), 0x60000, w) == -1);
#ifdef _WIN64
		std::vector<uint8_t> rsp = now;
		rsp[leaAt] = 0x48;                       // lea rcx, [rsp+4]: not the entry's buffer
		Check("lzma call: [rsp+4] isn't the buffer", FindCall(place(rsp, at).data(), 0x60000, w) == -1);
		std::vector<uint8_t> twoRegs = older;
		twoRegs[39] = 0x46;                      // lea r8, [r14+9] after lea rcx, [r15+4]
		Check("lzma call: the two leas on different registers, refused", FindCall(place(twoRegs, at).data(), 0x60000, w) == -1);
		std::vector<uint8_t> sameLocal = now;
		sameLocal[67] = 0x38;                    // &srcLen at the same place as dest
		Check("lzma call: two arguments on one local, refused", FindCall(place(sameLocal, at).data(), 0x60000, w) == -1);
		std::vector<uint8_t> props6 = now;
		props6[44] = 0x06;                       // props size 6
		Check("lzma call: another props size, refused", FindCall(place(props6, at).data(), 0x60000, w) == -1);
#else
		std::vector<uint8_t> sameLocal = now;
		sameLocal[50] = 0xF8;                    // both locals at ebp-8
		Check("lzma call: two arguments on one local, refused", FindCall(place(sameLocal, at).data(), 0x60000, w) == -1);
		std::vector<uint8_t> otherBuf = now;
		otherBuf[leaAt + 1] = 0x42;              // lea eax, [edx+4]
		Check("lzma call: another buffer register, refused", FindCall(place(otherBuf, at).data(), 0x60000, w) == -1);
#endif
	}

	std::printf("%d/%d checks passed\n", g_count - g_failures, g_count);
	return g_failures == 0 ? 0 : 1;
}
