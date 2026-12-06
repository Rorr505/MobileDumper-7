#pragma once

#include "../../IProfile.h"
#include "../../../Utils/Logger.h"

// =====================================================================
//  EvoProfile — iOS build 1.0.3
//
//  Formulas and RVAs come from an AI-assisted disassembly analysis of the
//  1.0.3 arm64 binary (IDA base 0x100000000). They were NOT verified
//  against the binary by hand. Verify at runtime with a debug build:
//  decoded chunks must be valid heap pointers and names must be readable.
//
//  All keys live in __bss page 0x107918000 and are DERIVED AT RUNTIME
//  (zero in the file on disk), so they can only be read from the running
//  game. They may also depend on a Mach-O segment hash, so patching the
//  binary could change them.
//
//  RVA = IDA address - 0x100000000
// =====================================================================

class EvoProfile : public IProfile
{
public:
	EvoProfile() = default;

	std::vector<std::string> GetSupportedGames() const override
	{
		// TODO: replace with the iOS value that matches GMemory->GetProcessName().
		// Check CFBundleIdentifier / CFBundleExecutable in Payload/*.app/Info.plist.
		// Look at PUBG.h to see which form the other iOS profiles use.
		return {"com.evoredux.game", "Evolution"};
	}

	// Best candidate from the debug log: static 0x10781D3F0 (RVA 0x781D3F0).
	// GetBase() on iOS is the ASLR slide only, so slide + static address = runtime address.
	uintptr_t GetGObjects() const override
	{
		const uintptr_t Root = MD7::Globals::GMemory->GetUnrealModule().GetBase() + 0x10781D3F0ULL;
		ProbeObjectArray(Root);
		return Root;
	}

	void OverrideDecryptCallbacks(FDecryptCallbacks& Callbacks) const override
	{
		// TEMPORARY DEBUG: proves which build is running and dumps the key region
		// right away (this function is always called, unlike the decrypt callbacks).
		MD7::Globals::GLogger.FmtWrite(ELogLevel::Info, "[EvoDbg] EvoProfile ios-1.0.3 build v6: OverrideDecryptCallbacks called\n");
		DumpDebugRegion(MD7::Globals::GMemory->GetUnrealModule().GetBase() + 0x100000000ULL);

		// The AI analysis says this function decrypts the Objects ARRAY BASE
		// ([GUObjectArray+0x40]) and the result is indexed as base + 0x28 * index,
		// so hook the "Objects" callbacks (not the per-chunk one) for both layouts.
		Callbacks.FixedObjects.Objects = [this](const FDecryptContext<uintptr_t>& Context) -> uintptr_t
		{
			return DecryptObjectChunk(Context.RawValue);
		};

		Callbacks.ChunkedObjects.Objects = [this](const FDecryptContext<uintptr_t>& Context) -> uintptr_t
		{
			return DecryptObjectChunk(Context.RawValue);
		};

		Callbacks.FixedObjects.FUObjectItem.Object = [this](const FDecryptContext<uintptr_t>& Context) -> uintptr_t
		{
			return DecryptObjectItemPointer(Context.RawValue);
		};

		Callbacks.ChunkedObjects.FUObjectItem.Object = [this](const FDecryptContext<uintptr_t>& Context) -> uintptr_t
		{
			return DecryptObjectItemPointer(Context.RawValue);
		};

		// Live object count, [GUObjectArray+0x48]: n = K2 ^ ror32(raw - K1, 30), 0 if raw == 0.
		Callbacks.FixedObjects.NumObjects = [this](const FDecryptContext<int32>& Context) -> int32
		{
			return DecryptObjectCount(Context.RawValue);
		};

		Callbacks.ChunkedObjects.NumElements = [this](const FDecryptContext<int32>& Context) -> int32
		{
			return DecryptObjectCount(Context.RawValue);
		};

		Callbacks.NameStorage.Chunk = [this](const FDecryptIndexedContext<uintptr_t>& Context) -> uintptr_t
		{
			return DecryptNameBlock(Context.RawValue);
		};

		Callbacks.Property.Offset_Internal = [this](const FDecryptContext<int32>& Context) -> int32
		{
			return DecryptPropertyOffset(Context.RawValue);
		};

		// TODO: FName string character decryption (UTF8 / UTF16) is NOT known for iOS 1.0.3.
		// The Android per-character cipher does not apply. Callbacks.String.UTF8 and
		// Callbacks.String.UTF16 are intentionally left unset until it is found.
	}

	void OverrideSettings(FSettings& Settings) const override
	{
		Settings.CppGenerator.bForceNoGEngineInSDK = true;
		Settings.CppGenerator.bForceNoGWorldInSDK  = true;

		// chunk = K1 ^ ror64( ror64(enc ^ K1, 13) - K2, 11 )
		Settings.CppGenerator.DecryptionUtils.DecryptObjectsChunkFuncBody = R"({
	if (!ChunkAddr)
		return ChunkAddr;

	const uintptr_t Base = InSDKUtils::GetImageBase();
	const uint64_t K1    = *reinterpret_cast<uint64_t*>(Base + 0x79187D8);
	const uint64_t K2    = *reinterpret_cast<uint64_t*>(Base + 0x79187E0);

	uint64_t X = K1 ^ ChunkAddr;
	X = (X >> 13) | (X << (64 - 13));
	X -= K2;
	X = (X >> 11) | (X << (64 - 11));
	return K1 ^ X;
})";

		// obj = K ^ ror64( enc ^ Mask, 48 )
		Settings.CppGenerator.DecryptionUtils.DecryptFObjectItemEntryFuncBody = R"({
	if (!Object)
		return nullptr;

	const uintptr_t Base = InSDKUtils::GetImageBase();
	const uint64_t K     = *reinterpret_cast<uint64_t*>(Base + 0x7918718);
	const uint64_t Mask  = *reinterpret_cast<uint64_t*>(Base + 0x7918720);

	uint64_t X = Mask ^ reinterpret_cast<uintptr_t>(Object);
	X = (X >> 48) | (X << (64 - 48));
	return reinterpret_cast<UObject*>(K ^ X);
})";

		// entry = A ^ bswap64( ror64( enc ^ B, 2 ) )
		Settings.CppGenerator.DecryptionUtils.DecryptFNameChunkFuncBody = R"({
	if (!ChunkAddr)
		return ChunkAddr;

	const uintptr_t Base = InSDKUtils::GetImageBase();
	const uint64_t A     = *reinterpret_cast<uint64_t*>(Base + 0x7918708);
	const uint64_t B     = *reinterpret_cast<uint64_t*>(Base + 0x7918710);

	uint64_t X = B ^ ChunkAddr;
	X = (X >> 2) | (X << (64 - 2));
	X = __builtin_bswap64(X);
	return A ^ X;
})";

		// TODO: DecryptFNameUTF8FuncBody / DecryptFNameUTF16FuncBody not set (unknown for iOS).
		// TODO: verify FName block index shift. The analysis reported ubfx #15, standard UE5 uses 16.
		// TODO: verify the Object* offset inside FUObjectItem (1.0.2: +8, stride 0x28; 1.0.3 analysis hinted +0x20).
	}

private:
	struct FEncryptionKeys
	{
		uint64_t ChunkK1  = 0; // Base+0x79187D8
		uint64_t ChunkK2  = 0; // Base+0x79187E0
		uint64_t ItemK    = 0; // Base+0x7918718
		uint64_t ItemMask = 0; // Base+0x7918720
		uint64_t NameA    = 0; // Base+0x7918708
		uint64_t NameB    = 0; // Base+0x7918710
		uint32_t PropK1   = 0; // Base+0x7918738
		uint32_t PropK2   = 0; // Base+0x7918740
		uint32_t NumK1    = 0; // Base+0x79187F0 (low 32 bits)
		uint32_t NumK2    = 0; // Base+0x79187E8 (low 32 bits)
	};

	mutable FEncryptionKeys Keys;
	mutable bool bKeysResolved = false;
	mutable bool bDumpedDebug = false;
	mutable int ChunkLogCount = 0;
	mutable int ItemLogCount = 0;
	mutable bool bProbed = false;

	// TEMPORARY DEBUG: log the raw qwords around the suspected key area once,
	// so we can tell real random keys apart from struct fields / pointers.
	void DumpDebugRegion(uintptr_t Base) const
	{
		if (bDumpedDebug)
			return;
		bDumpedDebug = true;

		MD7::Globals::GLogger.FmtWrite(ELogLevel::Info, "[EvoDbg] Base(slide+0x100000000)={:#x}\n", static_cast<uint64_t>(Base));
		for (uint32_t Off = 0x6E0; Off <= 0x808; Off += 8)
		{
			const uint64_t V = MD7::Globals::GMemory->Read<uint64_t>(Base + 0x7918000 + Off);
			MD7::Globals::GLogger.FmtWrite(ELogLevel::Info, "[EvoDbg] static 0x{:x} = {:#018x}\n", static_cast<uint64_t>(0x107918000ULL + Off), V);
		}
	}

	static uint64_t Rotr64(uint64_t V, int N)
	{
		N &= 63;
		return N ? (V >> N) | (V << (64 - N)) : V;
	}

	static uint32_t Rotr32(uint32_t V, int N)
	{
		N &= 31;
		return N ? (V >> N) | (V << (32 - N)) : V;
	}

	const FEncryptionKeys& GetEncryptionKeys() const
	{
		if (!bKeysResolved)
		{
			// iOS: GetBase() returns the ASLR slide only (log: Start 0x102C3C000, Base 0x2C3C000),
			// so add the Mach-O vmaddr base 0x100000000 to make Base + RVA a real address.
			const uintptr_t Base = MD7::Globals::GMemory->GetUnrealModule().GetBase() + 0x100000000ULL;

			DumpDebugRegion(Base);

			Keys.ChunkK1  = MD7::Globals::GMemory->Read<uint64_t>(Base + 0x79187D8);
			Keys.ChunkK2  = MD7::Globals::GMemory->Read<uint64_t>(Base + 0x79187E0);
			Keys.ItemK    = MD7::Globals::GMemory->Read<uint64_t>(Base + 0x7918718);
			Keys.ItemMask = MD7::Globals::GMemory->Read<uint64_t>(Base + 0x7918720);
			Keys.NameA    = MD7::Globals::GMemory->Read<uint64_t>(Base + 0x7918708);
			Keys.NameB    = MD7::Globals::GMemory->Read<uint64_t>(Base + 0x7918710);
			Keys.PropK1   = MD7::Globals::GMemory->Read<uint32_t>(Base + 0x7918738);
			Keys.PropK2   = MD7::Globals::GMemory->Read<uint32_t>(Base + 0x7918740);
			Keys.NumK1    = MD7::Globals::GMemory->Read<uint32_t>(Base + 0x79187F0);
			Keys.NumK2    = MD7::Globals::GMemory->Read<uint32_t>(Base + 0x79187E8);

			// Keys are derived at game startup (zero before that). Only cache once
			// they are filled in, otherwise a too-early read would stick forever.
			bKeysResolved = (Keys.ChunkK1 != 0 || Keys.ChunkK2 != 0);
		}

		return Keys;
	}

	// TEMPORARY DEBUG: inspect the suspected GUObjectArray root and print what it holds.
	void ProbeObjectArray(uintptr_t Root) const
	{
		if (bProbed)
			return;
		bProbed = true;

		auto& G = *MD7::Globals::GMemory;
		MD7::Globals::GLogger.FmtWrite(ELogLevel::Info, "[EvoProbe] root={:#x} readable={}\n", static_cast<uint64_t>(Root), G.IsAddressReadable(Root));

		for (uint32_t Off = 0x60; Off <= 0xA8; Off += 8)
		{
			const uint64_t Raw = G.Read<uint64_t>(Root + Off);
			const uint64_t Dec = DecryptObjectChunk(Raw);
			MD7::Globals::GLogger.FmtWrite(ELogLevel::Info, "[EvoProbe] +{:#x} raw={:#018x} dec={:#018x} rawRd={} decRd={}\n", Off, Raw, Dec, G.IsAddressReadable(static_cast<uintptr_t>(Raw)), G.IsAddressReadable(static_cast<uintptr_t>(Dec)));
		}

		for (uint32_t Off = 0x60; Off <= 0xA8; Off += 4)
		{
			const int32 Raw = G.Read<int32>(Root + Off);
			MD7::Globals::GLogger.FmtWrite(ELogLevel::Info, "[EvoProbe] +{:#x} i32 raw={} count={}\n", Off, Raw, DecryptObjectCount(Raw));
		}

		const uint64_t RawObjs = G.Read<uint64_t>(Root + 0x70);
		const uintptr_t Tables[2] = {static_cast<uintptr_t>(RawObjs), DecryptObjectChunk(RawObjs)};
		for (int T = 0; T < 2; ++T)
		{
			const uintptr_t Table = Tables[T];
			if (!G.IsAddressReadable(Table))
				continue;

			const uint64_t Chunk0 = G.Read<uint64_t>(Table);
			MD7::Globals::GLogger.FmtWrite(ELogLevel::Info, "[EvoProbe] table({}) {:#x} chunk0={:#018x} rd={}\n", T == 0 ? "plain" : "decrypted", static_cast<uint64_t>(Table), Chunk0, G.IsAddressReadable(static_cast<uintptr_t>(Chunk0)));

			const uintptr_t Chunks[2] = {static_cast<uintptr_t>(Chunk0), DecryptObjectChunk(Chunk0)};
			for (int C = 0; C < 2; ++C)
			{
				if (!G.IsAddressReadable(Chunks[C]))
					continue;

				for (int I = 0; I < 3; ++I)
				{
					const uintptr_t Item = Chunks[C] + I * 0x28;
					for (int F = 0; F < 5; ++F)
					{
						const uint64_t Raw = G.Read<uint64_t>(Item + F * 8);
						const uint64_t Dec = DecryptObjectItemPointer(Raw);
						MD7::Globals::GLogger.FmtWrite(ELogLevel::Info, "[EvoProbe] chunk({}) item{} +{:#x} raw={:#018x} dec={:#018x} rawRd={} decRd={}\n", C == 0 ? "plain" : "decrypted", I, F * 8, Raw, Dec, G.IsAddressReadable(static_cast<uintptr_t>(Raw)), G.IsAddressReadable(static_cast<uintptr_t>(Dec)));
					}
				}
			}
		}
	}

	// chunk = K1 ^ ror64( ror64(enc ^ K1, 13) - K2, 11 )
	uintptr_t DecryptObjectChunk(uintptr_t ChunkAddr) const
	{
		if (!ChunkAddr)
			return ChunkAddr;

		const FEncryptionKeys& K = GetEncryptionKeys();
		uint64_t X               = Rotr64(K.ChunkK1 ^ ChunkAddr, 13);
		X                       -= K.ChunkK2;
		const uint64_t Out       = K.ChunkK1 ^ Rotr64(X, 11);

		if (ChunkLogCount < 24 && MD7::Globals::GMemory->IsAddressReadable(static_cast<uintptr_t>(Out)))
		{
			++ChunkLogCount;
			MD7::Globals::GLogger.FmtWrite(ELogLevel::Info, "[EvoDbg] objs/chunk HIT raw={:#018x} -> {:#018x} (readable)\n", static_cast<uint64_t>(ChunkAddr), Out);
		}
		return Out;
	}

	// obj = K ^ ror64( enc ^ Mask, 48 )
	uintptr_t DecryptObjectItemPointer(uintptr_t ObjAddr) const
	{
		if (!ObjAddr)
			return ObjAddr;

		const FEncryptionKeys& K = GetEncryptionKeys();
		const uint64_t Out       = K.ItemK ^ Rotr64(K.ItemMask ^ ObjAddr, 48);

		if (ItemLogCount < 24 && MD7::Globals::GMemory->IsAddressReadable(static_cast<uintptr_t>(Out)))
		{
			++ItemLogCount;
			MD7::Globals::GLogger.FmtWrite(ELogLevel::Info, "[EvoDbg] item HIT raw={:#018x} -> {:#018x} (readable)\n", static_cast<uint64_t>(ObjAddr), Out);
		}
		return Out;
	}

	// entry = A ^ bswap64( ror64( enc ^ B, 2 ) )
	uintptr_t DecryptNameBlock(uintptr_t BlockAddr) const
	{
		if (!BlockAddr)
			return BlockAddr;

		const FEncryptionKeys& K = GetEncryptionKeys();
		return K.NameA ^ __builtin_bswap64(Rotr64(K.NameB ^ BlockAddr, 2));
	}

	// n = K2 ^ ror32( raw - K1, 30 ), and 0 when raw == 0
	int32 DecryptObjectCount(int32 RawCount) const
	{
		if (RawCount == 0)
			return 0;

		const FEncryptionKeys& K = GetEncryptionKeys();
		const uint32_t T         = static_cast<uint32_t>(RawCount) - K.NumK1;
		return static_cast<int32>(K.NumK2 ^ Rotr32(T, 30));
	}

	// offset = ror32( enc - K2, 29 ) + K1
	int32 DecryptPropertyOffset(int32 RawOffset) const
	{
		const FEncryptionKeys& K = GetEncryptionKeys();
		const uint32_t Raw       = static_cast<uint32_t>(RawOffset);
		return static_cast<int32>(Rotr32(Raw - K.PropK2, 29) + K.PropK1);
	}
};
