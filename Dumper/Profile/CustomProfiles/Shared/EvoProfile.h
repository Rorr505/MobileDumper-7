#pragma once

#include "../../IProfile.h"

// NOTE: offsets below (0x7716D38 etc.) are from the ANDROID v1.0.2 binary.
// They MUST be replaced with the iOS values once found.

class EvoProfile : public IProfile
{
public:
	EvoProfile() = default;

	std::vector<std::string> GetSupportedGames() const override
	{
		return {
			"com.evoredux.game",          // Android
			"REPLACE.WITH.IOS.BUNDLE.ID"  // iOS: see Info.plist (CFBundleIdentifier)
		};
	}

	void OverrideDecryptCallbacks(FDecryptCallbacks& Callbacks) const override
	{
		Callbacks.ChunkedObjects.Chunk = [this](const FDecryptIndexedContext<uintptr_t>& Context) -> uintptr_t
		{
			return DecryptObjectChunk(Context.RawValue);
		};

		Callbacks.ChunkedObjects.FUObjectItem.Object = [this](const FDecryptContext<uintptr_t>& Context) -> uintptr_t
		{
			return DecryptObjectItemPointer(Context.RawValue);
		};

		Callbacks.NameStorage.Chunk = [this](const FDecryptIndexedContext<uintptr_t>& Context) -> uintptr_t
		{
			return DecryptNameBlock(Context.RawValue);
		};

		Callbacks.Property.Offset_Internal = [this](const FDecryptContext<int32>& Context) -> int32
		{
			return DecryptPropertyOffset(Context.RawValue);
		};

		Callbacks.String.UTF8 = [this](char* Data, int32 Len)
		{
			DecryptNameCharsNarrow(reinterpret_cast<uint8_t*>(Data), Len);
		};

		Callbacks.String.UTF16 = [this](char16_t* Data, int32 Len)
		{
			DecryptNameCharsWide(Data, Len);
		};
	}

	void OverrideSettings(FSettings& Settings) const override
	{
		Settings.CppGenerator.bForceNoGEngineInSDK = true;
		Settings.CppGenerator.bForceNoGWorldInSDK  = true;

		Settings.CppGenerator.DecryptionUtils.DecryptObjectsChunkFuncBody = R"({
	if (!ChunkAddr)
		return ChunkAddr;

	const uintptr_t Base = InSDKUtils::GetImageBase();
	const uint64_t Key1  = *reinterpret_cast<uint64_t*>(Base + 0x7716D48);
	const uint64_t Key2  = *reinterpret_cast<uint64_t*>(Base + 0x7716D50);

	const uint64_t X = Key2 ^ ChunkAddr;
	return Key1 ^ ((X >> 29) | (X << (64 - 29)));
})";

		Settings.CppGenerator.DecryptionUtils.DecryptFObjectItemEntryFuncBody = R"({
	if (!Object)
		return nullptr;

	const uintptr_t Base = InSDKUtils::GetImageBase();
	const uint64_t Key1  = *reinterpret_cast<uint64_t*>(Base + 0x7716D38);
	const uint64_t Key2  = *reinterpret_cast<uint64_t*>(Base + 0x7716D40);

	const uint64_t ObjAddr = reinterpret_cast<uintptr_t>(Object);
	const uint64_t X       = Key2 ^ ObjAddr;
	return reinterpret_cast<UObject*>(Key1 ^ ((X >> 2) | (X << (64 - 2))));
})";

		Settings.CppGenerator.DecryptionUtils.DecryptFNameChunkFuncBody = R"({
	if (!ChunkAddr)
		return ChunkAddr;

	const uintptr_t Base = InSDKUtils::GetImageBase();
	const uint64_t Key1  = *reinterpret_cast<uint64_t*>(Base + 0x7716D58);
	const uint64_t Key2  = *reinterpret_cast<uint64_t*>(Base + 0x7716D60);

	const uint64_t X = Key2 ^ ChunkAddr;
	return Key1 ^ ((X >> 20) | (X << (64 - 20)));
})";

		Settings.CppGenerator.DecryptionUtils.DecryptFNameUTF8FuncBody = R"({
	if (!Data || Len <= 0)
		return;

	const uintptr_t Base = InSDKUtils::GetImageBase();
	const uint64_t KeyA  = *reinterpret_cast<uint64_t*>(Base + 0x7716D98);
	const uint64_t KeyB  = *reinterpret_cast<uint64_t*>(Base + 0x7716DA0);

	uint64_t V9 = 0;
	const uint64_t V8 = 0x9E3779B97F4A7C15ULL * static_cast<uint64_t>(Len);

	for (int32_t i = 0; i < Len; i++)
	{
		const uint64_t T   = (V9 ^ V8) ^ KeyA;
		V9 -= 0x40A7B892E31B1A47ULL;
		const uint64_t V14 = (T ^ (T >> 30)) * (KeyB | 1ULL);

		Data[i] ^= static_cast<char>(((V14 >> 27) & 0xFF) ^ (V14 & 0xFF));
	}
})";

		Settings.CppGenerator.DecryptionUtils.DecryptFNameUTF16FuncBody = R"({
	if (!Data || Len <= 0)
		return;

	const uintptr_t Base = InSDKUtils::GetImageBase();
	const uint64_t KeyA  = *reinterpret_cast<uint64_t*>(Base + 0x7716D98);
	const uint64_t KeyB  = *reinterpret_cast<uint64_t*>(Base + 0x7716DA0);

	uint64_t V9 = 0;
	const uint64_t V8 = 0x9E3779B97F4A7C15ULL * static_cast<uint64_t>(Len);

	for (int32_t i = 0; i < Len; i++)
	{
		const uint64_t T   = (V9 ^ V8) ^ KeyA;
		V9 -= 0x40A7B892E31B1A47ULL;
		const uint64_t V14 = (T ^ (T >> 30)) * (KeyB | 1ULL);

		const uint16_t Ks = static_cast<uint16_t>(((V14 >> 27) & 0xFFFF) ^ (V14 & 0xFFFF));
		reinterpret_cast<uint16_t&>(Data[i]) ^= Ks;
	}
})";
	}

private:
	struct FEncryptionKeys
	{
		uint64_t ObjectPointerKey1  = 0; // Base+0x7716D38
		uint64_t ObjectPointerKey2  = 0; // Base+0x7716D40
		uint64_t ObjectChunkKey1    = 0; // Base+0x7716D48
		uint64_t ObjectChunkKey2    = 0; // Base+0x7716D50
		uint64_t NameBlockKey1      = 0; // Base+0x7716D58
		uint64_t NameBlockKey2      = 0; // Base+0x7716D60
		uint64_t StringKeyA         = 0; // Base+0x7716D98
		uint64_t StringKeyB         = 0; // Base+0x7716DA0
		uint32_t PropertyOffsetKey1 = 0; // Base+0x7716D88
		uint32_t PropertyOffsetKey2 = 0; // Base+0x7716D90
	};

	mutable FEncryptionKeys Keys;
	mutable bool bKeysResolved = false;

	const FEncryptionKeys& GetEncryptionKeys() const
	{
		if (!bKeysResolved)
		{
			bKeysResolved        = true;
			const uintptr_t Base = MD7::Globals::GMemory->GetUnrealModule().GetBase();

			Keys.ObjectPointerKey1 = MD7::Globals::GMemory->Read<uint64_t>(Base + 0x7716D38);
			Keys.ObjectPointerKey2 = MD7::Globals::GMemory->Read<uint64_t>(Base + 0x7716D40);

			Keys.ObjectChunkKey1 = MD7::Globals::GMemory->Read<uint64_t>(Base + 0x7716D48);
			Keys.ObjectChunkKey2 = MD7::Globals::GMemory->Read<uint64_t>(Base + 0x7716D50);

			Keys.NameBlockKey1 = MD7::Globals::GMemory->Read<uint64_t>(Base + 0x7716D58);
			Keys.NameBlockKey2 = MD7::Globals::GMemory->Read<uint64_t>(Base + 0x7716D60);

			Keys.StringKeyA = MD7::Globals::GMemory->Read<uint64_t>(Base + 0x7716D98);
			Keys.StringKeyB = MD7::Globals::GMemory->Read<uint64_t>(Base + 0x7716DA0);

			Keys.PropertyOffsetKey1 = MD7::Globals::GMemory->Read<uint32_t>(Base + 0x7716D88);
			Keys.PropertyOffsetKey2 = MD7::Globals::GMemory->Read<uint32_t>(Base + 0x7716D90);
		}

		return Keys;
	}

	uintptr_t DecryptObjectChunk(uintptr_t ChunkAddr) const
	{
		if (!ChunkAddr)
			return ChunkAddr;

		const FEncryptionKeys& Keys = GetEncryptionKeys();
		return Keys.ObjectChunkKey1 ^ Utils::Memory::Ror(Keys.ObjectChunkKey2 ^ ChunkAddr, 29);
	}

	uintptr_t DecryptObjectItemPointer(uintptr_t ObjAddr) const
	{
		if (!ObjAddr)
			return ObjAddr;

		const FEncryptionKeys& Keys = GetEncryptionKeys();
		return Keys.ObjectPointerKey1 ^ Utils::Memory::Ror(Keys.ObjectPointerKey2 ^ ObjAddr, 2);
	}

	uintptr_t DecryptNameBlock(uintptr_t BlockAddr) const
	{
		if (!BlockAddr)
			return BlockAddr;

		const FEncryptionKeys& Keys = GetEncryptionKeys();
		return Keys.NameBlockKey1 ^ Utils::Memory::Ror(Keys.NameBlockKey2 ^ BlockAddr, 20);
	}

	int32 DecryptPropertyOffset(int32 RawOffset) const
	{
		const FEncryptionKeys& Keys = GetEncryptionKeys();
		const uint32_t Raw          = static_cast<uint32_t>(RawOffset);
		return static_cast<int32>(Keys.PropertyOffsetKey1 ^ Utils::Memory::Ror(Keys.PropertyOffsetKey2 ^ Raw, 17));
	}

	void DecryptNameCharsNarrow(uint8_t* Data, int32 Len) const
	{
		if (!Data || Len <= 0)
			return;

		const FEncryptionKeys& Keys = GetEncryptionKeys();

		uint64_t V9       = 0;
		const uint64_t V8 = 0x9E3779B97F4A7C15ULL * static_cast<uint64_t>(Len);

		for (int32 i = 0; i < Len; i++)
		{
			const uint64_t T    = (V9 ^ V8) ^ Keys.StringKeyA;
			V9                 -= 0x40A7B892E31B1A47ULL;
			const uint64_t V14  = (T ^ (T >> 30)) * (Keys.StringKeyB | 1ULL);

			Data[i] ^= static_cast<uint8_t>(((V14 >> 27) & 0xFF) ^ (V14 & 0xFF));
		}
	}

	void DecryptNameCharsWide(char16_t* Data, int32 Len) const
	{
		if (!Data || Len <= 0)
			return;

		const FEncryptionKeys& Keys = GetEncryptionKeys();

		uint64_t V9       = 0;
		const uint64_t V8 = 0x9E3779B97F4A7C15ULL * static_cast<uint64_t>(Len);

		for (int32 i = 0; i < Len; i++)
		{
			const uint64_t T    = (V9 ^ V8) ^ Keys.StringKeyA;
			V9                 -= 0x40A7B892E31B1A47ULL;
			const uint64_t V14  = (T ^ (T >> 30)) * (Keys.StringKeyB | 1ULL);

			const uint16_t Ks                     = static_cast<uint16_t>(((V14 >> 27) & 0xFFFF) ^ (V14 & 0xFFFF));
			reinterpret_cast<uint16_t&>(Data[i]) ^= Ks;
		}
	}
};
