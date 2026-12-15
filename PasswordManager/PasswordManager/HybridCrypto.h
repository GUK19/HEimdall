#pragma once
#include <string>
#include <vector>
#include <memory>
// Win32 headers may define min/max macros; SEAL uses std::min/max.
#ifdef min
#undef min
#endif
#ifdef max
#undef max
#endif
#include <seal/seal.h>

// id is the internal Record ID; username is the user's login ID/email.
// Encrypted mode: the UI list contains only id, name and opaque fileToken.
struct HybridEntry
{
    unsigned int id = 0;
    std::wstring name;
    std::wstring username;
    std::wstring password;
    std::wstring fileToken;
};

enum class HybridField { RecordID, ServiceName, Username };
// Acquire a single-writer vault lock before using any storage functions.
bool HybridInitialize();
void HybridClose() noexcept;
std::wstring HybridLastError();
bool HybridHasFileVault(bool& exists);
bool HybridLoadUnencrypted(std::vector<HybridEntry>& entries, unsigned int& nextId);
bool HybridSetup(const std::wstring& master, std::vector<HybridEntry>& entries, unsigned int& nextId);
bool HybridUnlock(const std::wstring& master, std::vector<HybridEntry>& entries, unsigned int& nextId, bool* rejected = nullptr);
bool HybridAdd(const std::wstring& master, HybridEntry& entry, unsigned int& nextId, bool* rejected = nullptr);
bool HybridLoadSelected(const std::wstring& master, const HybridEntry& entry, HybridEntry& result, bool* rejected = nullptr);
bool HybridDelete(const std::wstring& master, const HybridEntry& entry, bool* rejected = nullptr);
bool HybridChangeMaster(const std::wstring& oldMaster, const std::wstring& newMaster, std::vector<HybridEntry>& entries, unsigned int& nextId);
bool HybridRemoveMaster(const std::wstring& master, std::vector<HybridEntry>& entries, unsigned int& nextId, bool& cleanupOk, bool& rejected);
bool HybridReset();
// Future HE operations: authenticated record -> selected SEAL ciphertext, without HE decryption.
// Authenticate per call. Only ciphertext escapes; no keys are cached.
// After key rotation, previously returned ciphertexts must not be mixed with new ones.
bool HybridReadCiphertext(const std::wstring& master, const HybridEntry& entry, HybridField field, seal::Ciphertext& output, bool* rejected = nullptr);
// Caller-owned public context, containing parameters only (no secret key or seed).
std::unique_ptr<seal::SEALContext> HybridContext();

// Same UTF-16/length/padding representation as CT2/CT3; no comparison result decryption.
bool HybridEncodeTextQuery(const std::wstring& text, seal::Plaintext& output);
