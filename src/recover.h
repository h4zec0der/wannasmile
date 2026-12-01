#pragma once

#include <cstdint>
#include <filesystem>
#include <fstream>
#include <string>
#include <vector>

#include "bigint.h"

struct RsaKey {
    Big n;
    Big e;
    Big d;
    Big p;
    Big q;
    std::string source;

    bool valid() const;
    int bits() const;
};

bool parsePublicBlob(const std::vector<unsigned char>& blob, Big& n, Big& e);
bool parsePrivateBlob(const std::vector<unsigned char>& blob, RsaKey& key);
bool makeKeyFromPrimes(const Big& p, const Big& q, const Big& e, RsaKey& key);
bool fermatFactor(const Big& n, uint64_t maxIter, Big& p, Big& q,
                  void (*progress)(uint64_t, uint64_t) = nullptr);
bool carvePrivateKey(const std::filesystem::path& dump, const Big* wantN, RsaKey& key, std::string& where);

struct ScanResult {
    std::vector<std::filesystem::path> pky;
    std::vector<std::filesystem::path> dky;
    std::vector<std::filesystem::path> eky;
    std::vector<std::filesystem::path> encrypted;
    uint64_t encBytes = 0;
};

ScanResult scanTree(const std::filesystem::path& root);

struct AesCandidate {
    std::vector<unsigned char> key;
    bool verified = false;
};

struct DecryptOutcome {
    bool ok = false;
    bool partial = false;
    std::filesystem::path out;
    std::string mode;
    std::string kind;
    int score = 0;
    uint64_t bytes = 0;
    std::string reason;
};

void openRead(std::ifstream& in, const std::filesystem::path& path);
void openWrite(std::ofstream& out, const std::filesystem::path& path);
bool hasEncryptedSuffix(const std::filesystem::path& file);
bool isWannacryFile(const std::filesystem::path& file);
bool keyFitsAny(const std::vector<std::filesystem::path>& files, const RsaKey& key);
std::wstring originalName(const std::wstring& name);
DecryptOutcome decryptFile(const std::filesystem::path& file, const RsaKey& key,
                           const std::filesystem::path& outRoot,
                           const std::filesystem::path& relativeDir,
                           bool force);
