#pragma once

#include <cstdint>
#include <filesystem>
#include <functional>
#include <string>
#include <vector>

struct SmartOptions {
    bool cleanAfter = false;
    bool force = false;
    bool writeDky = true;
    bool dkyOnly = false;
    unsigned budgetSeconds = 900;
    std::filesystem::path outDir;
};

struct SmartReport {
    bool keyFound = false;
    std::wstring keySource;
    int decrypted = 0;
    int total = 0;
    uint64_t bytes = 0;
    std::filesystem::path outDir;
    std::wstring headline;
    std::vector<std::wstring> advice;
};

using SmartLog = std::function<void(const std::wstring&)>;

SmartReport runSmart(const std::vector<std::filesystem::path>& targets, const SmartOptions& options,
                     const SmartLog& log);
