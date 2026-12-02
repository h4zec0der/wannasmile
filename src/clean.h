#pragma once

#include <filesystem>
#include <functional>
#include <string>

int runCleanup(const std::filesystem::path& root, bool apply,
               const std::function<void(const std::wstring&)>& log);
