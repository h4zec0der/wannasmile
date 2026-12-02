#pragma once

#include <windows.h>

#include <filesystem>
#include <vector>

int runGui(HINSTANCE instance, const std::vector<std::filesystem::path>& initial);
