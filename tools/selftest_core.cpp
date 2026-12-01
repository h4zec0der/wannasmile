#include <cstdio>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <string>
#include <vector>

#include "../src/aes.h"
#include "../src/bigint.h"
#include "../src/recover.h"

namespace fs = std::filesystem;

static int failures = 0;

static void check(const std::string& name, bool ok, const std::string& detail = "")
{
    std::printf("  %s  %s", ok ? "PASS" : "FAIL", name.c_str());
    if (!detail.empty())
        std::printf("  (%s)", detail.c_str());
    std::printf("\n");
    if (!ok)
        failures++;
}

static std::vector<unsigned char> hexToBytes(const char* hex)
{
    std::vector<unsigned char> out;
    size_t len = std::strlen(hex);
    for (size_t i = 0; i + 1 < len; i += 2) {
        unsigned int v = 0;
        std::sscanf(hex + i, "%2x", &v);
        out.push_back((unsigned char)v);
    }
    return out;
}

static std::vector<unsigned char> readAll(const fs::path& p)
{
    std::ifstream in(p, std::ios::binary);
    return std::vector<unsigned char>((std::istreambuf_iterator<char>(in)),
                                     std::istreambuf_iterator<char>());
}

static std::string hexOf(const std::vector<unsigned char>& v)
{
    std::string s;
    char buf[4];
    for (unsigned char c : v) {
        std::snprintf(buf, sizeof(buf), "%02x", c);
        s += buf;
    }
    return s;
}

int main(int argc, char** argv)
{
    std::printf("\n[1] AES-128 decrypt (FIPS-197 vector)\n");
    {
        std::vector<unsigned char> key = hexToBytes("000102030405060708090a0b0c0d0e0f");
        std::vector<unsigned char> ct = hexToBytes("69c4e0d86a7b0430d8cdb78070b4c55a");
        unsigned char out[16];
        Aes128 aes;
        aes.setKey(key.data());
        aes.decryptBlock(ct.data(), out);
        std::vector<unsigned char> pt(out, out + 16);
        check("plaintext 00112233445566778899aabbccddeeff",
              hexOf(pt) == "00112233445566778899aabbccddeeff", hexOf(pt));
    }

    std::printf("\n[2] big integer modexp\n");
    {
        Big r = Big::powMod(Big(2), Big(1000), Big(1000003));
        check("2^1000 mod 1000003 == 510646", r.toHex() == Big(510646).toHex(), r.toHex());
        Big m = Big::sub(Big::shiftLeft(Big(1), 61), Big(1));
        Big r2 = Big::powMod(Big(123456789), Big(65537), m);
        check("123456789^65537 mod 2^61-1", r2.toHex() == "1a4ba4b7e2f9ca6e", r2.toHex());
        check("3^1000 mod 7 == 4", Big::cmp(Big::powMod(Big(3), Big(1000), Big(7)), Big(4)) == 0);
    }

    std::printf("\n[3] isqrt / modInverse\n");
    {
        Big n = Big::fromHex("f0000000000000000000000000000000001");
        Big root = Big::isqrt(Big::mul(n, n));
        check("isqrt(n^2) == n", Big::cmp(root, n) == 0);
        Big inv = Big::modInverse(Big(65537), Big::mul(Big(1000003), Big(1000033)));
        Big phi = Big::mul(Big(1000003), Big(1000033));
        Big prod = Big::mod(Big::mul(inv, Big(65537)), phi);
        check("modInverse(65537, phi) * 65537 == 1", Big::cmp(prod, Big(1)) == 0);
    }

    if (argc < 4) {
        std::printf("\n[4] dataset tests skipped (no paths given)\n");
        std::printf("%s\n", failures ? "SOME TESTS FAILED" : "ALL CORE TESTS PASSED");
        return failures ? 1 : 0;
    }

    fs::path infected = argv[1];
    fs::path expected = argv[2];
    fs::path outDir = argv[3];

    std::printf("\n[4] scan dataset\n");
    ScanResult scan = scanTree(infected);
    std::printf("      pky=%zu dky=%zu eky=%zu encrypted=%zu bytes=%llu\n", scan.pky.size(),
                scan.dky.size(), scan.eky.size(), scan.encrypted.size(),
                (unsigned long long)scan.encBytes);
    check("found 00000000.pky", scan.pky.size() == 1);
    check("found encrypted files", !scan.encrypted.empty());

    std::printf("\n[5] recover key from public blob (Fermat)\n");
    RsaKey key;
    bool recovered = false;
    if (!scan.pky.empty()) {
        std::vector<unsigned char> blob = readAll(scan.pky.front());
        Big n, e;
        if (parsePublicBlob(blob, n, e)) {
            std::printf("      modulus %zu bits, e=%s\n", n.bitLength(), e.toHex().c_str());
            Big p, q;
            if (fermatFactor(n, 2000000, p, q)) {
                recovered = makeKeyFromPrimes(p, q, e, key);
                key.source = "fermat";
                std::printf("      factored, |p-q| = %zu bits\n", Big::sub(p, q).bitLength());
            }
        }
    }
    check("private key reconstructed", recovered);
    if (!recovered)
        return 1;

    std::printf("\n[6] decrypt and compare with originals\n");
    fs::create_directories(outDir);
    for (const fs::path& file : scan.encrypted) {
        DecryptOutcome out = decryptFile(file, key, outDir, fs::path(), false);
        std::string name = originalName(file.filename().string());
        fs::path ref = expected / name;
        if (!out.ok) {
            check(name, false, out.reason);
            continue;
        }
        std::vector<unsigned char> got = readAll(out.out);
        std::vector<unsigned char> want = readAll(ref);
        check(name + " [" + out.mode + ", " + out.kind + "]", got == want,
              std::to_string(got.size()) + " vs " + std::to_string(want.size()) + " bytes");
    }

    std::printf("\n%s\n", failures ? "SOME TESTS FAILED" : "ALL CORE TESTS PASSED");
    return failures ? 1 : 0;
}
