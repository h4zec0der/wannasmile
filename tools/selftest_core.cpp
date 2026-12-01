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

    std::printf("\n[12] private key blob layout (00000000.dky)\n");
    {
        Big n = Big::fromHex("aaaaaaaabbbbbbbbccccccccddddddddaaaaaaaabbbbbbbbccccccccdddddddd"
                             "aaaaaaaabbbbbbbbccccccccddddddddaaaaaaaabbbbbbbbccccccccdddddddd");
        Big p = Big::fromHex("1111111122222222333333334444444411111111222222223333333344444444");
        Big q = Big::fromHex("5555555566666666777777778888888855555555666666667777777788888888");
        Big d = Big::fromHex("deadbeefcafebabe0123456789abcdef");

        unsigned bits = 2048;
        size_t full = bits / 8, half = full / 2;
        std::vector<unsigned char> blob;
        blob.push_back(7);
        blob.push_back(2);
        blob.push_back(0);
        blob.push_back(0);
        blob.push_back(0x00);
        blob.push_back(0xa4);
        blob.push_back(0);
        blob.push_back(0);
        blob.push_back('R');
        blob.push_back('S');
        blob.push_back('A');
        blob.push_back('2');
        for (int i = 0; i < 4; i++)
            blob.push_back((unsigned char)((bits >> (8 * i)) & 0xff));
        blob.push_back(1);
        blob.push_back(0);
        blob.push_back(1);
        blob.push_back(0);

        auto append = [&](const Big& v, size_t len) {
            std::vector<unsigned char> bytes = v.toBytes(len, true);
            blob.insert(blob.end(), bytes.begin(), bytes.end());
        };
        append(n, full);
        append(p, half);
        append(q, half);
        append(Big::fromHex("0d0d0d0d"), half);
        append(Big::fromHex("0e0e0e0e"), half);
        append(Big::fromHex("0f0f0f0f"), half);
        append(d, full);

        RsaKey parsed;
        bool ok = parsePrivateBlob(blob, parsed);
        check("blob parses", ok);
        check("n parsed correctly", Big::cmp(parsed.n, n) == 0);
        check("p parsed correctly", Big::cmp(parsed.p, p) == 0);
        check("q parsed correctly", Big::cmp(parsed.q, q) == 0);
        check("d parsed correctly", Big::cmp(parsed.d, d) == 0, parsed.d.toHex());

        Big pSmall = Big::fromHex("cf91540c27756991a0931ed42ecdcc0a62d74145ddd4a05422bfb8e0931719fd");
        Big qSmall = Big::fromHex("863ba5e4a3e8f4698a955f72f531835b76f3e181e37e5d8a16d95469d575bbf5");
        RsaKey small;
        bool built = makeKeyFromPrimes(pSmall, qSmall, Big(65537), small);
        check("512-bit key from primes validates", built && small.valid());
    }


    std::printf("\n[13] arithmetic at awkward bit lengths\n");
    {
        static const size_t sizes[] = { 255, 256, 257, 1023, 1024, 2048, 4096 };
        bool allDiv = true;
        bool allInv = true;
        for (size_t bits : sizes) {
            Big m = Big::shiftLeft(Big(1), bits - 1);
            m = Big::addSmall(m, 1);
            for (int i = 0; i < 40; i++)
                m = Big::addSmall(m, Big::mod(Big::mul(m, m), Big(1000)).isZero() ? 7 : 11);
            m = Big::addSmall(m, 1);

            Big x = Big::mul(m, Big(123456789));
            x = Big::addSmall(x, 4242);
            Big q2, r2;
            Big::divmod(x, m, q2, r2);
            if (Big::cmp(q2, Big(123456789)) != 0 || Big::cmp(r2, Big(4242)) != 0)
                allDiv = false;

            Big a(65537);
            Big inv;
            try {
                inv = Big::modInverse(a, m);
            } catch (const std::exception&) {
                allInv = false;
                continue;
            }
            if (Big::cmp(Big::mod(Big::mul(a, inv), m), Big(1)) != 0)
                allInv = false;
        }
        check("divmod remainder at 255..4096 bits", allDiv);
        check("modInverse at 255..4096 bits", allInv);
    }

    std::printf("\n[14] 2048-bit key unwraps a per-file AES key\n");
    {
        Big p = Big::fromHex("c83a177683146747b8280b5853a554a0359efd57fbee704a38fab4e67ffe02d0"
                             "f7c84c937fc51cf4d33704134a7beb5a0502437d8d5b3f7cca34caeb8141dfb6"
                             "42563f431bb8f4c15f6b72b4a404e12c9dd775a4308ee55f02c6b5d338aaa06c"
                             "d2d8678304a1749e5c5a26696801a79bfb30f7d1dfb3328c2de6a3e477b0b597");
        Big q = Big::fromHex("d976f9f487156bacb73bb85f0c0d71136c62becf89899cde4e05032524975ef4"
                             "81d80d3587041592c7b06a55d040ba3dcad3fcba2c47fb5f47430bf6b263f374"
                             "eb3d8a189b8a52d0d4777e82aedf7dfc315ff452bde78943d25be579dc88a602"
                             "e7ad6177dfceaf8e40d6ae44290efea24df672d77515a0e85f657bba1631932f");
        RsaKey key;
        bool built = makeKeyFromPrimes(p, q, Big(65537), key);
        check("2048-bit key built", built);
        check("modulus is 2048 bits", key.n.bitLength() == 2048, std::to_string(key.n.bitLength()));

        const size_t k = 256;
        unsigned char aesKey[16];
        for (int i = 0; i < 16; i++)
            aesKey[i] = (unsigned char)(0x40 + i * 7);

        std::vector<unsigned char> message;
        message.push_back(0);
        message.push_back(2);
        for (size_t i = 0; i < k - 3 - 16; i++)
            message.push_back((unsigned char)(1 + (i * 37) % 255));
        message.push_back(0);
        message.insert(message.end(), aesKey, aesKey + 16);

        Big value = Big::fromBytes(message.data(), message.size(), true);
        Big encrypted = Big::powMod(value, Big(65537), key.n);
        std::vector<unsigned char> blob = encrypted.toBytes(k, true);

        Big cipherValue = Big::fromBytes(blob.data(), blob.size(), true);
        Big opened = Big::powMod(cipherValue, key.d, key.n);
        std::vector<unsigned char> plain = opened.toBytes(k, true);
        bool structure = plain.size() == k && plain[0] == 0 && plain[1] == 2;
        size_t separator = 2;
        while (separator < plain.size() && plain[separator] != 0)
            separator++;
        bool payload = separator + 17 == plain.size() &&
                       std::memcmp(plain.data() + separator + 1, aesKey, 16) == 0;
        check("PKCS#1 v1.5 structure after RSA unwrap", structure && separator > 8);
        check("AES key recovered from a 2048-bit blob", payload);

        Big wrongD(65537);
        std::vector<unsigned char> broken = Big::powMod(cipherValue, wrongD, key.n).toBytes(k, true);
        check("a wrong exponent produces no key material",
              !(broken.size() == k && broken[0] == 0 && broken[1] == 2));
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
        std::wstring wideName = originalName(file.filename().wstring());
        std::string name(wideName.begin(), wideName.end());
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
