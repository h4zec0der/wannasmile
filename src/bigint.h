#pragma once

#include <cstdint>
#include <cstddef>
#include <stdexcept>
#include <vector>

class Big {
public:
    std::vector<uint32_t> w;

    Big() {}
    explicit Big(uint32_t v) { if (v) w.push_back(v); }

    static Big fromBytes(const uint8_t* p, size_t n, bool littleEndian);
    std::vector<uint8_t> toBytes(size_t n, bool littleEndian) const;

    bool isZero() const { return w.empty(); }
    bool isOdd() const { return !w.empty() && (w[0] & 1u); }
    size_t bitLength() const;
    bool bit(size_t i) const;
    uint32_t modSmall(uint32_t m) const;

    void trim();

    static int cmp(const Big& a, const Big& b);
    static Big add(const Big& a, const Big& b);
    static Big sub(const Big& a, const Big& b);
    static Big mul(const Big& a, const Big& b);
    static void divmod(const Big& a, const Big& b, Big& q, Big& r);
    static Big div(const Big& a, const Big& b);
    static Big mod(const Big& a, const Big& m);
    static Big mulMod(const Big& a, const Big& b, const Big& m);
    static Big powMod(const Big& base, const Big& exp, const Big& m);
    static Big isqrt(const Big& a);
    static Big shiftLeft(const Big& a, size_t bits);
    static Big shiftRight(const Big& a, size_t bits);
    static Big addSmall(const Big& a, uint32_t v);
    static Big subSmall(const Big& a, uint32_t v);
    static Big divSmall(const Big& a, uint32_t v);
    static Big gcd(const Big& a, const Big& b);
    static Big modInverse(const Big& a, const Big& m);
    static Big fromHex(const std::string& s);
    std::string toHex() const;
};

bool operator<(const Big& a, const Big& b);
bool operator==(const Big& a, const Big& b);
bool operator!=(const Big& a, const Big& b);
