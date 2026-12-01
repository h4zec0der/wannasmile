#include "bigint.h"

#include <algorithm>
#include <cstring>

typedef unsigned long long u64;

void Big::trim()
{
    while (!w.empty() && w.back() == 0)
        w.pop_back();
}

size_t Big::bitLength() const
{
    if (w.empty())
        return 0;
    size_t bits = (w.size() - 1) * 32;
    uint32_t top = w.back();
    while (top) {
        bits++;
        top >>= 1;
    }
    return bits;
}

bool Big::bit(size_t i) const
{
    size_t limb = i / 32;
    if (limb >= w.size())
        return false;
    return ((w[limb] >> (i % 32)) & 1u) != 0;
}

uint32_t Big::modSmall(uint32_t m) const
{
    u64 rem = 0;
    for (size_t i = w.size(); i-- > 0;)
        rem = ((rem << 32) | w[i]) % m;
    return (uint32_t)rem;
}

Big Big::fromBytes(const uint8_t* p, size_t n, bool littleEndian)
{
    Big r;
    r.w.assign((n + 3) / 4, 0);
    for (size_t i = 0; i < n; i++) {
        size_t idx = littleEndian ? i : (n - 1 - i);
        r.w[idx / 4] |= (uint32_t)p[i] << ((idx % 4) * 8);
    }
    r.trim();
    return r;
}

std::vector<uint8_t> Big::toBytes(size_t n, bool littleEndian) const
{
    std::vector<uint8_t> out(n, 0);
    for (size_t i = 0; i < n; i++) {
        size_t limb = i / 4;
        uint8_t v = 0;
        if (limb < w.size())
            v = (uint8_t)((w[limb] >> ((i % 4) * 8)) & 0xFFu);
        out[littleEndian ? i : (n - 1 - i)] = v;
    }
    return out;
}

int Big::cmp(const Big& a, const Big& b)
{
    if (a.w.size() != b.w.size())
        return a.w.size() < b.w.size() ? -1 : 1;
    for (size_t i = a.w.size(); i-- > 0;) {
        if (a.w[i] != b.w[i])
            return a.w[i] < b.w[i] ? -1 : 1;
    }
    return 0;
}

Big Big::add(const Big& a, const Big& b)
{
    Big r;
    size_t n = std::max(a.w.size(), b.w.size());
    r.w.assign(n + 1, 0);
    u64 carry = 0;
    for (size_t i = 0; i < n; i++) {
        u64 s = carry;
        if (i < a.w.size()) s += a.w[i];
        if (i < b.w.size()) s += b.w[i];
        r.w[i] = (uint32_t)s;
        carry = s >> 32;
    }
    r.w[n] = (uint32_t)carry;
    r.trim();
    return r;
}

Big Big::sub(const Big& a, const Big& b)
{
    Big r;
    r.w.assign(a.w.size(), 0);
    long long borrow = 0;
    for (size_t i = 0; i < a.w.size(); i++) {
        long long cur = (long long)a.w[i] - borrow - (i < b.w.size() ? (long long)b.w[i] : 0);
        borrow = 0;
        if (cur < 0) {
            cur += (1LL << 32);
            borrow = 1;
        }
        r.w[i] = (uint32_t)cur;
    }
    r.trim();
    return r;
}

Big Big::mul(const Big& a, const Big& b)
{
    if (a.isZero() || b.isZero())
        return Big();
    Big r;
    r.w.assign(a.w.size() + b.w.size(), 0);
    for (size_t i = 0; i < a.w.size(); i++) {
        u64 carry = 0;
        u64 av = a.w[i];
        for (size_t j = 0; j < b.w.size(); j++) {
            u64 cur = r.w[i + j] + av * b.w[j] + carry;
            r.w[i + j] = (uint32_t)cur;
            carry = cur >> 32;
        }
        size_t k = i + b.w.size();
        while (carry) {
            u64 cur = r.w[k] + carry;
            r.w[k] = (uint32_t)cur;
            carry = cur >> 32;
            k++;
        }
    }
    r.trim();
    return r;
}

static std::vector<uint32_t> shiftWords(const std::vector<uint32_t>& src, int bits, size_t extra)
{
    std::vector<uint32_t> out(src.size() + extra + 1, 0);
    if (bits == 0) {
        for (size_t i = 0; i < src.size(); i++)
            out[i] = src[i];
        return out;
    }
    uint32_t carry = 0;
    for (size_t i = 0; i < src.size(); i++) {
        u64 v = ((u64)src[i] << bits) | carry;
        out[i] = (uint32_t)v;
        carry = (uint32_t)(v >> 32);
    }
    out[src.size()] = carry;
    return out;
}

void Big::divmod(const Big& a, const Big& b, Big& q, Big& r)
{
    if (b.isZero())
        throw std::runtime_error("division by zero");

    if (cmp(a, b) < 0) {
        q = Big();
        r = a;
        return;
    }

    if (b.w.size() == 1) {
        uint64_t rem = 0;
        std::vector<uint32_t> qw(a.w.size(), 0);
        for (size_t i = a.w.size(); i-- > 0;) {
            uint64_t cur = (rem << 32) | a.w[i];
            qw[i] = (uint32_t)(cur / b.w[0]);
            rem = cur % b.w[0];
        }
        q.w = qw;
        q.trim();
        r = Big((uint32_t)rem);
        return;
    }

    size_t n = b.w.size();
    size_t m = a.w.size() - n;
    int shift = 0;
    uint32_t top = b.w[n - 1];
    while ((top & 0x80000000u) == 0) {
        top <<= 1;
        shift++;
    }

    std::vector<uint32_t> un = shiftWords(a.w, shift, 1);
    std::vector<uint32_t> vn = shiftWords(b.w, shift, 0);
    vn.resize(n);
    std::vector<uint32_t> qw(m + 1, 0);

    for (size_t jj = m + 1; jj-- > 0;) {
        u64 num = ((u64)un[jj + n] << 32) | un[jj + n - 1];
        u64 qhat = num / vn[n - 1];
        u64 rhat = num % vn[n - 1];

        while (qhat > 0xFFFFFFFFull ||
               qhat * vn[n - 2] > ((rhat << 32) | un[jj + n - 2])) {
            qhat--;
            rhat += vn[n - 1];
            if (rhat > 0xFFFFFFFFull)
                break;
        }

        u64 carry = 0;
        long long borrow = 0;
        for (size_t i = 0; i < n; i++) {
            u64 p = qhat * vn[i] + carry;
            carry = p >> 32;
            long long t = (long long)un[jj + i] - (long long)(uint32_t)p - borrow;
            un[jj + i] = (uint32_t)t;
            borrow = t < 0 ? 1 : 0;
        }
        long long t = (long long)un[jj + n] - (long long)carry - borrow;
        un[jj + n] = (uint32_t)t;

        if (t < 0) {
            qhat--;
            u64 c = 0;
            for (size_t i = 0; i < n; i++) {
                u64 s = (u64)un[jj + i] + vn[i] + c;
                un[jj + i] = (uint32_t)s;
                c = s >> 32;
            }
            un[jj + n] = (uint32_t)((u64)un[jj + n] + c);
        }
        qw[jj] = (uint32_t)qhat;
    }

    q.w = qw;
    q.trim();

    std::vector<uint32_t> rr(un.begin(), un.begin() + n);
    if (shift) {
        for (size_t i = 0; i + 1 < rr.size(); i++)
            rr[i] = (rr[i] >> shift) | (rr[i + 1] << (32 - shift));
        rr[n - 1] >>= shift;
    }
    r.w = rr;
    r.trim();
}

Big Big::div(const Big& a, const Big& b)
{
    Big q, r;
    divmod(a, b, q, r);
    return q;
}

Big Big::mod(const Big& a, const Big& m)
{
    Big q, r;
    divmod(a, m, q, r);
    return r;
}

Big Big::mulMod(const Big& a, const Big& b, const Big& m)
{
    return mod(mul(a, b), m);
}

Big Big::powMod(const Big& base, const Big& exp, const Big& m)
{
    Big result(1);
    Big b = mod(base, m);
    size_t bits = exp.bitLength();
    for (size_t i = bits; i-- > 0;) {
        result = mulMod(result, result, m);
        if (exp.bit(i))
            result = mulMod(result, b, m);
    }
    return result;
}

Big Big::isqrt(const Big& a)
{
    if (a.isZero())
        return Big();
    size_t bits = a.bitLength();
    Big x = shiftLeft(Big(1), (bits + 1) / 2);
    for (;;) {
        Big y = shiftRight(add(x, div(a, x)), 1);
        if (cmp(y, x) >= 0)
            return x;
        x = y;
    }
}

Big Big::shiftLeft(const Big& a, size_t bits)
{
    if (a.isZero())
        return Big();
    size_t words = bits / 32;
    int rest = (int)(bits % 32);
    Big r;
    r.w.assign(a.w.size() + words + 1, 0);
    uint32_t carry = 0;
    for (size_t i = 0; i < a.w.size(); i++) {
        u64 v = ((u64)a.w[i] << rest) | carry;
        r.w[i + words] = (uint32_t)v;
        carry = (uint32_t)(v >> 32);
    }
    r.w[a.w.size() + words] = carry;
    r.trim();
    return r;
}

Big Big::shiftRight(const Big& a, size_t bits)
{
    if (a.isZero())
        return Big();
    size_t words = bits / 32;
    int rest = (int)(bits % 32);
    if (words >= a.w.size())
        return Big();
    Big r;
    r.w.assign(a.w.size() - words, 0);
    for (size_t i = 0; i < r.w.size(); i++) {
        u64 v = a.w[i + words];
        if (rest && i + words + 1 < a.w.size())
            v |= (u64)a.w[i + words + 1] << 32;
        r.w[i] = (uint32_t)(v >> rest);
    }
    r.trim();
    return r;
}

Big Big::addSmall(const Big& a, uint32_t v)
{
    return add(a, Big(v));
}

Big Big::subSmall(const Big& a, uint32_t v)
{
    return sub(a, Big(v));
}

Big Big::divSmall(const Big& a, uint32_t v)
{
    return div(a, Big(v));
}

Big Big::gcd(const Big& a, const Big& b)
{
    Big x = a, y = b;
    while (!y.isZero()) {
        Big t = mod(x, y);
        x = y;
        y = t;
    }
    return x;
}

Big Big::modInverse(const Big& a, const Big& m)
{
    Big r0 = m, r1 = mod(a, m);
    Big t0, t1(1);
    while (!r1.isZero()) {
        Big q = div(r0, r1);
        Big r2 = sub(r0, mul(q, r1));
        r0 = r1;
        r1 = r2;
        Big t2 = mulMod(q, t1, m);
        Big nt;
        if (cmp(t0, t2) >= 0)
            nt = sub(t0, t2);
        else
            nt = sub(add(t0, m), t2);
        t0 = t1;
        t1 = nt;
    }
    if (cmp(r0, Big(1)) != 0)
        throw std::runtime_error("value is not invertible");
    return t0;
}

Big Big::fromHex(const std::string& s)
{
    Big r;
    for (char c : s) {
        uint32_t v;
        if (c >= '0' && c <= '9') v = c - '0';
        else if (c >= 'a' && c <= 'f') v = c - 'a' + 10;
        else if (c >= 'A' && c <= 'F') v = c - 'A' + 10;
        else continue;
        r = add(mul(r, Big(16)), Big(v));
    }
    return r;
}

std::string Big::toHex() const
{
    if (w.empty())
        return "0";
    static const char* digits = "0123456789abcdef";
    std::string s;
    bool started = false;
    for (size_t i = w.size(); i-- > 0;) {
        for (int shift = 28; shift >= 0; shift -= 4) {
            uint32_t nib = (w[i] >> shift) & 0xF;
            if (nib || started) {
                s.push_back(digits[nib]);
                started = true;
            }
        }
    }
    return s.empty() ? "0" : s;
}

bool operator<(const Big& a, const Big& b) { return Big::cmp(a, b) < 0; }
bool operator==(const Big& a, const Big& b) { return Big::cmp(a, b) == 0; }
bool operator!=(const Big& a, const Big& b) { return Big::cmp(a, b) != 0; }
